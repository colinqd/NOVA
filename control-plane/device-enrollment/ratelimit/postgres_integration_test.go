package ratelimit

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresRateLimiterSharesAtomicFixedWindowCounters(t *testing.T) {
	if os.Getenv("NOVA_TEST_RATE_LIMITER") != "1" {
		t.Skip("set NOVA_TEST_RATE_LIMITER=1 after applying migration 0007")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ownerPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerPool.Close()
	if err := ownerPool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	suffix := time.Now().UTC().Format("20060102150405.000000000")
	var organizationID, userID string
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "rate-limit-"+suffix).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO users (email, status)
VALUES ($1, 'active')
RETURNING id::text
`, "rate-limit-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatal(err)
	}

	limiterConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	limiterConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_rate_limiter")
		return err
	}
	limiterPool, err := pgxpool.NewWithConfig(ctx, limiterConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer limiterPool.Close()
	var visibleWithoutContext int
	if err := limiterPool.QueryRow(ctx, "SELECT count(*) FROM api_rate_limit_buckets").Scan(&visibleWithoutContext); err != nil {
		t.Fatal(err)
	}
	if visibleWithoutContext != 0 {
		t.Fatalf("rate limiter role saw %d buckets without context", visibleWithoutContext)
	}

	limiter, err := NewPostgresLimiter(limiterPool, map[string]Limit{
		"device_enrollment_challenge": {MaxRequests: 2, Window: time.Minute},
		"secondary_operation":         {MaxRequests: 1, Window: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	principal := service.Principal{OrganizationID: organizationID, UserID: userID}
	for i, want := range []bool{true, true, false} {
		allowed, err := limiter.Allow(ctx, principal, "device_enrollment_challenge")
		if err != nil {
			t.Fatal(err)
		}
		if allowed != want {
			t.Fatalf("challenge request %d allowed=%v, want %v", i+1, allowed, want)
		}
	}
	if allowed, err := limiter.Allow(ctx, principal, "secondary_operation"); err != nil || !allowed {
		t.Fatalf("separate operation bucket allowed=%v err=%v", allowed, err)
	}

	var count int
	if err := ownerPool.QueryRow(ctx, `
SELECT request_count
FROM api_rate_limit_buckets
WHERE organization_id = $1 AND user_id = $2 AND operation = 'device_enrollment_challenge'
`, organizationID, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("stored request count=%d, want capped max+1 count of 3", count)
	}

	// Seed two expired buckets and one live bucket using the database clock.
	if _, err := ownerPool.Exec(ctx, `
INSERT INTO api_rate_limit_buckets
  (organization_id, user_id, operation, window_start, request_count, expires_at)
VALUES
  ($1, $2, $3, clock_timestamp() - interval '3 hours', 1, clock_timestamp() - interval '2 hours'),
  ($1, $2, $4, clock_timestamp() - interval '3 hours', 1, clock_timestamp() - interval '2 hours'),
  ($1, $2, $5, clock_timestamp(), 1, clock_timestamp() + interval '1 hour')
`, organizationID, userID, "cleanup_expired_1_"+suffix, "cleanup_expired_2_"+suffix, "cleanup_live_"+suffix); err != nil {
		t.Fatal(err)
	}

	maintenanceConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	maintenanceConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_rate_limit_maintenance")
		return err
	}
	maintenancePool, err := pgxpool.NewWithConfig(ctx, maintenanceConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer maintenancePool.Close()

	var liveVisible int
	if err := maintenancePool.QueryRow(ctx, "SELECT count(*) FROM api_rate_limit_buckets WHERE operation = $1", "cleanup_live_"+suffix).Scan(&liveVisible); err != nil {
		t.Fatal(err)
	}
	if liveVisible != 0 {
		t.Fatalf("maintenance role can see %d live buckets, want 0", liveVisible)
	}

	runner, err := NewCleanupRunner(maintenancePool, CleanupConfig{
		BatchSize: 1, MaxBatchesPerRun: 1, Interval: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{1, 1, 0} {
		deleted, err := runner.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if deleted != want {
			t.Fatalf("cleanup run %d deleted=%d, want %d", i+1, deleted, want)
		}
	}
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := runner.Run(cancelledCtx); err != nil {
		t.Fatalf("cleanup runner did not stop cleanly on pre-cancelled context: %v", err)
	}
	runCtx, stopRun := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stopRun()
	observedRuns := 0
	if err := runner.RunWithObserver(runCtx, func(deleted int, runErr error) {
		observedRuns++
		if runErr != nil {
			t.Errorf("cleanup observer received error: %v", runErr)
		}
		if deleted < 0 {
			t.Errorf("cleanup observer received negative delete count: %d", deleted)
		}
	}); err != nil {
		t.Fatalf("cleanup runner did not stop cleanly during interval wait: %v", err)
	}
	if observedRuns == 0 {
		t.Fatal("cleanup observer was not called for the immediate run")
	}
	var expiredRemaining, liveRemaining int
	if err := ownerPool.QueryRow(ctx, "SELECT count(*) FROM api_rate_limit_buckets WHERE operation IN ($1, $2)", "cleanup_expired_1_"+suffix, "cleanup_expired_2_"+suffix).Scan(&expiredRemaining); err != nil {
		t.Fatal(err)
	}
	if err := ownerPool.QueryRow(ctx, "SELECT count(*) FROM api_rate_limit_buckets WHERE operation = $1", "cleanup_live_"+suffix).Scan(&liveRemaining); err != nil {
		t.Fatal(err)
	}
	if expiredRemaining != 0 || liveRemaining != 1 {
		t.Fatalf("cleanup result expired_remaining=%d live_remaining=%d, want 0 and 1", expiredRemaining, liveRemaining)
	}
}
