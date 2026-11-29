package ratelimit

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresRateLimiterSharesAtomicFixedWindowCounters(t *testing.T) {
	if os.Getenv("NOVA_TEST_RATE_LIMITER") != "1" {
		t.Skip("set NOVA_TEST_RATE_LIMITER=1 after applying migration 0005")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	suffix := time.Now().UTC().Format("20060102150405.000000000")
	var organizationID, userID string
	if err := pool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "rate-limit-"+suffix).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO users (email, status)
VALUES ($1, 'active')
RETURNING id::text
`, "rate-limit-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatal(err)
	}

	limiter, err := NewPostgresLimiter(pool, map[string]Limit{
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
	if err := pool.QueryRow(ctx, `
SELECT request_count
FROM api_rate_limit_buckets
WHERE organization_id = $1 AND user_id = $2 AND operation = 'device_enrollment_challenge'
`, organizationID, userID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("stored request count=%d, want capped max+1 count of 3", count)
	}
}
