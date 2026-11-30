package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/revocation"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresDeviceRevocationIntegration(t *testing.T) {
	if os.Getenv("NOVA_TEST_REVOCATION") != "1" {
		t.Skip("set NOVA_TEST_REVOCATION=1 after applying migration 0008")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	ownerPool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerPool.Close()
	if err := ownerPool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	apiConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	apiConfig.MaxConns = 4
	apiConfig.MinConns = 4
	apiConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_api")
		return err
	}
	apiPool, err := pgxpool.NewWithConfig(ctx, apiConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer apiPool.Close()

	store, err := NewPostgresStore(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := revocation.New(store)
	if err != nil {
		t.Fatal(err)
	}

	principal := createTestPrincipal(t, ctx, ownerPool)
	deviceID := createRevocableDevice(t, ctx, ownerPool, principal, "revocation-main", true)
	result, err := svc.RevokeDevice(ctx, principal, deviceID, "lost_device", "request-revoke-1", "revoke-key-1")
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	if result.EventSequence < 1 || !result.Changed {
		t.Fatalf("revocation result=%+v, want changed event", result)
	}
	assertRevokedDeviceState(t, ctx, ownerPool, principal.OrganizationID, deviceID)

	retry, err := svc.RevokeDevice(ctx, principal, deviceID, "lost_device", "request-revoke-1", "revoke-key-1")
	if err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
	if retry.EventSequence != result.EventSequence || retry.Changed {
		t.Fatalf("idempotent result=%+v, original=%+v", retry, result)
	}

	if _, err := svc.RevokeDevice(ctx, principal, deviceID, "admin_action", "request-revoke-1", "revoke-key-1"); !errors.Is(err, revocation.ErrIdempotencyConflict) {
		t.Fatalf("same key with changed reason error=%v, want conflict", err)
	}

	otherDeviceID := createRevocableDevice(t, ctx, ownerPool, principal, "revocation-other", false)
	if _, err := svc.RevokeDevice(ctx, principal, otherDeviceID, "admin_action", "request-revoke-2", "revoke-key-1"); !errors.Is(err, revocation.ErrIdempotencyConflict) {
		t.Fatalf("cross-device idempotency reuse error=%v, want conflict", err)
	}

	// A normal member cannot revoke another member's device.
	var otherUserID string
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO users (email, status) VALUES ($1, 'active') RETURNING id::text
`, fmt.Sprintf("revocation-member-%d@example.test", time.Now().UnixNano())).Scan(&otherUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerPool.Exec(ctx, `
INSERT INTO memberships (organization_id, user_id, role, status)
VALUES ($1, $2, 'member', 'active')
`, principal.OrganizationID, otherUserID); err != nil {
		t.Fatal(err)
	}
	memberPrincipal := service.Principal{OrganizationID: principal.OrganizationID, UserID: otherUserID}
	if _, err := svc.RevokeDevice(ctx, memberPrincipal, otherDeviceID, "admin_action", "request-member", "member-key"); !errors.Is(err, service.ErrEnrollmentRejected) {
		t.Fatalf("cross-user member revocation error=%v, want rejected", err)
	}

	// Organization admins may revoke another member's device.
	var adminUserID string
	if err := ownerPool.QueryRow(ctx, `
INSERT INTO users (email, status) VALUES ($1, 'active') RETURNING id::text
`, fmt.Sprintf("revocation-admin-%d@example.test", time.Now().UnixNano())).Scan(&adminUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerPool.Exec(ctx, `
INSERT INTO memberships (organization_id, user_id, role, status)
VALUES ($1, $2, 'admin', 'active')
`, principal.OrganizationID, adminUserID); err != nil {
		t.Fatal(err)
	}
	adminPrincipal := service.Principal{OrganizationID: principal.OrganizationID, UserID: adminUserID}
	adminResult, err := svc.RevokeDevice(ctx, adminPrincipal, otherDeviceID, "admin_action", "request-admin", "admin-key")
	if err != nil || !adminResult.Changed {
		t.Fatalf("admin revocation result=%+v error=%v", adminResult, err)
	}

	// A principal from a different tenant cannot target the device.
	otherTenant := createTestPrincipal(t, ctx, ownerPool)
	if _, err := svc.RevokeDevice(ctx, otherTenant, otherDeviceID, "admin_action", "request-cross-tenant", "cross-tenant-key"); !errors.Is(err, service.ErrEnrollmentRejected) {
		t.Fatalf("cross-tenant revocation error=%v, want rejected", err)
	}

	// Concurrent retries with the same idempotency key converge on one event.
	raceDeviceID := createRevocableDevice(t, ctx, ownerPool, principal, "revocation-race", false)
	var wg sync.WaitGroup
	results := make([]revocation.Result, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = svc.RevokeDevice(ctx, principal, raceDeviceID,
				"suspected_compromise", "request-race", "race-key")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent revoke %d: %v", i, err)
		}
	}
	if results[0].EventSequence != results[1].EventSequence ||
		results[0].Changed == results[1].Changed {
		t.Fatalf("concurrent results=%+v, %+v; want same sequence and one state transition", results[0], results[1])
	}

	// Transaction-local tenant GUCs must not survive any pooled transaction.
	// Acquire all four connections simultaneously so each pool connection is checked.
	connections := make([]*pgxpool.Conn, 0, 4)
	for i := 0; i < 4; i++ {
		conn, err := apiPool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, conn)
	}
	for _, conn := range connections {
		var leaked string
		if err := conn.QueryRow(ctx, "SELECT COALESCE(current_setting('nova.organization_id', true), '')").Scan(&leaked); err != nil {
			t.Fatal(err)
		}
		if leaked != "" {
			t.Fatalf("tenant context leaked into pooled connection: %q", leaked)
		}
		conn.Release()
	}

	// Runtime API credentials receive EXECUTE on the revocation function, not
	// direct UPDATE privileges on credential lifecycle tables.
	if _, err := apiPool.Exec(ctx, "UPDATE devices SET status = 'revoked'"); err == nil {
		t.Fatal("nova_api unexpectedly has direct UPDATE privilege on devices")
	}
	forgeTx, err := apiPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forgeTx.Exec(ctx, `
SELECT set_config('nova.organization_id', $1, true),
       set_config('nova.user_id', $2, true)
`, principal.OrganizationID, principal.UserID); err != nil {
		_ = forgeTx.Rollback(ctx)
		t.Fatal(err)
	}
	_, forgeErr := forgeTx.Exec(ctx, `
INSERT INTO device_state_events (
  organization_id, device_id, sequence, actor_user_id, action,
  reason_code, request_id, idempotency_key
)
VALUES ($1, $2, 999999, $3, 'device_revoked', 'admin_action', 'forged-request', 'forged-key')
`, principal.OrganizationID, deviceID, principal.UserID)
	_ = forgeTx.Rollback(ctx)
	if forgeErr == nil {
		t.Fatal("nova_api unexpectedly forged a device_revoked event outside the lifecycle guard")
	}
}

func createRevocableDevice(t *testing.T, ctx context.Context, pool *pgxpool.Pool, principal service.Principal, suffix string, includePendingJob bool) string {
	t.Helper()
	var deviceID, keyID, challengeID string
	spki := []byte{0x30, 0x01, 0x00}
	spkiDigest := sha256.Sum256([]byte(suffix))
	spkiHash := spkiDigest[:]
	nonce := make([]byte, 32)
	nonce[0] = 1
	csrHash := make([]byte, 32)
	csrHash[0] = 2
	now := time.Now().UTC()

	if err := pool.QueryRow(ctx, `
INSERT INTO devices (user_id, organization_id, platform, public_key, status)
VALUES ($1, $2, 'linux', $3, 'active')
RETURNING id::text
`, principal.UserID, principal.OrganizationID, spki).Scan(&deviceID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO device_keys (
  device_id, organization_id, spki_der, spki_sha256, algorithm, status, activated_at
)
VALUES ($1, $2, $3, $4, 'ecdsa-p256-sha256', 'active', clock_timestamp())
RETURNING id::text
`, deviceID, principal.OrganizationID, spki, spkiHash).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO device_enrollment_challenges (
  organization_id, user_id, device_id, key_id, audience, nonce, spki_sha256,
  csr_sha256, purpose, idempotency_key, expires_at, consumed_at
)
VALUES ($1, $2, $3, $4, 'https://control.example.test', $5, $6, $7, 1, $8,
        clock_timestamp() + interval '5 minutes', CASE WHEN $9 THEN clock_timestamp() ELSE NULL END)
RETURNING challenge_id::text
`, principal.OrganizationID, principal.UserID, deviceID, keyID, nonce, spkiHash,
		csrHash, "revoke-"+suffix, includePendingJob).Scan(&challengeID); err != nil {
		t.Fatal(err)
	}
	if includePendingJob {
		if _, err := pool.Exec(ctx, `
INSERT INTO device_certificate_issuance_jobs (challenge_id, status)
VALUES ($1, 'pending')
`, challengeID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
INSERT INTO device_certificates (
  challenge_id, device_id, key_id, organization_id, issuer_id, serial_number,
  certificate_der, profile_version, not_before, not_after, status
)
VALUES ($1, $2, $3, $4, 'test-issuer', $5, $6, 'nova-device-client-v1',
        $7, $8, 'active')
`, challengeID, deviceID, keyID, principal.OrganizationID,
			fmt.Sprintf("%d", time.Now().UnixNano()), []byte{0x30, 0x00},
			now.Add(-time.Hour), now.Add(24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	return deviceID
}

func assertRevokedDeviceState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, organizationID, deviceID string) {
	t.Helper()
	var deviceStatus, keyStatus, certificateStatus, jobStatus string
	var challengeConsumed bool
	if err := pool.QueryRow(ctx, `
SELECT d.status, k.status, cert.status, j.status, c.consumed_at IS NOT NULL
FROM devices d
JOIN device_keys k ON k.device_id = d.id AND k.organization_id = d.organization_id
JOIN device_certificates cert ON cert.device_id = d.id AND cert.organization_id = d.organization_id
JOIN device_certificate_issuance_jobs j ON j.challenge_id = cert.challenge_id
JOIN device_enrollment_challenges c ON c.challenge_id = j.challenge_id
WHERE d.id = $1 AND d.organization_id = $2
`, deviceID, organizationID).Scan(&deviceStatus, &keyStatus, &certificateStatus, &jobStatus, &challengeConsumed); err != nil {
		t.Fatal(err)
	}
	if deviceStatus != "revoked" || keyStatus != "revoked" || certificateStatus != "revoked" ||
		jobStatus != "terminal_failed" || !challengeConsumed {
		t.Fatalf("device=%s key=%s cert=%s job=%s challengeConsumed=%v",
			deviceStatus, keyStatus, certificateStatus, jobStatus, challengeConsumed)
	}
	var eventCount int
	if err := pool.QueryRow(ctx, `
SELECT count(*) FROM device_state_events
WHERE organization_id = $1 AND device_id = $2 AND action = 'device_revoked'
`, organizationID, deviceID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount != 1 {
		t.Fatalf("device_revoked event count=%d, want 1", eventCount)
	}
}
