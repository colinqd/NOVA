package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	protocol "github.com/colinqd/NOVA/control-plane/device-enrollment/protocol"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresStoreIntegration(t *testing.T) {
	if os.Getenv("NOVA_TEST_CA_WORKER") == "1" {
		t.Skip("worker workflow isolates queue tests from the store concurrency suite")
	}
	dsn := os.Getenv("NOVA_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NOVA_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}

	principal := createTestPrincipal(t, ctx, pool)
	challenge := newTestChallenge(t, principal)
	created, err := store.CreateChallenge(ctx, challenge, "integration-create-001")
	if err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	if created.ID != challenge.ID || created.Nonce != challenge.Nonce {
		t.Fatal("created challenge does not match persisted challenge")
	}

	loaded, err := store.GetChallenge(ctx, principal, challenge.ID)
	if err != nil {
		t.Fatalf("get challenge: %v", err)
	}
	if loaded.ID != challenge.ID || loaded.Platform != challenge.Platform ||
		loaded.Nonce != challenge.Nonce || loaded.SPKIHash != challenge.SPKIHash ||
		loaded.CSRHash != challenge.CSRHash || string(loaded.SPKIDER) != string(challenge.SPKIDER) {
		t.Fatal("loaded challenge fields do not match persisted values")
	}

	// A retry with the same idempotency key and same request returns the
	// original challenge, even if the caller generated fresh device/key IDs.
	retry := newTestChallenge(t, principal)
	retry.Audience = challenge.Audience
	retry.Platform = challenge.Platform
	retry.SPKIDER = append([]byte(nil), challenge.SPKIDER...)
	retry.SPKIHash = challenge.SPKIHash
	retry.CSRHash = challenge.CSRHash
	retried, err := store.CreateChallenge(ctx, retry, "integration-create-001")
	if err != nil {
		t.Fatalf("idempotent create retry: %v", err)
	}
	if retried.ID != challenge.ID || retried.DeviceID != challenge.DeviceID || retried.Nonce != challenge.Nonce {
		t.Fatal("idempotent retry did not return original challenge")
	}

	conflict := retry
	conflict.ID = newTestID(t)
	conflict.DeviceID = newTestID(t).String()
	conflict.KeyID = newTestID(t).String()
	conflict.CSRHash = sha256.Sum256([]byte("different CSR"))
	if _, err := store.CreateChallenge(ctx, conflict, "integration-create-001"); err != service.ErrIdempotencyConflict {
		t.Fatalf("idempotency conflict: want ErrIdempotencyConflict, got %v", err)
	}

	jobID := newTestID(t)
	if err := store.ConsumeAndEnqueue(ctx, challenge.ID, principal, challenge.SPKIHash, challenge.CSRHash, jobID); err != nil {
		t.Fatalf("consume and enqueue: %v", err)
	}
	if err := store.ConsumeAndEnqueue(ctx, challenge.ID, principal, challenge.SPKIHash, challenge.CSRHash, newTestID(t)); err != service.ErrEnrollmentRejected {
		t.Fatalf("replay: want ErrEnrollmentRejected, got %v", err)
	}
	assertCount(t, ctx, pool, "device_certificate_issuance_jobs", "challenge_id", challenge.ID.String(), 1)
	assertCount(t, ctx, pool, "device_state_events", "request_id", challenge.ID.String(), 1)

	var sequence int64
	if err := pool.QueryRow(ctx, `
SELECT last_sequence FROM organization_device_event_counters WHERE organization_id::text = $1
`, principal.OrganizationID).Scan(&sequence); err != nil {
		t.Fatal(err)
	}
	if sequence != 1 {
		t.Fatalf("first organization event sequence = %d, want 1", sequence)
	}

	// Two concurrent completions for one challenge must yield exactly one
	// successful transaction and one outbox/event pair.
	raceChallenge := newTestChallenge(t, principal)
	if _, err := store.CreateChallenge(ctx, raceChallenge, "integration-race-001"); err != nil {
		t.Fatal(err)
	}
	jobIDs := []service.ID{newTestID(t), newTestID(t)}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(jobID service.ID) {
			defer wg.Done()
			err := store.ConsumeAndEnqueue(ctx, raceChallenge.ID, principal, raceChallenge.SPKIHash, raceChallenge.CSRHash, jobID)
			if err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}(jobIDs[i])
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("concurrent consume successes = %d, want 1", successes)
	}
	assertCount(t, ctx, pool, "device_certificate_issuance_jobs", "challenge_id", raceChallenge.ID.String(), 1)
	assertCount(t, ctx, pool, "device_state_events", "request_id", raceChallenge.ID.String(), 1)
}

func createTestPrincipal(t *testing.T, ctx context.Context, pool *pgxpool.Pool) service.Principal {
	t.Helper()
	suffix := newTestID(t).String()
	var organizationID, userID string
	if err := pool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "enrollment-integration-"+suffix).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO users (email, status)
VALUES ($1, 'active')
RETURNING id::text
`, "enrollment-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO memberships (organization_id, user_id, role, status)
VALUES ($1, $2, 'owner', 'active')
`, organizationID, userID); err != nil {
		t.Fatal(err)
	}
	return service.Principal{OrganizationID: organizationID, UserID: userID}
}

func newTestChallenge(t *testing.T, principal service.Principal) service.Challenge {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	return service.Challenge{
		ID: newTestID(t), Audience: "https://control.example.test",
		OrganizationID: principal.OrganizationID, UserID: principal.UserID,
		Platform: "android", DeviceID: newTestID(t).String(), KeyID: newTestID(t).String(),
		Nonce: nonce, SPKIDER: spki, SPKIHash: sha256.Sum256(spki),
		CSRHash:         sha256.Sum256([]byte(fmt.Sprintf("csr-%s", newTestID(t).String()))),
		Purpose:         protocol.PurposeInitialEnrollment,
		ExpiresAtUnixMS: uint64(time.Now().Add(5 * time.Minute).UnixMilli()),
	}
}

func newTestID(t *testing.T) service.ID {
	t.Helper()
	var id service.ID
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func assertCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, table, column, value string, want int) {
	t.Helper()
	var count int
	query := fmt.Sprintf("SELECT count(*) FROM %s WHERE %s::text = $1", table, column)
	if err := pool.QueryRow(ctx, query, value).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("%s count for %s = %d, want %d", table, value, count, want)
	}
}
