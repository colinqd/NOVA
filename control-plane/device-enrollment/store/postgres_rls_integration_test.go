package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresStoreUsesTenantRLSContext(t *testing.T) {
	if os.Getenv("NOVA_TEST_RLS") != "1" {
		t.Skip("set NOVA_TEST_RLS=1 after applying migration 0006")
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

	principal := createTestPrincipal(t, ctx, ownerPool)
	otherPrincipal := createTestPrincipal(t, ctx, ownerPool)

	apiConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	apiConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_api")
		return err
	}
	apiPool, err := pgxpool.NewWithConfig(ctx, apiConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer apiPool.Close()

	// An unset transaction-local tenant context must fail closed even when a
	// pooled connection is reused after a previous request.
	var visible int
	if err := apiPool.QueryRow(ctx, "SELECT count(*) FROM devices").Scan(&visible); err != nil {
		t.Fatal(err)
	}
	if visible != 0 {
		t.Fatalf("API role saw %d devices without tenant context, want 0", visible)
	}

	apiStore, err := NewPostgresStore(apiPool)
	if err != nil {
		t.Fatal(err)
	}
	challenge := newTestChallenge(t, principal)
	if _, err := apiStore.CreateChallenge(ctx, challenge, "rls-store-create"); err != nil {
		t.Fatalf("tenant-scoped challenge create failed: %v", err)
	}
	if _, err := apiStore.GetChallenge(ctx, otherPrincipal, challenge.ID); err == nil {
		t.Fatal("cross-tenant challenge read unexpectedly succeeded")
	}
	if _, err := apiStore.GetChallenge(ctx, principal, challenge.ID); err != nil {
		t.Fatalf("owner challenge read failed: %v", err)
	}
	jobID := newTestID(t)
	if err := apiStore.ConsumeAndEnqueue(ctx, challenge.ID, principal, challenge.SPKIHash, challenge.CSRHash, jobID); err != nil {
		t.Fatalf("tenant-scoped challenge consume failed: %v", err)
	}
	defer func() {
		_, _ = ownerPool.Exec(context.Background(), "DELETE FROM device_certificate_issuance_jobs WHERE id = $1", uuidFromID(jobID))
	}()

	// The owner connection sees the committed outbox row, while the API role
	// has no SELECT grant on the queue and cannot claim work.
	assertCount(t, ctx, ownerPool, "device_certificate_issuance_jobs", "challenge_id", challenge.ID.String(), 1)
	var tenantRows int
	if err := apiPool.QueryRow(ctx, "SELECT count(*) FROM devices").Scan(&tenantRows); err != nil {
		t.Fatal(err)
	}
	if tenantRows != 0 {
		t.Fatalf("transaction-local tenant context leaked into the pooled connection; visible devices=%d", tenantRows)
	}
}
