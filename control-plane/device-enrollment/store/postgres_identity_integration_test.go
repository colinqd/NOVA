package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestPostgresOIDCPrincipalResolution(t *testing.T) {
	if os.Getenv("NOVA_TEST_OIDC_RESOLVER") != "1" {
		t.Skip("set NOVA_TEST_OIDC_RESOLVER=1 after applying migration 0004")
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
	persistence, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}

	authnConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	authnConfig.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE nova_authn")
		return err
	}
	authnPool, err := pgxpool.NewWithConfig(ctx, authnConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer authnPool.Close()
	persistence, err = NewPostgresStore(authnPool)
	if err != nil {
		t.Fatal(err)
	}

	suffix := time.Now().UTC().Format("20060102150405.000000000")
	var organizationID, otherOrganizationID, userID string
	if err := pool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "oidc-resolver-"+suffix).Scan(&organizationID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO organizations (name, kind, status)
VALUES ($1, 'personal', 'active')
RETURNING id::text
`, "oidc-resolver-other-"+suffix).Scan(&otherOrganizationID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
INSERT INTO users (email, status)
VALUES ($1, 'active')
RETURNING id::text
`, "oidc-resolver-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO memberships (organization_id, user_id, role, status)
VALUES ($1, $2, 'owner', 'active')
`, organizationID, userID); err != nil {
		t.Fatal(err)
	}
	issuer := "https://idp.example.test/"
	subject := "opaque-subject-" + suffix
	if _, err := pool.Exec(ctx, `
INSERT INTO user_identities (user_id, issuer, subject, status)
VALUES ($1, $2, $3, 'active')
`, userID, issuer, subject); err != nil {
		t.Fatal(err)
	}

	principal, err := persistence.ResolvePrincipal(ctx, issuer, subject, organizationID)
	if err != nil {
		t.Fatal(err)
	}
	if principal.OrganizationID != organizationID || principal.UserID != userID {
		t.Fatalf("resolved principal mismatch: %+v", principal)
	}
	if _, err := persistence.ResolvePrincipal(ctx, issuer, subject, otherOrganizationID); !errors.Is(err, service.ErrEnrollmentRejected) {
		t.Fatalf("identity without tenant membership must be rejected, got %v", err)
	}

	if _, err := pool.Exec(ctx, `
UPDATE user_identities SET status = 'revoked', revoked_at = clock_timestamp()
WHERE issuer = $1 AND subject = $2
`, issuer, subject); err != nil {
		t.Fatal(err)
	}
	if _, err := persistence.ResolvePrincipal(ctx, issuer, subject, organizationID); !errors.Is(err, service.ErrEnrollmentRejected) {
		t.Fatalf("revoked identity must be rejected, got %v", err)
	}
}
