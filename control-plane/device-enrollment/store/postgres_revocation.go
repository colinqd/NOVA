package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/revocation"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

var _ revocation.Store = (*PostgresStore)(nil)

// RevokeDevice calls the constrained SECURITY DEFINER operation inside the
// same transaction that carries the verified tenant context. Runtime API
// credentials never receive direct UPDATE rights on certificate lifecycle rows.
func (s *PostgresStore) RevokeDevice(
	ctx context.Context,
	principal service.Principal,
	deviceID service.ID,
	reasonCode string,
	requestID string,
	idempotencyKey string,
) (revocation.Result, error) {
	tx, err := beginTenantTx(ctx, s.pool, principal)
	if err != nil {
		return revocation.Result{}, service.ErrEnrollmentRejected
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var result revocation.Result
	err = tx.QueryRow(ctx, `
SELECT event_sequence, changed
FROM public.nova_revoke_device($1, $2, $3, $4, $5, $6)
`, principal.OrganizationID, principal.UserID, uuidFromID(deviceID),
		reasonCode, requestID, idempotencyKey).Scan(&result.EventSequence, &result.Changed)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case "42501", "22023":
				return revocation.Result{}, service.ErrEnrollmentRejected
			case "P0001":
				return revocation.Result{}, revocation.ErrIdempotencyConflict
			}
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return revocation.Result{}, service.ErrEnrollmentRejected
		}
		return revocation.Result{}, fmt.Errorf("revoke device in PostgreSQL: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return revocation.Result{}, fmt.Errorf("commit device revocation: %w", err)
	}
	return result, nil
}
