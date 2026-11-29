// Package ratelimit provides a cross-replica fixed-window limiter backed by PostgreSQL.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/httpapi"
	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

var (
	ErrInvalidConfig    = errors.New("invalid PostgreSQL rate limiter configuration")
	ErrUnknownOperation = errors.New("rate limit is not configured for operation")
)

type Limit struct {
	MaxRequests int
	Window      time.Duration
}

type PostgresLimiter struct {
	pool   *pgxpool.Pool
	limits map[string]Limit
}

var _ httpapi.RateLimiter = (*PostgresLimiter)(nil)

func DefaultLimits() map[string]Limit {
	return map[string]Limit{
		"device_enrollment_challenge": {MaxRequests: 5, Window: time.Minute},
		"device_enrollment_complete":  {MaxRequests: 10, Window: time.Minute},
	}
}

func NewPostgresLimiter(pool *pgxpool.Pool, limits map[string]Limit) (*PostgresLimiter, error) {
	if pool == nil || len(limits) == 0 {
		return nil, ErrInvalidConfig
	}
	copied := make(map[string]Limit, len(limits))
	for operation, limit := range limits {
		if !validOperation(operation) || limit.MaxRequests < 1 || limit.MaxRequests > 100000 ||
			limit.Window < time.Second || limit.Window > 24*time.Hour {
			return nil, ErrInvalidConfig
		}
		copied[operation] = limit
	}
	return &PostgresLimiter{pool: pool, limits: copied}, nil
}

// Allow atomically increments a shared per-tenant/per-user operation bucket.
// PostgreSQL time determines the fixed window, and the counter is capped at
// max+1 so abusive clients cannot grow a row without bound. DB failures return
// an error; callers must fail closed with 503 rather than bypass the limiter.
func (l *PostgresLimiter) Allow(ctx context.Context, principal service.Principal, operation string) (bool, error) {
	limit, ok := l.limits[operation]
	if !ok {
		return false, fmt.Errorf("%w: %s", ErrUnknownOperation, operation)
	}
	if _, err := service.ParseID(principal.OrganizationID); err != nil {
		return false, ErrInvalidConfig
	}
	if _, err := service.ParseID(principal.UserID); err != nil {
		return false, ErrInvalidConfig
	}

	windowMS := limit.Window.Milliseconds()
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin PostgreSQL rate-limit transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `
SELECT
  set_config('nova.organization_id', $1, true),
  set_config('nova.user_id', $2, true)
`, principal.OrganizationID, principal.UserID); err != nil {
		return false, fmt.Errorf("establish rate-limit tenant context: %w", err)
	}
	var count int
	err = tx.QueryRow(ctx, `
WITH boundary AS (
  SELECT date_bin(
    ($4::double precision * interval '1 millisecond'),
    clock_timestamp(),
    'epoch'::timestamptz
  ) AS window_start
)
INSERT INTO api_rate_limit_buckets (
  organization_id, user_id, operation, window_start, request_count, expires_at
)
SELECT
  $1::uuid, $2::uuid, $3, boundary.window_start, 1,
  boundary.window_start + ($4::double precision * interval '1 millisecond') + interval '1 hour'
FROM boundary
ON CONFLICT (organization_id, user_id, operation, window_start)
DO UPDATE SET
  request_count = LEAST(api_rate_limit_buckets.request_count + 1, $5),
  expires_at = EXCLUDED.expires_at
RETURNING request_count
`, principal.OrganizationID, principal.UserID, operation, windowMS, limit.MaxRequests+1).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("increment PostgreSQL rate-limit bucket: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit PostgreSQL rate-limit bucket: %w", err)
	}
	return count <= limit.MaxRequests, nil
}

func validOperation(operation string) bool {
	if len(operation) == 0 || len(operation) > 64 {
		return false
	}
	for _, r := range operation {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}
