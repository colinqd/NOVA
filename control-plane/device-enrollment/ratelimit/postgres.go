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

const maxCleanupBatchSize = 10000

// CleanupExpired removes at most batchSize expired buckets using database time.
// The pool must use the dedicated nova_rate_limit_maintenance role. That role
// has SELECT/DELETE access only to expired rows; it cannot inspect live counters
// or increment/update rate-limit state.
func CleanupExpired(ctx context.Context, pool *pgxpool.Pool, batchSize int) (int, error) {
	if pool == nil || batchSize < 1 || batchSize > maxCleanupBatchSize {
		return 0, ErrInvalidConfig
	}
	var deleted int
	err := pool.QueryRow(ctx, `
WITH expired AS (
  SELECT ctid
  FROM api_rate_limit_buckets
  WHERE expires_at <= clock_timestamp()
  ORDER BY expires_at
  LIMIT $1
),
deleted AS (
  DELETE FROM api_rate_limit_buckets AS bucket
  USING expired
  WHERE bucket.ctid = expired.ctid
  RETURNING 1
)
SELECT count(*) FROM deleted
`, batchSize).Scan(&deleted)
	if err != nil {
		return 0, fmt.Errorf("clean expired PostgreSQL rate-limit buckets: %w", err)
	}
	return deleted, nil
}

type CleanupConfig struct {
	BatchSize        int
	MaxBatchesPerRun int
	Interval         time.Duration
}

type CleanupRunner struct {
	pool   *pgxpool.Pool
	config CleanupConfig
}

func NewCleanupRunner(pool *pgxpool.Pool, config CleanupConfig) (*CleanupRunner, error) {
	if pool == nil || config.BatchSize < 1 || config.BatchSize > maxCleanupBatchSize ||
		config.MaxBatchesPerRun < 1 || config.MaxBatchesPerRun > 100 ||
		config.Interval < time.Second || config.Interval > 24*time.Hour {
		return nil, ErrInvalidConfig
	}
	return &CleanupRunner{pool: pool, config: config}, nil
}

// RunOnce drains expired buckets in bounded batches. MaxBatchesPerRun caps
// database work so a large backlog cannot monopolize the maintenance worker.
func (r *CleanupRunner) RunOnce(ctx context.Context) (int, error) {
	if r == nil || r.pool == nil {
		return 0, ErrInvalidConfig
	}
	totalDeleted := 0
	for batch := 0; batch < r.config.MaxBatchesPerRun; batch++ {
		deleted, err := CleanupExpired(ctx, r.pool, r.config.BatchSize)
		if err != nil {
			return totalDeleted, err
		}
		totalDeleted += deleted
		if deleted < r.config.BatchSize {
			break
		}
	}
	return totalDeleted, nil
}

// Run executes one cleanup immediately, then repeats at the configured
// interval. It returns on database error so a process supervisor can restart
// it; context cancellation is a normal shutdown.
func (r *CleanupRunner) Run(ctx context.Context) error {
	return r.RunWithObserver(ctx, nil)
}

// RunWithObserver behaves like Run and reports each run's deleted-row count
// and error to observe. The callback executes synchronously on the cleanup
// goroutine and should not block.
func (r *CleanupRunner) RunWithObserver(ctx context.Context, observe func(deleted int, err error)) error {
	if r == nil || r.pool == nil {
		return ErrInvalidConfig
	}
	ticker := time.NewTicker(r.config.Interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return nil
		}
		deleted, err := r.RunOnce(ctx)
		if observe != nil {
			observe(deleted, err)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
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
