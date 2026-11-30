package ratelimit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/service"
)

func TestNewPostgresLimiterValidatesConfiguration(t *testing.T) {
	if _, err := NewPostgresLimiter(nil, DefaultLimits()); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil pool error=%v", err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://nova:nova@127.0.0.1:1/nova?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cases := []map[string]Limit{
		nil,
		map[string]Limit{"Bad Operation": {MaxRequests: 1, Window: time.Minute}},
		map[string]Limit{"challenge": {MaxRequests: 0, Window: time.Minute}},
		map[string]Limit{"challenge": {MaxRequests: 1, Window: time.Millisecond}},
		map[string]Limit{"challenge": {MaxRequests: 1, Window: 25 * time.Hour}},
	}
	for _, limits := range cases {
		if _, err := NewPostgresLimiter(pool, limits); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid limits %v error=%v", limits, err)
		}
	}
	if _, err := NewPostgresLimiter(pool, DefaultLimits()); err != nil {
		t.Fatalf("default limits rejected: %v", err)
	}
}

func TestNewCleanupRunnerValidatesConfiguration(t *testing.T) {
	if _, err := NewCleanupRunner(nil, CleanupConfig{
		BatchSize: 1, MaxBatchesPerRun: 1, Interval: time.Minute,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil pool error=%v", err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://nova:nova@127.0.0.1:1/nova?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cases := []CleanupConfig{
		{BatchSize: 0, MaxBatchesPerRun: 1, Interval: time.Minute},
		{BatchSize: maxCleanupBatchSize + 1, MaxBatchesPerRun: 1, Interval: time.Minute},
		{BatchSize: 1, MaxBatchesPerRun: 0, Interval: time.Minute},
		{BatchSize: 1, MaxBatchesPerRun: 1001, Interval: time.Minute},
		{BatchSize: 1, MaxBatchesPerRun: 1, Interval: time.Millisecond},
		{BatchSize: 1, MaxBatchesPerRun: 1, Interval: 25 * time.Hour},
	}
	for _, config := range cases {
		if _, err := NewCleanupRunner(pool, config); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid cleanup config %+v error=%v", config, err)
		}
	}
	if _, err := NewCleanupRunner(pool, CleanupConfig{
		BatchSize: 100, MaxBatchesPerRun: 3, Interval: time.Minute,
	}); err != nil {
		t.Fatalf("valid cleanup config rejected: %v", err)
	}
}

func TestCleanupExpiredValidatesBatchBounds(t *testing.T) {
	if _, err := CleanupExpired(context.Background(), nil, 1); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil pool error=%v", err)
	}
	pool, err := pgxpool.New(context.Background(), "postgres://nova:nova@127.0.0.1:1/nova?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, batchSize := range []int{0, -1, maxCleanupBatchSize + 1} {
		if _, err := CleanupExpired(context.Background(), pool, batchSize); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("batch size %d error=%v", batchSize, err)
		}
	}
}

func TestAllowRejectsUnknownOperationAndInvalidPrincipal(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nova:nova@127.0.0.1:1/nova?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	limiter, err := NewPostgresLimiter(pool, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	principal := service.Principal{
		OrganizationID: "11111111-1111-4111-8111-111111111111",
		UserID:         "22222222-2222-4222-8222-222222222222",
	}
	if _, err := limiter.Allow(context.Background(), principal, "unconfigured"); !errors.Is(err, ErrUnknownOperation) {
		t.Fatalf("unknown operation error=%v", err)
	}
	principal.UserID = "not-a-uuid"
	if _, err := limiter.Allow(context.Background(), principal, "device_enrollment_challenge"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid principal error=%v", err)
	}
}
