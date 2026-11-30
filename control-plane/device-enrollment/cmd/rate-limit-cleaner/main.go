package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/colinqd/NOVA/control-plane/device-enrollment/ratelimit"
)

const (
	databaseURLEnv = "NOVA_RATE_LIMIT_MAINTENANCE_DATABASE_URL"
	batchSizeEnv   = "NOVA_RATE_LIMIT_CLEANUP_BATCH_SIZE"
	maxBatchesEnv  = "NOVA_RATE_LIMIT_CLEANUP_MAX_BATCHES"
	intervalEnv    = "NOVA_RATE_LIMIT_CLEANUP_INTERVAL"
)

type config struct {
	databaseURL string
	batchSize   int
	maxBatches  int
	interval    time.Duration
}

func loadConfig(getenv func(string) string) (config, error) {
	databaseURL := strings.TrimSpace(getenv(databaseURLEnv))
	if databaseURL == "" {
		return config{}, fmt.Errorf("%s is required", databaseURLEnv)
	}
	batchSize, err := intEnv(getenv, batchSizeEnv, 500, 1, 10000)
	if err != nil {
		return config{}, err
	}
	maxBatches, err := intEnv(getenv, maxBatchesEnv, 20, 1, 100)
	if err != nil {
		return config{}, err
	}
	interval, err := durationEnv(getenv, intervalEnv, 5*time.Minute, time.Second, 24*time.Hour)
	if err != nil {
		return config{}, err
	}
	return config{
		databaseURL: databaseURL,
		batchSize:   batchSize,
		maxBatches:  maxBatches,
		interval:    interval,
	}, nil
}

func intEnv(getenv func(string) string, name string, fallback, min, max int) (int, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", name, min, max)
	}
	return value, nil
}

func durationEnv(getenv func(string) string, name string, fallback, min, max time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", name, min, max)
	}
	return value, nil
}

func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	poolConfig, err := pgxpool.ParseConfig(cfg.databaseURL)
	if err != nil {
		return errors.New("invalid maintenance database URL")
	}
	poolConfig.MaxConns = 2
	poolConfig.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return fmt.Errorf("create maintenance database pool: %w", err)
	}
	defer pool.Close()

	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	defer cancelPing()
	if err := pool.Ping(pingCtx); err != nil {
		return fmt.Errorf("connect to maintenance database: %w", err)
	}
	if err := verifyMaintenanceRole(pingCtx, pool); err != nil {
		return err
	}

	runner, err := ratelimit.NewCleanupRunner(pool, ratelimit.CleanupConfig{
		BatchSize:        cfg.batchSize,
		MaxBatchesPerRun: cfg.maxBatches,
		Interval:         cfg.interval,
	})
	if err != nil {
		return fmt.Errorf("configure rate-limit cleanup runner: %w", err)
	}
	logger.Info("rate-limit cleanup worker started",
		"batch_size", cfg.batchSize,
		"max_batches_per_run", cfg.maxBatches,
		"interval", cfg.interval.String(),
	)
	return runner.RunWithObserver(ctx, func(deleted int, runErr error) {
		if runErr != nil {
			logger.Error("rate-limit cleanup run failed", "deleted_buckets", deleted, "error", runErr)
			return
		}
		logger.Info("rate-limit cleanup run completed", "deleted_buckets", deleted)
	})
}

func verifyMaintenanceRole(ctx context.Context, pool *pgxpool.Pool) error {
	var roleName string
	var isSuperuser, bypassRLS, hasMaintenanceRole bool
	err := pool.QueryRow(ctx, `
SELECT
  role.rolname,
  role.rolsuper,
  role.rolbypassrls,
  pg_has_role(role.oid, 'nova_rate_limit_maintenance', 'USAGE')
FROM pg_roles AS role
WHERE role.rolname = current_user
`).Scan(&roleName, &isSuperuser, &bypassRLS, &hasMaintenanceRole)
	if err != nil {
		return fmt.Errorf("verify cleanup database role: %w", err)
	}
	if isSuperuser || bypassRLS || !hasMaintenanceRole {
		return fmt.Errorf("database role %q must inherit nova_rate_limit_maintenance and must not be SUPERUSER or BYPASSRLS", roleName)
	}
	return nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		logger.Error("invalid rate-limit cleanup configuration", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("rate-limit cleanup worker stopped", "error", err)
		os.Exit(1)
	}
}
