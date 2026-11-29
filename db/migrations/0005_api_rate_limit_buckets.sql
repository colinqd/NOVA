-- INIT-007: shared PostgreSQL fixed-window rate-limit buckets.
-- Counters are shared across API replicas and use the database clock.
BEGIN;

CREATE TABLE api_rate_limit_buckets (
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
  window_start TIMESTAMPTZ NOT NULL,
  request_count INTEGER NOT NULL CHECK (request_count >= 1),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (organization_id, user_id, operation, window_start),
  CONSTRAINT api_rate_limit_bucket_expiry_check CHECK (expires_at > window_start)
);

CREATE INDEX api_rate_limit_buckets_expiry_idx
  ON api_rate_limit_buckets(expires_at);

COMMENT ON TABLE api_rate_limit_buckets IS
  'Shared fixed-window API rate-limit counters. Use database time and periodically delete rows after expires_at.';
COMMENT ON COLUMN api_rate_limit_buckets.request_count IS
  'Counter is capped at configured limit + 1 to prevent unbounded growth during abuse.';

COMMIT;
