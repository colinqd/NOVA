# INIT-007 — Distributed PostgreSQL Rate Limiting

Status: shared fixed-window limiter and bounded expired-bucket cleanup implemented; thresholds are configurable and not yet production-tuned.

## Keying and algorithm

Counters are keyed by:
- organization_id
- user_id
- operation
- database-derived fixed window start

Every API replica uses the same PostgreSQL table and database clock. An atomic INSERT ... ON CONFLICT increments the counter. The counter is capped at configured max+1, so repeated abuse cannot grow the integer without bound. The request is allowed only when the returned count is within the configured limit.

Prototype defaults:
- device_enrollment_challenge: 5 requests per user/tenant per minute.
- device_enrollment_complete: 10 requests per user/tenant per minute.

These are conservative starting values for tests and must be tuned against expected client retries, enrollment UX, abuse patterns and operational telemetry.

## Failure semantics

- Unknown operation or invalid configuration returns an error.
- PostgreSQL errors fail closed; the HTTP handler returns 503 rate_limiter_unavailable and does not continue enrollment processing.
- Exceeded limit returns 429 rate_limited.
- No fallback to an in-memory limiter is permitted because that would allow replicas to bypass shared limits.

## Retention

Each bucket expires one hour after the end of its window. Migration 0005 adds an expires_at index. Migration 0007 adds a separate NOLOGIN maintenance group that can SELECT/DELETE only rows whose expires_at has passed. CleanupExpired deletes at most 10,000 rows per call using database time and a bounded CTE. CleanupRunner.RunOnce caps each execution at 100 batches (up to 1,000,000 rows at maximum configured batch size); CleanupRunner.Run performs an immediate run and repeats at a configured interval until context cancellation. RunWithObserver reports per-run deleted counts and errors for metrics; database errors are returned to the process supervisor. Cleanup is never performed on the request path. Use one scheduled maintenance worker per database to avoid redundant concurrent cleanup work.

## Limitations and production gates

- This is a per-user/per-tenant limiter, not an IP/global edge DDoS defense.
- Add gateway-level IP and connection protection separately.
- Tune limits and window lengths using telemetry before production.
- Schedule the cleanup worker and add table-retention/oldest-expired-bucket monitoring.
- Validate the dedicated maintenance login and cleanup schedule in the target environment.
