-- INIT-007: bounded cleanup of expired distributed rate-limit buckets.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_roles WHERE rolname = 'nova_rate_limit_maintenance'
  ) THEN
    CREATE ROLE nova_rate_limit_maintenance
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE nova_rate_limit_maintenance
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

GRANT USAGE ON SCHEMA public TO nova_rate_limit_maintenance;
REVOKE ALL ON api_rate_limit_buckets FROM nova_rate_limit_maintenance;
GRANT SELECT, DELETE ON api_rate_limit_buckets TO nova_rate_limit_maintenance;

-- The maintenance role can see and delete only already-expired buckets.
-- It has no INSERT or UPDATE privileges and cannot inspect live counters.
CREATE POLICY rate_limit_maintenance_select ON api_rate_limit_buckets
  FOR SELECT TO nova_rate_limit_maintenance
  USING (expires_at <= clock_timestamp());

CREATE POLICY rate_limit_maintenance_delete ON api_rate_limit_buckets
  FOR DELETE TO nova_rate_limit_maintenance
  USING (expires_at <= clock_timestamp());

COMMENT ON ROLE nova_rate_limit_maintenance IS
  'NOLOGIN maintenance group. A dedicated cleanup login may inherit only bounded DELETE/SELECT access to expired rate-limit buckets; no live counters are visible.';

COMMIT;
