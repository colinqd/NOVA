-- Smoke tests for migration 0006. Run as the PostgreSQL migration owner.
\set ON_ERROR_STOP on

INSERT INTO organizations (id, name, kind, status) VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'rls-tenant-a', 'personal', 'active'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'rls-tenant-b', 'personal', 'active');
INSERT INTO users (id, email, status) VALUES
  ('aaaaaaaa-0000-4000-8000-000000000001', 'rls-a@example.test', 'active'),
  ('bbbbbbbb-0000-4000-8000-000000000002', 'rls-b@example.test', 'active');
INSERT INTO memberships (organization_id, user_id, role, status) VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'aaaaaaaa-0000-4000-8000-000000000001', 'owner', 'active'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'bbbbbbbb-0000-4000-8000-000000000002', 'owner', 'active');
INSERT INTO devices (id, user_id, organization_id, platform, public_key, status) VALUES
  ('aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa', 'aaaaaaaa-0000-4000-8000-000000000001', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'linux', decode('010203', 'hex'), 'active'),
  ('bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb', 'bbbbbbbb-0000-4000-8000-000000000002', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'linux', decode('040506', 'hex'), 'active');
INSERT INTO user_identities (user_id, issuer, subject, status) VALUES
  ('aaaaaaaa-0000-4000-8000-000000000001', 'https://issuer.example.test/', 'rls-a', 'active'),
  ('bbbbbbbb-0000-4000-8000-000000000002', 'https://issuer.example.test/', 'rls-b', 'active');

-- The NOLOGIN guard owner can see only active authorization rows.
SET ROLE nova_authn_guard;
DO $guard$
BEGIN
  IF (SELECT count(*) FROM public.organizations o
      JOIN public.memberships m ON m.organization_id = o.id
      JOIN public.users u ON u.id = m.user_id
      WHERE o.id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        AND m.user_id = 'aaaaaaaa-0000-4000-8000-000000000001'
        AND o.status = 'active' AND m.status = 'active' AND u.status = 'active') <> 1 THEN
    RAISE EXCEPTION 'definer guard cannot see active tenant membership';
  END IF;
END
$guard$;
RESET ROLE;

-- API role: no tenant context sees no tenant rows.
SET ROLE nova_api;
BEGIN;
SELECT set_config('nova.organization_id', '', true);
SELECT set_config('nova.user_id', '', true);
DO $$
BEGIN
  IF (SELECT count(*) FROM devices) <> 0 THEN
    RAISE EXCEPTION 'RLS leak: API role saw devices without tenant context';
  END IF;
END
$$;

-- Tenant A sees only A, and cannot read or write tenant B.
SELECT set_config('nova.organization_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
SELECT set_config('nova.user_id', 'aaaaaaaa-0000-4000-8000-000000000001', true);
DO $$
BEGIN
  IF (SELECT count(*) FROM devices) <> 1 THEN
    RAISE EXCEPTION 'RLS failure: tenant A should see exactly one device';
  END IF;
  IF EXISTS (SELECT 1 FROM devices WHERE id = 'bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb') THEN
    RAISE EXCEPTION 'RLS leak: tenant A saw tenant B device';
  END IF;
  IF current_setting('nova.organization_id', true) IS DISTINCT FROM 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
     OR current_setting('nova.user_id', true) IS DISTINCT FROM 'aaaaaaaa-0000-4000-8000-000000000001' THEN
    RAISE EXCEPTION 'transaction-local tenant GUCs are not set as expected';
  END IF;
  IF NOT public.nova_assert_active_principal(
    'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    'aaaaaaaa-0000-4000-8000-000000000001',
    nullif(current_setting('nova.organization_id', true), '')::uuid,
    nullif(current_setting('nova.user_id', true), '')::uuid
  ) THEN
    RAISE EXCEPTION 'API active-principal guard rejected matching tenant context';
  END IF;
  IF public.nova_assert_active_principal(
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    'bbbbbbbb-0000-4000-8000-000000000002',
    nullif(current_setting('nova.organization_id', true), '')::uuid,
    nullif(current_setting('nova.user_id', true), '')::uuid
  ) THEN
    RAISE EXCEPTION 'API active-principal guard accepted mismatched tenant context';
  END IF;
  BEGIN
    INSERT INTO devices (id, user_id, organization_id, platform, public_key, status)
    VALUES ('aaaaaaaa-2222-4222-8222-aaaaaaaaaaaa',
      'aaaaaaaa-0000-4000-8000-000000000001',
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'linux', decode('070809', 'hex'), 'pending');
    RAISE EXCEPTION 'RLS failure: cross-tenant insert unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$$;
COMMIT;
RESET ROLE;

-- AuthN can resolve a verified subject through a narrowly scoped function,
-- but cannot read identity, user or membership tables directly.
SET ROLE nova_authn;
DO $authn$
DECLARE
  resolved_user UUID;
BEGIN
  SELECT user_id INTO resolved_user
  FROM public.nova_resolve_oidc_principal(
    'https://issuer.example.test/', 'rls-a',
    'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
  );
  IF resolved_user IS DISTINCT FROM 'aaaaaaaa-0000-4000-8000-000000000001'::uuid THEN
    RAISE EXCEPTION 'AuthN security-definer resolver returned the wrong user';
  END IF;
  BEGIN
    PERFORM 1 FROM user_identities;
    RAISE EXCEPTION 'AuthN unexpectedly has direct identity-table access';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$authn$;
RESET ROLE;

-- Maintenance can inspect/delete expired buckets only, never live counters.
INSERT INTO api_rate_limit_buckets
  (organization_id, user_id, operation, window_start, request_count, expires_at)
VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   'aaaaaaaa-0000-4000-8000-000000000001',
   'cleanup_expired', clock_timestamp() - interval '3 hours', 1, clock_timestamp() - interval '2 hours'),
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   'aaaaaaaa-0000-4000-8000-000000000001',
   'cleanup_live', clock_timestamp(), 1, clock_timestamp() + interval '1 hour');

SET ROLE nova_rate_limit_maintenance;
DO $maintenance$
BEGIN
  IF (SELECT count(*) FROM api_rate_limit_buckets WHERE operation = 'cleanup_expired') <> 1 THEN
    RAISE EXCEPTION 'maintenance role cannot see expired bucket';
  END IF;
  IF (SELECT count(*) FROM api_rate_limit_buckets WHERE operation = 'cleanup_live') <> 0 THEN
    RAISE EXCEPTION 'maintenance role can see live bucket';
  END IF;
  DELETE FROM api_rate_limit_buckets WHERE operation IN ('cleanup_expired', 'cleanup_live');
END
$maintenance$;
RESET ROLE;

DO $maintenance_check$
BEGIN
  IF EXISTS (SELECT 1 FROM api_rate_limit_buckets WHERE operation = 'cleanup_expired') THEN
    RAISE EXCEPTION 'maintenance role failed to delete expired bucket';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM api_rate_limit_buckets WHERE operation = 'cleanup_live') THEN
    RAISE EXCEPTION 'maintenance role deleted a live bucket';
  END IF;
END
$maintenance_check$;

-- The rate limiter can access only the current organization/user bucket.
SET ROLE nova_rate_limiter;
BEGIN;
SELECT set_config('nova.organization_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
SELECT set_config('nova.user_id', 'aaaaaaaa-0000-4000-8000-000000000001', true);
INSERT INTO api_rate_limit_buckets
  (organization_id, user_id, operation, window_start, request_count, expires_at)
VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   'aaaaaaaa-0000-4000-8000-000000000001',
   'rls-smoke', date_bin('1 minute', clock_timestamp(), 'epoch'::timestamptz), 1,
   date_bin('1 minute', clock_timestamp(), 'epoch'::timestamptz) + interval '2 hours');
DO $$
BEGIN
  IF (SELECT count(*) FROM api_rate_limit_buckets WHERE operation = 'rls-smoke') <> 1 THEN
    RAISE EXCEPTION 'rate limiter cannot see own bucket';
  END IF;
  BEGIN
    INSERT INTO api_rate_limit_buckets
      (organization_id, user_id, operation, window_start, request_count, expires_at)
    VALUES
      ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
       'bbbbbbbb-0000-4000-8000-000000000002',
       'rls-smoke', date_bin('1 minute', clock_timestamp(), 'epoch'::timestamptz), 1,
       date_bin('1 minute', clock_timestamp(), 'epoch'::timestamptz) + interval '2 hours');
    RAISE EXCEPTION 'RLS failure: cross-tenant rate bucket insert succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$$;
COMMIT;
RESET ROLE;

-- Worker queue is intentionally cross-tenant, but API cannot select it.
SET ROLE nova_ca_worker;
DO $$
BEGIN
  IF (SELECT count(*) FROM devices) <> 2 THEN
    RAISE EXCEPTION 'CA worker should see both tenant devices';
  END IF;
END
$$;
RESET ROLE;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname IN ('nova_api', 'nova_authn', 'nova_ca_worker', 'nova_rate_limiter', 'nova_authn_guard', 'nova_rate_limit_maintenance')
      AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole)
  ) THEN
    RAISE EXCEPTION 'runtime role has a privileged PostgreSQL attribute';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname IN ('nova_api', 'nova_authn', 'nova_ca_worker', 'nova_rate_limiter', 'nova_rate_limit_maintenance')
      AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'runtime group role must not have LOGIN';
  END IF;
END
$$;
