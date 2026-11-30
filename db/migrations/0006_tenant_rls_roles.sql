-- INIT-007: tenant row-level security and least-privilege runtime roles.
--
-- Roles are NOLOGIN groups. Deployment provisions separate LOGIN principals
-- and grants them membership in exactly one runtime group. The migration
-- executor must have CREATEROLE; it must never be used by the application.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_api') THEN
    CREATE ROLE nova_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_authn') THEN
    CREATE ROLE nova_authn NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_ca_worker') THEN
    CREATE ROLE nova_ca_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_rate_limiter') THEN
    CREATE ROLE nova_rate_limiter NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_authn_guard') THEN
    CREATE ROLE nova_authn_guard NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE nova_api NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE nova_authn NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE nova_ca_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE nova_rate_limiter NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE nova_authn_guard NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM nova_api, nova_authn, nova_ca_worker, nova_rate_limiter, nova_authn_guard;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM nova_api, nova_authn, nova_ca_worker, nova_rate_limiter, nova_authn_guard;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO nova_api, nova_authn, nova_ca_worker, nova_rate_limiter, nova_authn_guard;

-- AuthN resolves verified (issuer, subject) to an active NOVA user and
-- membership before an API transaction has established tenant context.
GRANT SELECT, UPDATE (created_at) ON user_identities, users, memberships, organizations TO nova_authn_guard;
GRANT SELECT, INSERT ON devices, device_keys TO nova_api;
GRANT SELECT, INSERT, UPDATE ON device_enrollment_challenges TO nova_api;
GRANT INSERT ON device_state_events TO nova_api;
GRANT SELECT, INSERT, UPDATE ON organization_device_event_counters TO nova_api;
GRANT INSERT ON device_certificate_issuance_jobs TO nova_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON api_rate_limit_buckets TO nova_rate_limiter;

-- The CA worker operates from a cross-tenant outbox queue. It receives only
-- the tables needed to claim jobs, issue certificates and activate devices.
GRANT SELECT, UPDATE ON device_certificate_issuance_jobs TO nova_ca_worker;
GRANT SELECT, INSERT ON device_certificates, device_state_events TO nova_ca_worker;
GRANT SELECT, INSERT, UPDATE ON devices, device_keys,
  device_enrollment_challenges, organization_device_event_counters TO nova_ca_worker;
GRANT SELECT ON organizations, nodes, node_revocation_cursors TO nova_ca_worker;
GRANT UPDATE ON node_revocation_cursors TO nova_ca_worker;

-- Tenant-scoped tables. FORCE ensures table owners are subject to policies;
-- superusers and BYPASSRLS roles remain privileged and must never be runtime roles.
DO $rls$
DECLARE
  table_name TEXT;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'organizations',
    'memberships',
    'users',
    'user_identities',
    'devices',
    'device_keys',
    'device_enrollment_challenges',
    'device_certificate_issuance_jobs',
    'device_certificates',
    'organization_device_event_counters',
    'device_state_events',
    'node_revocation_cursors',
    'tenant_policies',
    'usage_events',
    'audit_events',
    'subscriptions',
    'api_rate_limit_buckets'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
  END LOOP;
END
$rls$;

-- Tenant context is transaction-local. Missing/empty context matches no rows.
CREATE POLICY organizations_guard ON organizations
  FOR SELECT TO nova_authn_guard USING (status = 'active');
CREATE POLICY memberships_guard ON memberships
  FOR SELECT TO nova_authn_guard USING (status = 'active');
CREATE POLICY users_guard ON users
  FOR SELECT TO nova_authn_guard USING (status = 'active');
CREATE POLICY user_identities_guard ON user_identities
  FOR SELECT TO nova_authn_guard USING (status = 'active');

CREATE POLICY devices_tenant_api ON devices
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);
CREATE POLICY devices_tenant_worker ON devices
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY device_keys_tenant_api ON device_keys
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);
CREATE POLICY device_keys_tenant_worker ON device_keys
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY challenges_tenant_api ON device_enrollment_challenges
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);
CREATE POLICY challenges_tenant_worker ON device_enrollment_challenges
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY issuance_jobs_api_enqueue ON device_certificate_issuance_jobs
  FOR INSERT TO nova_api
  WITH CHECK (EXISTS (
    SELECT 1 FROM device_enrollment_challenges c
    WHERE c.challenge_id = device_certificate_issuance_jobs.challenge_id
      AND c.organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  ));
CREATE POLICY issuance_jobs_worker ON device_certificate_issuance_jobs
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY certificates_worker ON device_certificates
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY event_counters_api ON organization_device_event_counters
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);
CREATE POLICY event_counters_worker ON organization_device_event_counters
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY device_events_api ON device_state_events
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);
CREATE POLICY device_events_worker ON device_state_events
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY revocation_cursors_worker ON node_revocation_cursors
  FOR ALL TO nova_ca_worker USING (true) WITH CHECK (true);

CREATE POLICY tenant_policies_tenant_api ON tenant_policies
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY usage_events_tenant_api ON usage_events
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY audit_events_tenant_api ON audit_events
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY subscriptions_tenant_api ON subscriptions
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY rate_limits_tenant_limiter ON api_rate_limit_buckets
  FOR ALL TO nova_rate_limiter
  USING (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND user_id = nullif(current_setting('nova.user_id', true), '')::uuid
  )
  WITH CHECK (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND user_id = nullif(current_setting('nova.user_id', true), '')::uuid
  );

-- A NOLOGIN SECURITY DEFINER guard owns the row-locking authorization
-- checks. Runtime API/AuthN roles get EXECUTE only, not table UPDATE privileges.
GRANT CREATE ON SCHEMA public TO nova_authn_guard;

CREATE OR REPLACE FUNCTION public.nova_resolve_oidc_principal(
  p_issuer TEXT, p_subject TEXT, p_organization_id UUID
)
RETURNS TABLE(user_id UUID, organization_id UUID)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
BEGIN
  SELECT ui.user_id, m.organization_id
  INTO user_id, organization_id
  FROM public.user_identities AS ui
  JOIN public.users AS u ON u.id = ui.user_id
  JOIN public.memberships AS m ON m.user_id = u.id
  JOIN public.organizations AS o ON o.id = m.organization_id
  WHERE ui.issuer = p_issuer
    AND ui.subject = p_subject
    AND ui.status = 'active'
    AND u.status = 'active'
    AND m.organization_id = p_organization_id
    AND m.status = 'active'
    AND o.status = 'active'
  FOR SHARE OF ui, u, m, o;
  IF FOUND THEN
    RETURN NEXT;
  END IF;
  RETURN;
END
$function$;

ALTER FUNCTION public.nova_resolve_oidc_principal(TEXT, TEXT, UUID) OWNER TO nova_authn_guard;
REVOKE ALL ON FUNCTION public.nova_resolve_oidc_principal(TEXT, TEXT, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_resolve_oidc_principal(TEXT, TEXT, UUID) TO nova_authn;

CREATE OR REPLACE FUNCTION public.nova_assert_active_principal(
  p_organization_id UUID, p_user_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
DECLARE
  matched_user_id UUID;
BEGIN
  IF p_organization_id IS DISTINCT FROM nullif(current_setting('nova.organization_id', true), '')::uuid
     OR p_user_id IS DISTINCT FROM nullif(current_setting('nova.user_id', true), '')::uuid THEN
    RETURN FALSE;
  END IF;

  SELECT u.id INTO matched_user_id
  FROM public.organizations AS o
  JOIN public.memberships AS m ON m.organization_id = o.id
  JOIN public.users AS u ON u.id = m.user_id
  WHERE o.id = p_organization_id
    AND m.user_id = p_user_id
    AND o.status = 'active'
    AND m.status = 'active'
    AND u.status = 'active'
  FOR SHARE OF o, m, u;
  RETURN matched_user_id IS NOT NULL;
END
$function$;

ALTER FUNCTION public.nova_assert_active_principal(UUID, UUID) OWNER TO nova_authn_guard;
REVOKE ALL ON FUNCTION public.nova_assert_active_principal(UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_assert_active_principal(UUID, UUID) TO nova_api;
REVOKE CREATE ON SCHEMA public FROM nova_authn_guard;

-- Explicitly document that unclassified global tables have no runtime grants.
COMMENT ON ROLE nova_api IS
  'NOLOGIN tenant API group. Use a dedicated LOGIN principal; set nova.organization_id and nova.user_id transaction-locally. Never grant BYPASSRLS.';
COMMENT ON ROLE nova_authn IS
  'NOLOGIN authentication resolver group; read-only access to active identity and membership records.';
COMMENT ON ROLE nova_ca_worker IS
  'NOLOGIN CA issuance worker group; cross-tenant queue access is intentional and isolated from API credentials.';
COMMENT ON ROLE nova_rate_limiter IS
  'NOLOGIN rate limiter group; may access only the caller-scoped rate bucket rows.';
COMMENT ON ROLE nova_authn_guard IS
  'NOLOGIN SECURITY DEFINER function owner for row-locking identity and membership checks; never grant membership to runtime logins.';

COMMIT;
