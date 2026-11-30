-- INIT-007: atomic device revocation and idempotent revocation events.
-- The SECURITY DEFINER owner has narrowly scoped, tenant-context-bound RLS
-- access. Runtime API credentials receive EXECUTE only.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_device_lifecycle_guard') THEN
    CREATE ROLE nova_device_lifecycle_guard
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE nova_device_lifecycle_guard
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

ALTER TABLE device_state_events
  ADD COLUMN idempotency_key TEXT
    CHECK (idempotency_key IS NULL OR length(idempotency_key) BETWEEN 1 AND 128);

CREATE UNIQUE INDEX device_state_events_revocation_idempotency_idx
  ON device_state_events(organization_id, action, idempotency_key)
  WHERE action = 'device_revoked' AND idempotency_key IS NOT NULL;

GRANT USAGE ON SCHEMA public TO nova_device_lifecycle_guard;
GRANT SELECT ON memberships TO nova_device_lifecycle_guard;
GRANT SELECT ON devices, device_keys, device_enrollment_challenges,
  device_certificate_issuance_jobs, device_certificates,
  organization_device_event_counters, device_state_events
  TO nova_device_lifecycle_guard;
GRANT UPDATE (status, revoked_at) ON devices, device_keys, device_certificates
  TO nova_device_lifecycle_guard;
GRANT UPDATE (consumed_at) ON device_enrollment_challenges
  TO nova_device_lifecycle_guard;
GRANT UPDATE (status, last_error_code, lease_owner, lease_expires_at,
  claimed_at, updated_at) ON device_certificate_issuance_jobs
  TO nova_device_lifecycle_guard;
GRANT INSERT, UPDATE ON organization_device_event_counters
  TO nova_device_lifecycle_guard;
GRANT INSERT ON device_state_events TO nova_device_lifecycle_guard;
GRANT EXECUTE ON FUNCTION public.nova_assert_active_principal(UUID, UUID, UUID, UUID)
  TO nova_device_lifecycle_guard;

-- Prevent the ordinary API role from forging device_revoked events or
-- pre-claiming revocation idempotency keys. Only the guarded function may do so.
DROP POLICY device_events_api ON device_state_events;
CREATE POLICY device_events_api ON device_state_events
  FOR ALL TO nova_api
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND action <> 'device_revoked'
  );

CREATE POLICY memberships_lifecycle_guard ON memberships
  FOR SELECT TO nova_device_lifecycle_guard USING (status = 'active');

CREATE POLICY devices_lifecycle_guard ON devices
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY device_keys_lifecycle_guard ON device_keys
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY challenges_lifecycle_guard ON device_enrollment_challenges
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY issuance_jobs_lifecycle_guard ON device_certificate_issuance_jobs
  FOR ALL TO nova_device_lifecycle_guard
  USING (EXISTS (
    SELECT 1 FROM device_enrollment_challenges c
    WHERE c.challenge_id = device_certificate_issuance_jobs.challenge_id
      AND c.organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  ))
  WITH CHECK (EXISTS (
    SELECT 1 FROM device_enrollment_challenges c
    WHERE c.challenge_id = device_certificate_issuance_jobs.challenge_id
      AND c.organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  ));

CREATE POLICY certificates_lifecycle_guard ON device_certificates
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY event_counters_lifecycle_guard ON organization_device_event_counters
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

CREATE POLICY device_events_lifecycle_guard ON device_state_events
  FOR ALL TO nova_device_lifecycle_guard
  USING (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid);

GRANT CREATE ON SCHEMA public TO nova_device_lifecycle_guard;

CREATE OR REPLACE FUNCTION public.nova_revoke_device(
  p_organization_id UUID,
  p_user_id UUID,
  p_device_id UUID,
  p_reason_code TEXT,
  p_request_id TEXT,
  p_idempotency_key TEXT
)
RETURNS TABLE(event_sequence BIGINT, changed BOOLEAN)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
DECLARE
  context_organization_id UUID;
  context_user_id UUID;
  device_owner_id UUID;
  membership_role TEXT;
  existing_device_id UUID;
  existing_sequence BIGINT;
  existing_reason_code TEXT;
  current_device_status TEXT;
  revoked_certificate_count INTEGER;
  revoked_key_count INTEGER;
  cancelled_job_count INTEGER;
  was_changed BOOLEAN;
BEGIN
  context_organization_id := nullif(current_setting('nova.organization_id', true), '')::uuid;
  context_user_id := nullif(current_setting('nova.user_id', true), '')::uuid;
  IF p_organization_id IS DISTINCT FROM context_organization_id
     OR p_user_id IS DISTINCT FROM context_user_id THEN
    RAISE EXCEPTION 'tenant principal context mismatch' USING ERRCODE = '42501';
  END IF;

  IF p_reason_code IS NULL
     OR p_reason_code NOT IN ('user_requested', 'lost_device', 'admin_action',
                              'suspected_compromise', 'account_recovery')
     OR p_request_id IS NULL OR length(p_request_id) NOT BETWEEN 1 AND 128
     OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid revocation request' USING ERRCODE = '22023';
  END IF;

  IF NOT public.nova_assert_active_principal(
    p_organization_id, p_user_id, context_organization_id, context_user_id
  ) THEN
    RAISE EXCEPTION 'active tenant membership required' USING ERRCODE = '42501';
  END IF;

  -- Serialize reuse of an idempotency key even when two requests target
  -- different devices and therefore would not otherwise share a row lock.
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_organization_id::text || ':' || p_idempotency_key, 0)
  );

  -- Match the CA worker lock order (issuance job, then device) to avoid
  -- deadlocks when revocation races an in-flight certificate completion.
  PERFORM j.id
  FROM public.device_certificate_issuance_jobs AS j
  JOIN public.device_enrollment_challenges AS c
    ON c.challenge_id = j.challenge_id
  WHERE c.organization_id = p_organization_id
    AND c.device_id = p_device_id
  ORDER BY j.id
  FOR UPDATE OF j;

  SELECT d.user_id, d.status
    INTO device_owner_id, current_device_status
  FROM public.devices AS d
  WHERE d.id = p_device_id
    AND d.organization_id = p_organization_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'device not found' USING ERRCODE = '22023';
  END IF;

  SELECT m.role INTO membership_role
  FROM public.memberships AS m
  WHERE m.organization_id = p_organization_id
    AND m.user_id = p_user_id
    AND m.status = 'active';

  IF device_owner_id <> p_user_id
     AND membership_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'not authorized to revoke this device' USING ERRCODE = '42501';
  END IF;

  SELECT e.device_id, e.sequence, e.reason_code
    INTO existing_device_id, existing_sequence, existing_reason_code
  FROM public.device_state_events AS e
  WHERE e.organization_id = p_organization_id
    AND e.action = 'device_revoked'
    AND e.idempotency_key = p_idempotency_key;

  IF FOUND THEN
    IF existing_device_id <> p_device_id OR existing_reason_code <> p_reason_code THEN
      RAISE EXCEPTION 'revocation idempotency key conflict' USING ERRCODE = 'P0001';
    END IF;
    event_sequence := existing_sequence;
    changed := FALSE;
    RETURN NEXT;
    RETURN;
  END IF;

  UPDATE public.device_enrollment_challenges AS c
  SET consumed_at = COALESCE(c.consumed_at, clock_timestamp())
  WHERE c.organization_id = p_organization_id
    AND c.device_id = p_device_id
    AND c.consumed_at IS NULL;

  UPDATE public.device_certificate_issuance_jobs AS j
  SET status = 'terminal_failed',
      last_error_code = 'device_revoked',
      lease_owner = NULL,
      lease_expires_at = NULL,
      claimed_at = NULL,
      updated_at = clock_timestamp()
  FROM public.device_enrollment_challenges AS c
  WHERE c.challenge_id = j.challenge_id
    AND c.organization_id = p_organization_id
    AND c.device_id = p_device_id
    AND j.status IN ('pending', 'processing', 'retryable_failed');
  GET DIAGNOSTICS cancelled_job_count = ROW_COUNT;

  UPDATE public.device_certificates AS cert
  SET status = 'revoked', revoked_at = COALESCE(cert.revoked_at, clock_timestamp())
  WHERE cert.organization_id = p_organization_id
    AND cert.device_id = p_device_id
    AND cert.status IN ('active', 'retiring');
  GET DIAGNOSTICS revoked_certificate_count = ROW_COUNT;

  UPDATE public.device_keys AS k
  SET status = 'revoked', revoked_at = COALESCE(k.revoked_at, clock_timestamp())
  WHERE k.organization_id = p_organization_id
    AND k.device_id = p_device_id
    AND k.status IN ('pending', 'active', 'retiring');
  GET DIAGNOSTICS revoked_key_count = ROW_COUNT;

  UPDATE public.devices AS d
  SET status = 'revoked', revoked_at = COALESCE(d.revoked_at, clock_timestamp())
  WHERE d.id = p_device_id
    AND d.organization_id = p_organization_id
    AND d.status <> 'revoked';
  was_changed := current_device_status <> 'revoked'
    OR revoked_certificate_count > 0
    OR revoked_key_count > 0
    OR cancelled_job_count > 0;

  INSERT INTO public.organization_device_event_counters (
    organization_id, last_sequence, updated_at
  )
  VALUES (p_organization_id, 1, clock_timestamp())
  ON CONFLICT (organization_id) DO UPDATE
    SET last_sequence = organization_device_event_counters.last_sequence + 1,
        updated_at = clock_timestamp()
  RETURNING last_sequence INTO event_sequence;

  INSERT INTO public.device_state_events (
    organization_id, device_id, sequence, actor_user_id, action,
    reason_code, request_id, idempotency_key, metadata
  )
  VALUES (
    p_organization_id, p_device_id, event_sequence, p_user_id, 'device_revoked',
    p_reason_code, p_request_id, p_idempotency_key,
    jsonb_build_object(
      'revoked_certificate_count', revoked_certificate_count,
      'revoked_key_count', revoked_key_count,
      'cancelled_issuance_job_count', cancelled_job_count
    )
  );

  changed := was_changed;
  RETURN NEXT;
END
$function$;

ALTER FUNCTION public.nova_revoke_device(UUID, UUID, UUID, TEXT, TEXT, TEXT)
  OWNER TO nova_device_lifecycle_guard;
REVOKE ALL ON FUNCTION public.nova_revoke_device(UUID, UUID, UUID, TEXT, TEXT, TEXT)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_revoke_device(UUID, UUID, UUID, TEXT, TEXT, TEXT)
  TO nova_api;
REVOKE CREATE ON SCHEMA public FROM nova_device_lifecycle_guard;

COMMENT ON ROLE nova_device_lifecycle_guard IS
  'NOLOGIN SECURITY DEFINER owner for atomic tenant-bound device revocation; never grant membership to runtime logins.';
COMMENT ON FUNCTION public.nova_revoke_device(UUID, UUID, UUID, TEXT, TEXT, TEXT) IS
  'Atomically revokes device credentials, cancels pending issuance and appends an idempotent organization-sequenced device_revoked event. Requires matching transaction-local tenant context.';

COMMIT;
