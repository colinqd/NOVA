-- INIT-007: node-scoped durable revocation event synchronization.
-- Node login credentials are provisioned out of band and inherit only
-- nova_node_sync. A trusted mTLS adapter supplies node_id and organization_id.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_node_sync') THEN
    CREATE ROLE nova_node_sync
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'nova_node_sync_guard') THEN
    CREATE ROLE nova_node_sync_guard
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$roles$;

ALTER ROLE nova_node_sync
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE nova_node_sync_guard
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

ALTER TABLE node_revocation_cursors
  ADD COLUMN offered_sequence BIGINT NOT NULL DEFAULT 0
    CHECK (offered_sequence >= 0),
  ADD COLUMN offered_at TIMESTAMPTZ;

UPDATE node_revocation_cursors
SET offered_sequence = last_sequence
WHERE offered_sequence < last_sequence;

ALTER TABLE node_revocation_cursors
  ADD CONSTRAINT node_revocation_cursors_offered_not_behind_check
  CHECK (offered_sequence >= last_sequence);

CREATE INDEX node_revocation_cursors_freshness_idx
  ON node_revocation_cursors(last_applied_at);

GRANT USAGE ON SCHEMA public TO nova_node_sync, nova_node_sync_guard;
GRANT SELECT ON nodes, organizations, node_revocation_cursors,
  organization_device_event_counters, device_state_events
  TO nova_node_sync, nova_node_sync_guard;
GRANT UPDATE (last_sequence, last_applied_at, updated_at, offered_sequence, offered_at)
  ON node_revocation_cursors TO nova_node_sync_guard;

-- Nodes are global identities but a node-sync credential can see only the
-- node whose ID was derived from its authenticated mTLS certificate.
ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nodes FORCE ROW LEVEL SECURITY;

CREATE POLICY nodes_self_node_sync ON nodes
  FOR SELECT TO nova_node_sync, nova_node_sync_guard
  USING (
    id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND status = 'active'
  );

-- A node may access an organization only when a control-plane provisioned
-- node_revocation_cursors mapping exists for this node/organization pair.
CREATE POLICY organizations_mapped_node_sync ON organizations
  FOR SELECT TO nova_node_sync, nova_node_sync_guard
  USING (
    id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND status = 'active'
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = organizations.id
    )
  );

CREATE POLICY node_revocation_cursors_select_node_sync ON node_revocation_cursors
  FOR SELECT TO nova_node_sync, nova_node_sync_guard
  USING (
    node_id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  );

CREATE POLICY node_revocation_cursors_update_guard ON node_revocation_cursors
  FOR UPDATE TO nova_node_sync_guard
  USING (
    node_id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  )
  WITH CHECK (
    node_id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  );

CREATE POLICY event_counters_mapped_node_sync ON organization_device_event_counters
  FOR SELECT TO nova_node_sync, nova_node_sync_guard
  USING (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = organization_device_event_counters.organization_id
    )
  );

CREATE POLICY device_events_mapped_node_sync ON device_state_events
  FOR SELECT TO nova_node_sync, nova_node_sync_guard
  USING (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = device_state_events.organization_id
    )
  );

-- The issuance worker does not use the node inventory table.
REVOKE SELECT ON nodes FROM nova_ca_worker;

GRANT CREATE ON SCHEMA public TO nova_node_sync_guard;

CREATE OR REPLACE FUNCTION public.nova_lock_node_revocation_cursor(
  p_node_id UUID, p_organization_id UUID
)
RETURNS TABLE(
  last_sequence BIGINT,
  offered_sequence BIGINT,
  current_sequence BIGINT,
  last_applied_at TIMESTAMPTZ,
  stale BOOLEAN
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
DECLARE
  context_node_id UUID;
  context_organization_id UUID;
BEGIN
  context_node_id := nullif(current_setting('nova.node_id', true), '')::uuid;
  context_organization_id := nullif(current_setting('nova.organization_id', true), '')::uuid;
  IF p_node_id IS DISTINCT FROM context_node_id
     OR p_organization_id IS DISTINCT FROM context_organization_id THEN
    RAISE EXCEPTION 'node synchronization context mismatch' USING ERRCODE = '42501';
  END IF;

  SELECT c.last_sequence, c.offered_sequence,
         COALESCE(ec.last_sequence, 0), c.last_applied_at,
         NOT (
           c.last_sequence = COALESCE(ec.last_sequence, 0)
           AND c.last_applied_at IS NOT NULL
           AND c.last_applied_at >= clock_timestamp() - interval '5 minutes'
         )
  INTO last_sequence, offered_sequence, current_sequence, last_applied_at, stale
  FROM public.nodes AS n
  JOIN public.organizations AS o ON o.id = p_organization_id
  JOIN public.node_revocation_cursors AS c
    ON c.node_id = n.id AND c.organization_id = o.id
  LEFT JOIN public.organization_device_event_counters AS ec
    ON ec.organization_id = o.id
  WHERE n.id = p_node_id
    AND n.status = 'active'
    AND o.status = 'active'
  FOR UPDATE OF c;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'node is not assigned to organization' USING ERRCODE = '42501';
  END IF;
  IF last_sequence > current_sequence OR offered_sequence > current_sequence THEN
    RAISE EXCEPTION 'node cursor or offered sequence is ahead of event stream' USING ERRCODE = 'P0004';
  END IF;
  RETURN NEXT;
END
$function$;

ALTER FUNCTION public.nova_lock_node_revocation_cursor(UUID, UUID)
  OWNER TO nova_node_sync_guard;
REVOKE ALL ON FUNCTION public.nova_lock_node_revocation_cursor(UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_lock_node_revocation_cursor(UUID, UUID) TO nova_node_sync;

CREATE OR REPLACE FUNCTION public.nova_offer_node_revocation_events(
  p_node_id UUID, p_organization_id UUID, p_offered_through BIGINT
)
RETURNS VOID
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
DECLARE
  context_node_id UUID;
  context_organization_id UUID;
  cursor_sequence BIGINT;
  current_offer BIGINT;
  head_sequence BIGINT;
  available_count BIGINT;
BEGIN
  context_node_id := nullif(current_setting('nova.node_id', true), '')::uuid;
  context_organization_id := nullif(current_setting('nova.organization_id', true), '')::uuid;
  IF p_node_id IS DISTINCT FROM context_node_id
     OR p_organization_id IS DISTINCT FROM context_organization_id THEN
    RAISE EXCEPTION 'node synchronization context mismatch' USING ERRCODE = '42501';
  END IF;

  SELECT c.last_sequence, c.offered_sequence, COALESCE(ec.last_sequence, 0)
  INTO cursor_sequence, current_offer, head_sequence
  FROM public.nodes AS n
  JOIN public.organizations AS o ON o.id = p_organization_id
  JOIN public.node_revocation_cursors AS c
    ON c.node_id = n.id AND c.organization_id = o.id
  LEFT JOIN public.organization_device_event_counters AS ec
    ON ec.organization_id = o.id
  WHERE n.id = p_node_id AND n.status = 'active' AND o.status = 'active'
  FOR UPDATE OF c;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'node is not assigned to organization' USING ERRCODE = '42501';
  END IF;
  IF current_offer > head_sequence THEN
    RAISE EXCEPTION 'offered cursor is ahead of event head' USING ERRCODE = 'P0004';
  END IF;
  IF p_offered_through < cursor_sequence THEN
    RAISE EXCEPTION 'offered sequence would regress cursor' USING ERRCODE = 'P0003';
  END IF;
  IF p_offered_through = cursor_sequence THEN
    RETURN;
  END IF;
  IF p_offered_through > head_sequence THEN
    RAISE EXCEPTION 'offered sequence exceeds event head' USING ERRCODE = 'P0004';
  END IF;

  SELECT count(*) INTO available_count
  FROM public.device_state_events e
  WHERE e.organization_id = p_organization_id
    AND e.sequence > cursor_sequence
    AND e.sequence <= p_offered_through;
  IF available_count <> p_offered_through - cursor_sequence THEN
    RAISE EXCEPTION 'event stream contains a sequence gap' USING ERRCODE = 'P0002';
  END IF;

  UPDATE public.node_revocation_cursors
  SET offered_sequence = GREATEST(current_offer, p_offered_through),
      offered_at = clock_timestamp(),
      updated_at = clock_timestamp()
  WHERE node_id = p_node_id AND organization_id = p_organization_id;
END
$function$;

ALTER FUNCTION public.nova_offer_node_revocation_events(UUID, UUID, BIGINT)
  OWNER TO nova_node_sync_guard;
REVOKE ALL ON FUNCTION public.nova_offer_node_revocation_events(UUID, UUID, BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_offer_node_revocation_events(UUID, UUID, BIGINT)
  TO nova_node_sync;

CREATE OR REPLACE FUNCTION public.nova_ack_node_revocation_events(
  p_node_id UUID, p_organization_id UUID, p_through_sequence BIGINT
)
RETURNS TABLE(
  last_sequence BIGINT,
  offered_sequence BIGINT,
  current_sequence BIGINT,
  last_applied_at TIMESTAMPTZ,
  stale BOOLEAN
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $function$
DECLARE
  context_node_id UUID;
  context_organization_id UUID;
  cursor_sequence BIGINT;
  current_offer BIGINT;
  head_sequence BIGINT;
  available_count BIGINT;
BEGIN
  context_node_id := nullif(current_setting('nova.node_id', true), '')::uuid;
  context_organization_id := nullif(current_setting('nova.organization_id', true), '')::uuid;
  IF p_node_id IS DISTINCT FROM context_node_id
     OR p_organization_id IS DISTINCT FROM context_organization_id THEN
    RAISE EXCEPTION 'node synchronization context mismatch' USING ERRCODE = '42501';
  END IF;

  SELECT c.last_sequence, c.offered_sequence, COALESCE(ec.last_sequence, 0)
  INTO cursor_sequence, current_offer, head_sequence
  FROM public.nodes AS n
  JOIN public.organizations AS o ON o.id = p_organization_id
  JOIN public.node_revocation_cursors AS c
    ON c.node_id = n.id AND c.organization_id = o.id
  LEFT JOIN public.organization_device_event_counters AS ec
    ON ec.organization_id = o.id
  WHERE n.id = p_node_id AND n.status = 'active' AND o.status = 'active'
  FOR UPDATE OF c;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'node is not assigned to organization' USING ERRCODE = '42501';
  END IF;
  IF current_offer > head_sequence THEN
    RAISE EXCEPTION 'offered cursor is ahead of event head' USING ERRCODE = 'P0004';
  END IF;
  IF p_through_sequence < cursor_sequence THEN
    RAISE EXCEPTION 'acknowledgement would regress cursor' USING ERRCODE = 'P0003';
  END IF;
  IF p_through_sequence > current_offer THEN
    RAISE EXCEPTION 'acknowledgement exceeds offered sequence' USING ERRCODE = 'P0001';
  END IF;
  IF p_through_sequence > head_sequence THEN
    RAISE EXCEPTION 'acknowledgement exceeds event head' USING ERRCODE = 'P0004';
  END IF;

  IF p_through_sequence > cursor_sequence THEN
    SELECT count(*) INTO available_count
    FROM public.device_state_events e
    WHERE e.organization_id = p_organization_id
      AND e.sequence > cursor_sequence
      AND e.sequence <= p_through_sequence;
    IF available_count <> p_through_sequence - cursor_sequence THEN
      RAISE EXCEPTION 'acknowledged event range contains a gap' USING ERRCODE = 'P0002';
    END IF;
  END IF;

  UPDATE public.node_revocation_cursors
  SET last_sequence = p_through_sequence,
      last_applied_at = clock_timestamp(),
      updated_at = clock_timestamp()
  WHERE node_id = p_node_id AND organization_id = p_organization_id;

  RETURN QUERY
  SELECT c.last_sequence, c.offered_sequence, COALESCE(ec.last_sequence, 0),
         c.last_applied_at,
         NOT (
           c.last_sequence = COALESCE(ec.last_sequence, 0)
           AND c.last_applied_at >= clock_timestamp() - interval '5 minutes'
         )
  FROM public.node_revocation_cursors c
  LEFT JOIN public.organization_device_event_counters ec
    ON ec.organization_id = c.organization_id
  WHERE c.node_id = p_node_id AND c.organization_id = p_organization_id;
END
$function$;

ALTER FUNCTION public.nova_ack_node_revocation_events(UUID, UUID, BIGINT)
  OWNER TO nova_node_sync_guard;
REVOKE ALL ON FUNCTION public.nova_ack_node_revocation_events(UUID, UUID, BIGINT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.nova_ack_node_revocation_events(UUID, UUID, BIGINT)
  TO nova_node_sync;

REVOKE CREATE ON SCHEMA public FROM nova_node_sync_guard;

COMMENT ON ROLE nova_node_sync IS
  'NOLOGIN node synchronization group. Read-only event/cursor visibility plus EXECUTE-only offer and contiguous-ack functions.';
COMMENT ON ROLE nova_node_sync_guard IS
  'NOLOGIN SECURITY DEFINER function owner for node event cursor locking, offering and acknowledgement; never grant LOGIN or membership.';
COMMENT ON COLUMN node_revocation_cursors.offered_sequence IS
  'Highest contiguous event sequence offered to the node. Only the guarded database functions may advance it.';
COMMENT ON COLUMN node_revocation_cursors.offered_at IS
  'Database timestamp of the most recent event page offered to the node.';

COMMIT;
