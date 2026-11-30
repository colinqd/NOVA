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
END
$roles$;

ALTER ROLE nova_node_sync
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

GRANT USAGE ON SCHEMA public TO nova_node_sync;
GRANT SELECT ON nodes, organizations, node_revocation_cursors,
  organization_device_event_counters, device_state_events
  TO nova_node_sync;
GRANT UPDATE (last_sequence, last_applied_at, updated_at, offered_sequence, offered_at)
  ON node_revocation_cursors TO nova_node_sync;

-- Nodes are global identities but a node-sync credential can see only the
-- node whose ID was derived from its authenticated mTLS certificate.
ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nodes FORCE ROW LEVEL SECURITY;

CREATE POLICY nodes_self_node_sync ON nodes
  FOR SELECT TO nova_node_sync
  USING (
    id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND status = 'active'
  );

-- A node may access an organization only when a control-plane provisioned
-- node_revocation_cursors mapping exists for this node/organization pair.
CREATE POLICY organizations_mapped_node_sync ON organizations
  FOR SELECT TO nova_node_sync
  USING (
    id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND status = 'active'
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = organizations.id
    )
  );

CREATE POLICY node_revocation_cursors_self_node_sync ON node_revocation_cursors
  FOR ALL TO nova_node_sync
  USING (
    node_id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  )
  WITH CHECK (
    node_id = nullif(current_setting('nova.node_id', true), '')::uuid
    AND organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
  );

CREATE POLICY event_counters_mapped_node_sync ON organization_device_event_counters
  FOR SELECT TO nova_node_sync
  USING (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = organization_device_event_counters.organization_id
    )
  );

CREATE POLICY device_events_mapped_node_sync ON device_state_events
  FOR SELECT TO nova_node_sync
  USING (
    organization_id = nullif(current_setting('nova.organization_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM node_revocation_cursors c
      WHERE c.node_id = nullif(current_setting('nova.node_id', true), '')::uuid
        AND c.organization_id = device_state_events.organization_id
    )
  );

-- The issuance worker does not use the node inventory table. Remove the
-- unused grant before forcing RLS on nodes.
REVOKE SELECT ON nodes FROM nova_ca_worker;

COMMENT ON ROLE nova_node_sync IS
  'NOLOGIN node synchronization group. May read only its active node mapping and assigned organization event stream, and may advance only its own cursor.';
COMMENT ON COLUMN node_revocation_cursors.offered_sequence IS
  'Highest contiguous event sequence offered to the node. Acknowledgements cannot advance beyond this value.';
COMMENT ON COLUMN node_revocation_cursors.offered_at IS
  'Database timestamp of the most recent event page offered to the node.';

COMMIT;
