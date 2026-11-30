-- INIT-008.3 dedicated infrastructure-node registry.
-- Apply with a privileged migration role. Runtime auth roles are read-only.
CREATE SCHEMA IF NOT EXISTS nova_control;

CREATE TABLE IF NOT EXISTS nova_control.nodes (
    node_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'suspended', 'revoked')),
    display_name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    activated_at TIMESTAMPTZ,
    suspended_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (state <> 'active' OR activated_at IS NOT NULL),
    CHECK (state <> 'revoked' OR revoked_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS nova_control.node_certificate_issuers (
    issuer_id UUID PRIMARY KEY,
    subject TEXT NOT NULL,
    certificate_sha256 CHAR(64) NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'retiring', 'revoked')),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (not_after > not_before)
);

CREATE TABLE IF NOT EXISTS nova_control.node_certificates (
    certificate_id UUID PRIMARY KEY,
    node_id UUID NOT NULL REFERENCES nova_control.nodes(node_id) ON DELETE RESTRICT,
    issuer_id UUID NOT NULL REFERENCES nova_control.node_certificate_issuers(issuer_id) ON DELETE RESTRICT,
    serial_number TEXT NOT NULL,
    sha256_fingerprint CHAR(64) NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'retiring', 'revoked', 'expired')),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    overlap_until TIMESTAMPTZ,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    activated_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (not_after > not_before),
    CHECK (status <> 'retiring' OR overlap_until IS NOT NULL),
    CHECK (status <> 'revoked' OR revoked_at IS NOT NULL),
    UNIQUE (issuer_id, serial_number)
);

CREATE UNIQUE INDEX IF NOT EXISTS node_certificates_one_active_per_node
    ON nova_control.node_certificates(node_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS node_certificates_node_status_idx
    ON nova_control.node_certificates(node_id, status, not_after);
CREATE INDEX IF NOT EXISTS nodes_organization_state_idx
    ON nova_control.nodes(organization_id, state);

CREATE TABLE IF NOT EXISTS nova_control.node_registry_audit (
    audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    action TEXT NOT NULL CHECK (action IN (
        'node_created', 'node_activated', 'node_suspended', 'node_resumed',
        'node_revoked', 'certificate_issued', 'certificate_activated',
        'certificate_retired', 'certificate_revoked'
    )),
    certificate_id UUID,
    actor_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS node_registry_audit_node_time_idx
    ON nova_control.node_registry_audit(node_id, occurred_at DESC);

-- Provision the runtime role out-of-band; grant SELECT only:
-- GRANT USAGE ON SCHEMA nova_control TO nova_node_auth;
-- GRANT SELECT ON nova_control.nodes, nova_control.node_certificates,
--   nova_control.node_certificate_issuers TO nova_node_auth;
-- REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA nova_control
--   FROM nova_node_auth;

-- A node's tenant binding is immutable through normal application SQL.
CREATE OR REPLACE FUNCTION nova_control.prevent_node_tenant_rebind()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
        RAISE EXCEPTION 'node organization binding is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS nodes_immutable_organization ON nova_control.nodes;
CREATE TRIGGER nodes_immutable_organization
BEFORE UPDATE OF organization_id ON nova_control.nodes
FOR EACH ROW EXECUTE FUNCTION nova_control.prevent_node_tenant_rebind();
