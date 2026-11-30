-- INIT-008.4: one-time node enrollment grants and issuance idempotency.
-- Apply with the privileged migration role; never grant these write tables to
-- the read-only node-auth runtime role.
CREATE TABLE IF NOT EXISTS nova_control.node_enrollment_tokens (
    token_id UUID PRIMARY KEY,
    token_digest BYTEA NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    node_id UUID NOT NULL REFERENCES nova_control.nodes(node_id) ON DELETE RESTRICT,
    organization_id UUID NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose = 'node_enrollment'),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR revoked_at IS NULL)
);
CREATE INDEX IF NOT EXISTS node_enrollment_tokens_node_idx
    ON nova_control.node_enrollment_tokens(node_id, expires_at DESC);

CREATE TABLE IF NOT EXISTS nova_control.node_enrollment_issuances (
    issuance_id UUID PRIMARY KEY,
    idempotency_key UUID NOT NULL UNIQUE,
    token_id UUID NOT NULL UNIQUE REFERENCES nova_control.node_enrollment_tokens(token_id) ON DELETE RESTRICT,
    node_id UUID NOT NULL REFERENCES nova_control.nodes(node_id) ON DELETE RESTRICT,
    organization_id UUID NOT NULL,
    certificate_id UUID NOT NULL UNIQUE,
    certificate_sha256 CHAR(64) NOT NULL UNIQUE,
    certificate_der BYTEA NOT NULL,
    csr_sha256 CHAR(64) NOT NULL,
    serial_number TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('issued', 'activated')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    activated_at TIMESTAMPTZ,
    UNIQUE (node_id, certificate_id),
    CHECK ((status = 'issued' AND activated_at IS NULL) OR
           (status = 'activated' AND activated_at IS NOT NULL))
);

ALTER TABLE nova_control.node_registry_audit
    DROP CONSTRAINT IF EXISTS node_registry_audit_action_check;
ALTER TABLE nova_control.node_registry_audit
    ADD CONSTRAINT node_registry_audit_action_check CHECK (action IN (
        'node_created', 'node_activated', 'node_suspended', 'node_resumed',
        'node_revoked', 'certificate_issued', 'certificate_activated',
        'certificate_retired', 'certificate_revoked',
        'enrollment_token_created', 'enrollment_succeeded', 'enrollment_rejected'
    ));

-- Runtime node-auth role remains SELECT-only. Enrollment writes require a
-- separate privileged control-plane role with narrowly scoped table grants.
