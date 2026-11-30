-- INIT-008.5: certificate rotation idempotency and lifecycle audit actions.
CREATE TABLE IF NOT EXISTS nova_control.node_certificate_rotations (
    rotation_id UUID PRIMARY KEY,
    idempotency_key UUID NOT NULL UNIQUE,
    node_id UUID NOT NULL REFERENCES nova_control.nodes(node_id) ON DELETE RESTRICT,
    organization_id UUID NOT NULL,
    previous_certificate_id UUID NOT NULL REFERENCES nova_control.node_certificates(certificate_id) ON DELETE RESTRICT,
    new_certificate_id UUID NOT NULL UNIQUE REFERENCES nova_control.node_certificates(certificate_id) ON DELETE RESTRICT,
    previous_fingerprint CHAR(64) NOT NULL,
    new_fingerprint CHAR(64) NOT NULL UNIQUE,
    csr_sha256 CHAR(64) NOT NULL,
    certificate_der BYTEA NOT NULL,
    overlap_until TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS node_certificate_rotations_node_time_idx
    ON nova_control.node_certificate_rotations(node_id, created_at DESC);

ALTER TABLE nova_control.node_registry_audit
    DROP CONSTRAINT IF EXISTS node_registry_audit_action_check;
ALTER TABLE nova_control.node_registry_audit
    ADD CONSTRAINT node_registry_audit_action_check CHECK (action IN (
        'node_created', 'node_activated', 'node_suspended', 'node_resumed',
        'node_revoked', 'certificate_issued', 'certificate_activated',
        'certificate_retired', 'certificate_revoked', 'certificate_rotated',
        'enrollment_token_created', 'enrollment_succeeded', 'enrollment_rejected'
    ));

-- The node-auth resolver already enforces:
--   node.state = active
--   certificate.status IN (active, retiring)
--   retiring.overlap_until > CURRENT_TIMESTAMP
-- This makes suspension/revocation effective on the next authorization check.
