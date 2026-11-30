-- INIT-008.6: durable, transactional lifecycle event outbox.
CREATE TABLE IF NOT EXISTS nova_control.node_revocation_outbox (
    sequence_id BIGINT PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    node_id UUID NOT NULL REFERENCES nova_control.nodes(node_id) ON DELETE RESTRICT,
    organization_id UUID NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'node_suspended', 'node_resumed', 'node_revoked',
        'certificate_revoked', 'certificate_rotated'
    )),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    available_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_owner TEXT,
    lease_until TIMESTAMPTZ,
    published_at TIMESTAMPTZ,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS node_revocation_outbox_pending_idx
    ON nova_control.node_revocation_outbox (available_at, sequence_id)
    WHERE published_at IS NULL;
CREATE INDEX IF NOT EXISTS node_revocation_outbox_node_idx
    ON nova_control.node_revocation_outbox (node_id, sequence_id);
-- Transactional sequence allocation avoids false cursor gaps caused by rolled-back
-- PostgreSQL identity/sequence increments.
CREATE TABLE IF NOT EXISTS nova_control.node_revocation_sequence (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    last_sequence_id BIGINT NOT NULL DEFAULT 0 CHECK (last_sequence_id >= 0)
);
INSERT INTO nova_control.node_revocation_sequence (singleton,last_sequence_id)
VALUES (TRUE,0) ON CONFLICT (singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS nova_control.node_revocation_cursors (
    consumer_name TEXT PRIMARY KEY,
    last_sequence_id BIGINT NOT NULL DEFAULT 0 CHECK (last_sequence_id >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Grant dispatcher only the minimum SELECT/UPDATE rights on outbox rows and
-- SELECT/INSERT/UPDATE on its own cursor. Node-auth roles must not mutate outbox.
