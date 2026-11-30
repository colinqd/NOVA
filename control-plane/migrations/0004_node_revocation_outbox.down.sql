-- Destructive rollback only before production events have been emitted.
DROP TABLE IF EXISTS nova_control.node_revocation_cursors;
DROP TABLE IF EXISTS nova_control.node_revocation_outbox;
DROP TABLE IF EXISTS nova_control.node_revocation_sequence;
