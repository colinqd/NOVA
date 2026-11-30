-- Preserve lifecycle audit action values because audit records are append-only.
DROP TABLE IF EXISTS nova_control.node_certificate_rotations;
