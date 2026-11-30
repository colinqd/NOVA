-- Rollback INIT-008.4 only after dependent enrollment workflows are stopped.
-- Keep the expanded audit action constraint: historical enrollment audit rows
-- remain valid after the enrollment tables are rolled back.
DROP TABLE IF EXISTS nova_control.node_enrollment_issuances;
DROP TABLE IF EXISTS nova_control.node_enrollment_tokens;
