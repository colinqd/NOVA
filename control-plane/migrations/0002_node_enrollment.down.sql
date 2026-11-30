-- Rollback INIT-008.4 only after dependent enrollment workflows are stopped.
ALTER TABLE nova_control.node_registry_audit
    DROP CONSTRAINT IF EXISTS node_registry_audit_action_check;
ALTER TABLE nova_control.node_registry_audit
    ADD CONSTRAINT node_registry_audit_action_check CHECK (action IN (
        'node_created', 'node_activated', 'node_suspended', 'node_resumed',
        'node_revoked', 'certificate_issued', 'certificate_activated',
        'certificate_retired', 'certificate_revoked'
    ));
DROP TABLE IF EXISTS nova_control.node_enrollment_issuances;
DROP TABLE IF EXISTS nova_control.node_enrollment_tokens;
