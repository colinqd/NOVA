# PostgreSQL Node Registry Resolver

This module is the read-only PostgreSQL authorization adapter for INIT-008.3.

Apply `control-plane/migrations/0001_node_registry.up.sql` with a privileged migration role. The schema separates:
- `nodes`: immutable node UUID, organization binding and lifecycle state.
- `node_certificate_issuers`: issuer identity and lifecycle.
- `node_certificates`: exact leaf serial/fingerprint, validity and bounded rotation overlap.
- `node_registry_audit`: administrative audit events.

The resolver authorizes the exact tuple (node UUID, serial, SHA-256 fingerprint) only when the node is active, the leaf is valid now, and the certificate is active or still inside its explicitly bounded retiring overlap. Unknown, expired, revoked, suspended and database-error paths fail closed.

Construct the resolver with a `*sql.DB`; no PostgreSQL driver is bundled. The application chooses and pins its approved driver. The runtime role should have SELECT only on the registry tables. It must not mutate node lifecycle, certificates, issuers or audit records.

## Integration and limitations
Pass the resolver to `nodeauth.UnaryServerInterceptor` and `nodeauth.StreamServerInterceptor`. Tenant identity comes from `nodes.organization_id`, never metadata or request payloads.

No live PostgreSQL integration test, migration runner, lifecycle write workflow, forced RLS, connection-pool role separation or stream-drain implementation is included yet. The schema uses UUID organization identifiers and a dedicated `nova_control` schema; reconcile these with the eventual tenant schema before production migration.
