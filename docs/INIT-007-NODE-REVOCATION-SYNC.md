# INIT-007 — Node Revocation Event Synchronization

Status: node-scoped event synchronization core and PostgreSQL role prototype. No HTTP route or node mTLS certificate issuer is exposed yet.

## Trust boundary

The nodesync service accepts a Node Principal containing node ID and organization ID. This principal must be created only after the control plane validates a node client certificate and maps its URI SAN to an active node record. The current slice deliberately does not implement that TLS middleware or certificate issuance.

Migration 0009 creates `nova_node_sync` (NOLOGIN/NOBYPASSRLS) and `nova_node_sync_guard` (NOLOGIN SECURITY DEFINER owner). The sync role has read-only event visibility and EXECUTE-only cursor operations; it cannot directly update cursors. A control-plane provisioning process must create one `node_revocation_cursors` mapping per node/organization assignment.

## Pull and acknowledgement protocol

1. Fetch starts a transaction and sets `nova.node_id` and `nova.organization_id` transaction-locally from the verified Node Principal.
2. A guarded database function locks the assigned cursor and returns the last applied sequence, current organization event head and freshness state.
3. The service returns the next contiguous page ordered by organization sequence, with a maximum page size of 500.
4. The guarded offer function records the highest sequence actually returned. The node must apply events before acknowledging them.
5. Acknowledgement can advance only to an offered sequence and only if every sequence in the range exists. The database sets `last_applied_at` using its own clock.
6. Acknowledging the current cursor without new events is allowed as a heartbeat.

Repeated fetches before acknowledgement may replay the same page. Event application must therefore be idempotent. A cursor gap, cursor ahead of the event head, unoffered acknowledgement or cross-tenant mapping is rejected; the service never silently skips missing events.

## Freshness and fail-closed semantics

A node is stale if either:
- its acknowledged cursor is behind the current organization event head; or
- `last_applied_at` is absent or older than five minutes.

This server-side freshness signal is not yet proof of the node's local enforcement behavior. The node agent must independently stop admitting new sessions when its local last-successful-sync age exceeds the configured bound, and must drain/reject sessions after applying a revocation event. That edge-side enforcement is a separate implementation gate.

The five-minute stale-state bound is a hard fail-closed ceiling, not a claim that the 60-second p95 propagation target has been measured. Achieving the latter requires a deployed polling/streaming transport, monitoring and load/failure testing.

## Privacy

Events contain device IDs, action, reason code, request ID, sequence and bounded metadata. They do not contain private keys, CSR contents, certificate DER, SPKI bytes or challenge nonces. Node sync cannot read the device/certificate tables directly.

## Current boundaries

- No public HTTP endpoint, node mTLS authentication adapter, node certificate issuance or node credential rotation.
- No snapshot/bootstrap protocol for a node whose cursor is too far behind or whose event history is unavailable.
- No edge-agent cache, local fail-closed admission gate or active-session drain implementation.
- No 60-second p95 propagation claim; this requires deployment measurement.
