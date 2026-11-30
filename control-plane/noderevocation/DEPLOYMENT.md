# gRPC Session Binding and Per-Replica Revocation — INIT-008.7

## Stream authentication and registration

Use `nodeauth.StreamServerInterceptorWithSessions(resolver, registry)` for every node-facing gRPC server. The interceptor:
1. extracts the verified TLS peer certificate and resolves the authoritative node/certificate record;
2. constructs the immutable `NodePrincipal` from that verified identity;
3. registers the session using only the principal's Node ID and certificate serial;
4. exposes the registered cancellable context to the stream handler; and
5. unregisters on every handler exit.

A registration error returns `Unavailable` and the RPC handler is not invoked. Do not accept node identity or certificate serial from request metadata/protobuf fields for registration.

## Multi-replica event consumption

Run one `noderevocation.Consumer` per Control Plane replica, using:
- `SQLReader{DB: db}` to read immutable outbox history;
- `PersistentCursor{DB: db}` for the replica's durable checkpoint;
- a unique, stable consumer name per replica (for example, a deployment-assigned instance ID);
- that process's local `SessionRegistry`.

Call `Consumer.Run(ctx, interval)` under the process supervisor. Each replica reads the same durable outbox independently and cancels its own streams. This is database-backed fan-out; no broker is required for the local session termination path. The external outbox Publisher remains available for other downstream integrations.

A consumer cursor must never be shared by multiple replicas. Reusing the same consumer name is not the intended deployment model. Keep outbox event history until every registered consumer has passed it; do not prune events without a coordinated retention/watermark design.

## Fail-closed behavior and recovery

- A cursor gap returns `ErrCursorGap` and terminates `Consumer.Run`. Mark that Control Plane instance unready and alert.
- Do not skip the missing sequence or manually advance a cursor to make the consumer green.
- Reconcile the node/certificate lifecycle state from the authoritative registry, close all affected local sessions, then use a reviewed recovery procedure to establish a correct checkpoint.
- Database read/commit errors terminate the consumer loop. The supervisor should restart transient failures with backoff; persistent errors must keep readiness failed.
- Event application is idempotent. A crash after local cancellation but before cursor commit replays the same event safely.

## Event effects

- `node_suspended` and `node_revoked`: cancel all local streams for the node.
- `certificate_revoked`: cancel local streams authenticated with the exact certificate serial in the event payload.
- `node_resumed`: no existing stream is restored; the node must reconnect and authenticate.
- `certificate_rotated`: no immediate forced disconnect during the configured retiring-certificate overlap. The old certificate remains subject to the existing bounded registry policy; expired/revoked certificates fail subsequent authentication. A separate expiry-triggered stream drain is still required if long-lived old-certificate streams must be terminated exactly at overlap end.

## Operational boundary

This is a reusable integration layer, not a configured production server. The repository still has no single production gRPC server composition root to wire automatically. Deployment must select the session-aware stream interceptor for every node service and supervise one consumer per replica. No HTTP/gRPC administrator lifecycle API, RBAC, PostgreSQL driver/migration runner, live PostgreSQL integration suite, readiness endpoint, or production deployment manifest is added here.
