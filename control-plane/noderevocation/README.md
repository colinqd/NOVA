# Revocation Event Delivery — INIT-008.6

This package supplies the durable outbox dispatcher, persistent consumer cursor and process-local stream cancellation primitives.

## Event production

The node lifecycle service inserts events in the same PostgreSQL transaction as each state transition: node suspend/resume/revoke, exact certificate revoke, and certificate rotation. The transactional sequence row is locked and incremented in the same transaction. Unlike a PostgreSQL identity/sequence, it does not create false cursor gaps on rollback. A failed lifecycle transaction rolls back both the state mutation and event.

## Delivery semantics

- Outbox delivery is at-least-once. Publishers and consumers must be idempotent by event_id / sequence.
- A lease is claimed before publish; successful publish is acknowledged. Failed publish releases the lease and schedules bounded exponential retry (up to 15 minutes).
- The dispatcher intentionally preserves strict global ordering and processes one event at a time. This is conservative and may limit throughput; partitioning by node/tenant requires a matching per-partition cursor design.
- A publisher timeout after remote acceptance but before ack can cause duplicate delivery.
- PersistentCursor rejects gaps with ErrCursorGap; consumers must stop applying events and reconcile from authoritative state before resuming. Persist the cursor only after applying the event.
- ApplyToSessions cancels local streams for node suspend/revoke and for an exact revoked certificate serial.

## Session termination boundary

SessionRegistry is process-local. It can cancel stream contexts in the same Control Plane process, but it is not cross-replica coordination. Every gRPC stream handler must register its authenticated node ID and certificate serial and use the returned context for the full stream lifetime. The event consumer must call ApplyToSessions after validating and applying each event.

For multiple Control Plane replicas, run one `Consumer` with a `SQLReader`, a `PersistentCursor`, and a local `SessionRegistry` on every replica. Give each replica a unique, stable consumer name. Each consumer polls the durable outbox history independently and applies each event to its own local sessions. The external broker publisher is optional for this local fan-out path. See `DEPLOYMENT.md` for startup and fail-closed behavior.

## Not included

No HTTP/gRPC lifecycle API, administrator RBAC adapter, production server composition root, active PostgreSQL integration test, migration runner, or deployment readiness integration is included. The per-replica consumer loop is provided but must be supervised by the host service. The migration must be reviewed and tested against the target PostgreSQL version before deployment.
