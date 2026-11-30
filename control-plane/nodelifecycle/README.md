# Node Certificate Rotation and Lifecycle — INIT-008.5

This package adds the first transactional certificate rotation and node lifecycle service slice.

## Certificate rotation

`Service.Rotate` requires the caller's authenticated node ID, presented certificate serial and SHA-256 fingerprint, a signed CSR, UUID idempotency key, actor/correlation IDs and an overlap duration.

- The node must be active and the exact presented certificate must be the currently active, valid registry certificate.
- The old issuer must be active/retiring and currently within its validity; the configured new issuer must be active, valid and match the configured CA certificate fingerprint.
- CSR signature is checked. Node identity comes from the authenticated registry principal; CSR subject/SAN does not select the node identity.
- The returned leaf must pass the strict node certificate profile and verify against the configured CA for client authentication.
- In one serializable PostgreSQL transaction, the old certificate becomes `retiring`, the replacement becomes `active`, the idempotency result and public certificate DER are stored, and an audit record is appended.
- Overlap is bounded to 10 minutes. The existing PostgreSQL partial unique index allows only one `active` leaf; the old `retiring` leaf is accepted by the existing resolver only until `overlap_until`.
- Same idempotency key + same node + same prior fingerprint + same CSR returns the same public certificate. Conflicting reuse is rejected.

The node generates and retains its new private key locally. This service accepts CSR DER only.

## Node lifecycle

- `SuspendNode`: active -> suspended. The existing resolver rejects new authentication because node state is no longer active.
- `ResumeNode`: suspended -> active only when a valid active certificate and valid issuer exist.
- `RevokeNode`: terminal revocation. The node is marked revoked, active/retiring certificates are revoked, outstanding unconsumed enrollment tokens are revoked, and audit is appended in one transaction.
- `RevokeCertificate`: revokes the exact node/serial/fingerprint tuple and appends audit.

All lifecycle transitions use row locks and serializable transactions; invalid transitions and missing rows fail closed. Revocation reasons are bounded and recorded in audit details.

## Revocation event propagation — INIT-008.6

Lifecycle transitions now append a durable outbox event in the same PostgreSQL transaction as the state change and audit record. A rollback therefore cannot leave an event for a state change that did not commit. Events use a transactionally allocated global sequence so rollback does not create false cursor gaps.

See control-plane/noderevocation for the leased at-least-once dispatcher, persistent fail-closed consumer cursor and local stream-cancellation registry. Event publication is asynchronous; the database transition is committed before publication, so deployment must run a supervised dispatcher and monitor outbox age/backlog.

## Operational boundary and known gaps

- These methods are service-layer functions, not HTTP/gRPC endpoints. Authentication, administrator authorization, RBAC, rate limiting and request schema validation must be supplied by a future API adapter.
- Resolver checks reject revoked/suspended credentials on the next authorization check. This PR does **not** implement server-pushed revocation fan-out, active-stream termination, lease renewal or connection drain. Existing long-lived streams may remain alive until the transport/server enforces a separate session policy.
- No live PostgreSQL integration test, driver, migration runner, migration execution or production signer configuration is included. SQL behavior must be validated against the deployment PostgreSQL version before rollout.
- The CA signer interface is not context-aware. Production KMS/HSM adapters must enforce strict internal timeouts and bounded concurrency. A timeout after external signing may leave an unused certificate at the signer, while the DB transaction rolls back.
- The caller must authenticate the presented certificate before invoking `Rotate`; this package independently verifies the exact registry tuple but is not an mTLS interceptor.
- Certificate rotation does not silently change node identity or organization binding.
- Production revocation publication, CRL/OCSP integration (if required), session drain, rotation scheduling and recovery tooling remain follow-up work.
