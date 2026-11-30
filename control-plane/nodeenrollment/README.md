# Node Enrollment and Certificate Lifecycle — INIT-008.4

This package implements the first server-side enrollment service slice.

## Flow

1. An administrator/control-plane workflow creates a `pending` row in `nova_control.nodes`.
2. `CreateToken` locks and verifies that pending node and its immutable organization binding.
3. It creates a 256-bit CSPRNG bearer token with a maximum 15-minute lifetime. Only an HMAC-SHA256 digest is stored; the HMAC pepper is injected and must be held in a secret manager/KMS, never in PostgreSQL or source control.
4. The node generates its own ECDSA P-256 private key locally and submits only a signed CSR.
5. `Enroll` validates and consumes the token, verifies the CSR, calls the injected signer, validates the returned leaf certificate against the configured CA, records the certificate, activates the node, records an idempotency result and appends audit — all in one PostgreSQL transaction.
6. A retry with the same idempotency key, token and CSR returns the same public certificate. Reusing the key with a different token or CSR is rejected.

## Security boundaries

- Token is bound to node UUID, organization UUID, purpose and expiry; it is single-use and revocable at the database layer.
- Database stores only the token digest. Raw tokens, CSR contents and private keys must not be logged. The returned certificate DER is public material.
- Node identity is injected from the token-bound database record, never from CSR subject/SAN or caller-supplied organization metadata.
- Private keys are never accepted by this service.
- The configured issuer row must be active, in validity, and have a SHA-256 fingerprint matching the configured CA certificate.
- Any SQL, signer, certificate validation, audit or commit failure rolls back token consumption and all registry writes.
- Issuance executes while the token/node transaction is open to preserve DB atomicity. The current `nodeca.Issuer` interface does not accept context, so a production KMS signer must enforce a strict internal timeout and bounded concurrency. This does not provide a distributed transaction with an external signer; a signer timeout may leave an unused signed certificate, but no node activation or token consumption is committed.

## Scope / limitations

- This is a Go service package using `database/sql`; no HTTP/gRPC enrollment endpoint, admin authorization adapter, PostgreSQL driver, migration runner, or live PostgreSQL integration test is included.
- Token creation assumes the pending node has already been created by a separately authorized administrative workflow.
- Certificate rotation, node suspend/resume/revoke APIs, revocation fan-out, forced RLS, rate limiting, abuse detection and active-stream drain are future slices.
- The enrollment write role must be separate from the read-only node-auth role and granted only the required writes.
- Apply migration `0002_node_enrollment.up.sql` only in a controlled environment after reconciling organization schema and role grants. No production migration is performed by this change.
