# INIT-007 — Atomic Device Revocation

Status: PostgreSQL-backed revocation core prototype. No public endpoint or node sync protocol is exposed yet.

## Authorization

The revocation service accepts only a trusted OIDC-derived tenant Principal. The database revalidates active membership inside the same transaction. A device owner may revoke their own device; organization owners and admins may revoke devices owned by other members. Other roles cannot revoke another user's device.

## Atomic state transition

Migration 0008 adds a constrained SECURITY DEFINER function owned by a NOLOGIN/NOBYPASSRLS lifecycle guard. The runtime API receives EXECUTE only; it does not gain direct UPDATE rights on devices, keys, certificates or the issuance queue.

A single transaction:
1. Validates the transaction-local organization/user context against function arguments.
2. Rechecks active membership.
3. Serializes idempotency-key reuse with a transaction-scoped advisory lock.
4. Locks issuance jobs before the device row, matching the CA worker's lock order.
5. Consumes outstanding challenges.
6. Cancels pending, retryable or processing issuance jobs and clears worker leases.
7. Revokes active/retiring certificates and pending/active/retiring device keys.
8. Marks the device revoked.
9. Allocates the next organization event sequence and appends one device_revoked event.

A repeated request with the same idempotency key and same device returns the original event sequence. Reusing the key for another device returns an idempotency conflict. A distinct request against an already-revoked device may append an additional audit event but does not change credential state.

The event metadata contains only aggregate counts of revoked certificates, revoked keys and cancelled issuance jobs. It does not include certificate DER, SPKI, CSR, nonce or private material.

## Worker race behavior

Revocation and certificate completion lock issuance jobs before device rows. If revocation wins, the job becomes terminal_failed and a worker holding an external issuer result cannot activate the device. If issuance commits first, revocation then marks the newly issued certificate, key and device revoked in its own event sequence.

The CA signing call remains outside database transactions. No external CA call is made by the revocation operation.

## Error semantics

- Invalid request: rejected before persistence.
- Missing/inactive principal, cross-tenant target or insufficient role: generic enrollment rejection; do not disclose device existence.
- Idempotency key reused for another device: explicit conflict.
- Database/infrastructure failures: returned as errors; the HTTP layer must map them to 503 without exposing SQL details.

## Current boundaries

- This slice adds the service core and PostgreSQL operation, not an HTTP route.
- Node event pull/ack, node mTLS identity, cursor gap detection and stale-state fail-closed behavior are separate follow-up work.
- No production CA integration, CRL/OCSP publication or live session drain is included.
- The target 60-second p95 revocation propagation and five-minute stale-state policy are not yet demonstrated.
