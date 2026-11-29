# INIT-007 — Device Enrollment Database Schema

**Status:** implementation draft; requires PostgreSQL integration CI and security review before deployment.
**Migration:** db/migrations/0002_device_enrollment.sql
**Parent:** [INIT-007 / Issue #8](https://github.com/colinqd/NOVA/issues/8)

## Compatibility with the existing schema

The repository already has devices with UUID id, user_id, organization_id, public_key, and a constrained status. This migration extends that model; it does not create a second devices table.

- devices remains the device identity record. Its existing public_key is retained as a compatibility projection of the currently active SPKI.
- device_keys is the canonical append-only key-generation history. The private key is never stored.
- device_enrollment_challenges binds a one-time challenge to organization, user, device, key, audience, the exact 32-byte public nonce, SPKI hash, CSR hash, purpose and expiry.
- device_certificate_issuance_jobs is a transactional outbox. The challenge-consumption transaction inserts one issuance job; a worker invokes the CA outside the DB transaction.
- device_certificates records issued public certificate material and lifecycle state.
- organization_device_event_counters allocates a monotonic sequence per organization.
- device_state_events records state transitions with the organization sequence.
- node_revocation_cursors tracks each node's durable cursor for each organization.

## Atomic challenge consumption

The API must perform the following in one transaction after OIDC, membership, CSR and PoP checks:

1. Lock the challenge row (SELECT ... FOR UPDATE) or use a conditional update.
2. Consume only if consumed_at IS NULL and expires_at > clock_timestamp().
3. Verify the stored challenge ownership, key binding, audience, purpose and hashes against server-reconstructed values.
4. Insert exactly one device_certificate_issuance_jobs row for the challenge.
5. Allocate an organization sequence by incrementing organization_device_event_counters with UPDATE ... RETURNING; insert the matching event.
6. Commit. The CA worker then processes the outbox idempotently by challenge_id.

A lost response can be retried by idempotency key. A consumed challenge must never be restored or re-used. A CA timeout leaves the outbox job retryable; it must not silently reactivate a device.

## Event sequencing

The previous design draft described a tenant/device event sequence while the cursor was tenant-scoped. That was ambiguous. This implementation chooses a per-organization monotonic sequence so each node can advance a single cursor for each organization and detect missing events. Sequence allocation and event insertion must occur in the same transaction.

## Constraints and deferred gates

- Composite foreign keys bind every key, challenge, certificate and event to the same device and organization.
- SPKI and CSR hashes are fixed at 32 bytes; the exact public nonce is stored as 32 bytes because the server must reconstruct the signed transcript. The nonce is never logged.
- Protocol v1 purpose is constrained to initial enrollment (1).
- Only one active key generation is allowed per device.
- Certificate serials are unique per issuer.
- Existing status values remain supported; suspended is added.
- No RLS is enabled by this migration. The initial schema has no non-owner runtime roles. Before any application/node role receives table access, provision least-privilege roles and install/force tenant RLS policies with a trusted tenant-context mechanism. The existing baseline's explicit RLS warning remains in force.

## Validation

The companion workflow applies migrations 0001 and 0002 to a clean PostgreSQL service and runs structural assertions. This is migration-application validation, not a substitute for transaction/concurrency tests, RLS tests or security review.
