# NOVA device enrollment protocol package

This module contains the byte-level NOVA device-enrollment PoP v1 protocol and an interface-driven enrollment service core. It is intentionally independent of HTTP routing, OIDC provider integration, PostgreSQL driver and CA implementation.

## v1 rules

- Domain prefix: ASCII `NOVA-DEVICE-ENROLLMENT\0V1\0`.
- Strings: `audience` is non-empty UTF-8, NUL-free and at most 255 bytes. `tenant_id`, `device_id` and `key_id` are ASCII identifiers matching `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`. Each is encoded as u16 big-endian byte length + bytes.
- Fixed fields in order: challenge_id (16 UUID network-order bytes), nonce (32 bytes), SPKI SHA-256 (32 bytes), CSR SHA-256 (32 bytes).
- Tail: purpose (one byte; 0x01 initial enrollment), expiry (u64 big-endian Unix milliseconds).
- Digest: SHA-256 of the entire encoded transcript.
- Signature: ASN.1 DER ECDSA P-256 signature over the 32-byte digest. Only P-256 SPKI is accepted.

The verifier receives the exact SPKI and transcript values loaded from the server-side challenge record. Do not accept a client-serialized transcript as authoritative. CSR parsing, CSR/SPKI equality, challenge ownership, expiry, one-time consumption, tenant authorization and atomic issuance remain responsibilities of the control-plane transaction.

## Service core

The `service` package validates P-256 CSRs, creates server-generated device/key/challenge IDs, returns the exact transcript bytes for signing, verifies CSR/SPKI binding and proof-of-possession, and delegates one-time challenge consumption plus issuance-outbox insertion to a transactional `Store` interface. Its tests cover idempotency, expiry, tenant/user binding, tampering, replay and concurrent completion.

The `store` package now implements the PostgreSQL Store with pgx. Challenge creation atomically inserts the pending device, first key generation and challenge; completion conditionally consumes the challenge and atomically inserts the CA issuance outbox job plus the per-organization state event. The Store rechecks active organization, user and membership status inside the enrollment transaction through a constrained SECURITY DEFINER function and uses the database clock for expiry. The current resolver does not lock membership rows; revocation-vs-in-flight-request semantics remain an explicit security follow-up. PostgreSQL integration tests exercise persistence, idempotency, replay rejection and concurrent double-submit behavior.

The worker package claims issuance jobs with database-clock leases, validates a strict X.509 client-certificate profile, schedules bounded retries and activates the device/key only after certificate persistence. The test suite uses an ephemeral in-memory P-256 CA key; no production CA key or production CA adapter is included.

The HTTP API and provider-neutral OIDC middleware prototype are included. The service must only receive a `Principal` created by trusted token verification and tenant-membership middleware. Migration 0006 enables forced RLS and defines separate NOLOGIN runtime roles; migration 0007 adds a cleanup-only role. Production LOGIN principals still need provisioning in the target environment. Migration 0003_device_certificate_issuance_worker.sql adds job leases and certificate-to-challenge/outbox links.

## Run

```sh
go test ./...
go test -race ./...
go vet ./...
```


## HTTP API prototype

The httpapi package exposes POST challenge/completion handlers. The authn middleware resolves a verified issuer+subject to an explicit NOVA user identity and active membership for the organization ID in the tenant-scoped route path. The Postgres resolver checks identity, user, organization and membership status on every request. The host must inject a provider-specific access-token verifier; no OIDC provider adapter is selected yet. Use separate database pools for nova_api (Store), nova_authn (identity resolution), nova_ca_worker (issuance) and nova_rate_limiter (rate buckets). Store and limiter set transaction-local tenant context from the verified Principal. The AuthN role can only execute a SECURITY DEFINER resolver; a separate NOLOGIN nova_authn_guard function owner performs active-membership checks without granting direct table access to runtime services. Migration 0004 adds explicit issuer+subject mappings; email-based auto-linking is prohibited. See docs/INIT-007-HTTP-API.md.

## Distributed rate limiting

The ratelimit package implements shared PostgreSQL fixed-window counters per organization/user/operation. Default prototype thresholds are configurable (5 challenge requests/minute, 10 completion requests/minute). DB failures fail closed; gateway/IP DDoS controls and scheduled cleanup monitoring remain deployment tasks. Migration 0007 adds a dedicated maintenance role; CleanupExpired performs bounded database-clock deletes and CleanupRunner provides an immediate-then-interval background loop with bounded work per run and graceful context cancellation. It never runs on the request path. See docs/INIT-007-RATE-LIMIT.md.

## Device revocation prototype

The revocation package validates device IDs, reason codes and idempotency tokens. The PostgreSQL Store calls a tenant-bound SECURITY DEFINER function owned by `nova_device_lifecycle_guard`; the API role receives EXECUTE only. Revocation atomically consumes pending challenges, cancels issuance jobs, revokes certificates and keys, marks the device revoked and appends an organization-sequenced event. Device owners may revoke their own devices; organization owners/admins may revoke any device in their tenant. See `docs/INIT-007-DEVICE-REVOCATION.md`. Node synchronization and public HTTP routing are not yet implemented.

## Node revocation synchronization prototype

The `nodesync` package provides a node-principal-bound event pull/ack core with contiguous sequence validation, page bounds, cursor-gap rejection and a five-minute freshness signal. Migration 0009 creates a read-only `nova_node_sync` role and guarded cursor functions; node sync cannot directly update cursor state or read device/certificate tables. The Node Principal must come from future mTLS certificate validation; no HTTP endpoint or edge-side fail-closed/session drain is included yet. See `docs/INIT-007-NODE-REVOCATION-SYNC.md`.