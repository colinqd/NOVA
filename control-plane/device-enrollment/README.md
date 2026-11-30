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

The `store` package now implements the PostgreSQL Store with pgx. Challenge creation atomically inserts the pending device, first key generation and challenge; completion conditionally consumes the challenge and atomically inserts the CA issuance outbox job plus the per-organization state event. The Store rechecks active organization, user and membership rows under share locks and uses the database clock for expiry. PostgreSQL integration tests exercise persistence, idempotency, replay rejection and concurrent double-submit behavior.

The worker package claims issuance jobs with database-clock leases, validates a strict X.509 client-certificate profile, schedules bounded retries and activates the device/key only after certificate persistence. The test suite uses an ephemeral in-memory P-256 CA key; no production CA key or production CA adapter is included.

No HTTP endpoints or OIDC middleware are included yet. The service must only receive a `Principal` created by trusted OIDC and tenant-membership middleware. RLS is not enabled; runtime roles must not receive table access until tenant RLS is provisioned and tested. Migration 0003_device_certificate_issuance_worker.sql adds job leases and certificate-to-challenge/outbox links.

## Run

```sh
go test ./...
go test -race ./...
go vet ./...
```


## HTTP API prototype

The httpapi package exposes POST challenge/completion handlers. The authn middleware resolves a verified issuer+subject to an explicit NOVA user identity and active membership for the organization ID in the tenant-scoped route path. The Postgres resolver checks identity, user, organization and membership status on every request. The host must inject a provider-specific access-token verifier; no OIDC provider adapter is selected yet. Use separate database pools for nova_api (Store), nova_authn (identity resolution), nova_ca_worker (issuance) and nova_rate_limiter (rate buckets). Store and limiter set transaction-local tenant context from the verified Principal. The AuthN role can only execute a SECURITY DEFINER resolver; a separate NOLOGIN nova_authn_guard function owner performs row-locking active-membership checks without granting UPDATE rights to runtime services. Migration 0004 adds explicit issuer+subject mappings; email-based auto-linking is prohibited. See docs/INIT-007-HTTP-API.md.

## Distributed rate limiting

The ratelimit package implements shared PostgreSQL fixed-window counters per organization/user/operation. Default prototype thresholds are configurable (5 challenge requests/minute, 10 completion requests/minute). DB failures fail closed; gateway/IP DDoS controls and an expired-bucket cleanup worker remain deployment tasks. See docs/INIT-007-RATE-LIMIT.md.