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

The Store contract requires challenge consumption, outbox insertion and organization event-sequence allocation to be one database transaction. No PostgreSQL Store implementation, HTTP endpoints, OIDC middleware, CA worker or production key custody is included yet. The service must only receive a `Principal` created by trusted OIDC and tenant-membership middleware.

## Run

```sh
go test ./...
go test -race ./...
go vet ./...
```
