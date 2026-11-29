# NOVA device enrollment protocol package

This package implements the byte-level NOVA device-enrollment proof-of-possession (PoP) transcript v1. It is intentionally independent of HTTP, persistence, OIDC and CA signing.

## v1 rules

- Domain prefix: ASCII `NOVA-DEVICE-ENROLLMENT\0V1\0`.
- Strings: audience, tenant_id, device_id and key_id; audience is non-empty UTF-8, NUL-free and at most 255 bytes; tenant_id, device_id and key_id are ASCII identifiers matching [A-Za-z0-9][A-Za-z0-9._:-]{0,127}. Each is encoded as u16 big-endian byte length + bytes.
- Fixed fields in order: challenge_id (16 bytes), nonce (32 bytes), SPKI SHA-256 (32 bytes), CSR SHA-256 (32 bytes).
- Tail: purpose (one byte; 0x01 initial enrollment), expiry (u64 big-endian Unix milliseconds).
- Digest: SHA-256 of the entire encoded transcript.
- Signature: ASN.1 DER ECDSA P-256 signature over the 32-byte digest. Only P-256 SPKI is accepted.

The verifier receives the exact SPKI and transcript values loaded from the server-side challenge record. Do not accept a client-serialized transcript as authoritative. CSR parsing, CSR/SPKI equality, challenge ownership, expiry, one-time consumption, tenant authorization and atomic issuance remain responsibilities of the control-plane transaction.

## Scope and security boundary

This is protocol code, not a complete enrollment service. It does not generate device keys, validate OIDC, parse CSRs, persist or consume challenges, issue certificates, or implement CA key custody. Production integration must add concurrency/replay and tenant-isolation tests before enabling enrollment.

## Run

```sh
go test ./...
go test -race ./...
go vet ./...
```
