# INIT-007 — Certificate Issuance Worker

Status: implementation prototype; production CA integration is not approved.

## Trust boundary

The enrollment service verifies the device's proof-of-possession and atomically inserts an issuance outbox job. The worker claims that job in a short PostgreSQL transaction, releases the transaction, then calls an injected Issuer interface. CA signing must never occur while holding a database transaction.

The issuer receives only server-persisted SPKI DER and server-generated tenant/device/key identifiers. It does not receive the client CSR, requested subject, SANs, or extension values. The worker constructs the expected device URI and validates the returned leaf certificate before persistence.

## Prototype X.509 profile

- Public key: ECDSA P-256.
- Signature algorithm: ECDSA with SHA-256.
- Key usage: digitalSignature only.
- Extended key usage: clientAuth only.
- Basic constraints: CA=false.
- Subject common name: NOVA device; no client-controlled subject attributes.
- Exactly one URI SAN: spiffe://device.nova/tenant/{organization-id}/device/{device-id}.
- No DNS, IP, or email SANs.
- Positive serial number no larger than 159 bits.
- Certificate must be signed by the direct issuer certificate returned by the trusted Issuer implementation.
- Profile version: nova-device-client-v1.

The 24-hour lifetime used in integration tests is a test configuration, not a locked production policy. Production certificate lifetime, root/intermediate hierarchy, revocation publication and CA key custody remain security-review decisions.

## Worker lifecycle

1. Claim one pending/retryable_failed job, or reclaim a processing job whose lease expired, using FOR UPDATE SKIP LOCKED.
2. Increment attempts and set lease_owner, claimed_at, and lease_expires_at using the database clock.
3. Load the persisted public key and server-generated identity context.
4. Ask the configured issuer to create the leaf certificate outside the database transaction.
5. Validate the leaf public key, URI SAN, KU/EKU, subject, validity, serial, profile version and direct issuer signature.
6. In one transaction, insert the certificate, activate the key and device, mark the outbox job issued, clear its lease, allocate the organization event sequence and append certificate_issued.
7. Transient issuer errors become retryable_failed with bounded exponential backoff. Invalid issuer output becomes terminal_failed. Expired worker leases are reclaimable.

The worker does not log CSR contents, SPKI bytes, certificates, private keys or challenge nonces.

## Persistence

Migration 0003_device_certificate_issuance_worker.sql adds:
- Lease owner/deadline/claim time and a status/lease consistency constraint.
- A unique link from a certificate to the challenge that authorized it.
- A link from the issuance outbox job to its resulting certificate.
- An index for expired processing leases.

Device and key status remain pending until the certificate row, outbox completion and certificate_issued event commit together.

## Test-only CA

The Go unit and PostgreSQL integration tests create a fresh P-256 self-signed test CA in process memory. The private key is ephemeral and never persisted. This exercises the issuer contract and certificate-profile validation; it is not a production CA, key-management implementation, trust-root deployment, or hardware-backed signer.

## Production gates

- Approve/freeze the certificate profile and lifetime.
- Select offline root and constrained online intermediate hierarchy.
- Implement CA key custody through HSM/KMS or an approved signer boundary; no PEM private key in the repository or ordinary application config.
- Define issuer identity, chain distribution, rotation and emergency rollover.
- Define revocation publication, node freshness, and certificate/session drain semantics.
- Add RLS and least-privilege runtime roles before exposing database access.
- Integrate authenticated HTTP endpoints and trusted OIDC tenant authorization.
