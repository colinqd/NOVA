# INIT-007 — Device Enrollment & Credential Lifecycle Design

**Status:** proposed design baseline; implementation and security review pending.
**Parent:** INIT-007 / [Issue #8](https://github.com/colinqd/NOVA/issues/8)
**Transport prerequisite:** [INIT-002A QUIC mTLS PoC](https://github.com/colinqd/NOVA/pull/27) (Draft; CI passed, review pending)
**Related decision:** [ADR-0005 — Device Identity & Tunnel Authentication](adr/0005-device-authentication.md)

This document defines the control-plane lifecycle for device keys and short-lived device certificates. It is a design artifact, not an implemented CA, enrollment API or production schema.

## 1. Goals and non-goals

### Goals
- Bind an authenticated account and tenant to one independently generated device key.
- Prove possession of the corresponding private key before issuing a device certificate.
- Keep private key material on the device and expose only a signing capability to the networking engine.
- Support enrollment, renewal, key rotation, suspension, revocation, recovery and audit.
- Make revocation state converge across online nodes with a measurable freshness bound.
- Keep device identity separate from user identity, tenant entitlement and egress authorization.

### Non-goals
- Storing or backing up device private keys on the control plane.
- Treating a client-supplied device ID, tenant ID, platform label or attestation claim as authoritative.
- Requiring hardware attestation for every platform in the first release.
- Enabling QUIC 0-RTT or TLS post-handshake client authentication.
- Logging visited destinations, packet payloads or user browsing activity.

## 2. Trust boundaries and authority

| Component | Authority |
|---|---|
| OIDC identity provider | Authenticates the human account; does not authenticate a device key |
| NOVA control plane | Authorizes enrollment, allocates device ID, records device state, issues/rotates/revokes certificates |
| Device key provider | Generates and uses the private key; private key is non-exportable where platform APIs support it |
| Certificate issuer | Signs a constrained device certificate after the control plane approves proof-of-possession |
| NOVA edge node | Verifies certificate chain and current device status; applies tenant and policy authorization |
| Tenant administrator | May approve, suspend or revoke devices within the tenant's administrative authority |

The device certificate proves possession of a key and a pseudonymous device identity. It is not a bearer token and does not by itself grant subscription entitlement, node access, routing permission or egress permission.

## 3. Device identity and key profile

### 3.1 Identifiers
- `tenant_id`: server-assigned tenant identifier.
- `user_id`: stable internal account subject mapped from validated OIDC issuer + subject; never use email as the primary key.
- `device_id`: random server-generated opaque identifier, immutable for the lifetime of the device record.
- `key_id`: server-generated identifier for one public-key generation; rotation creates a new key_id.
- `certificate_serial`: issuer-generated unique serial number.

No account email, display name, phone number or human-readable device name is encoded into the certificate SAN.

### 3.2 Key requirements
- Initial algorithm: ECDSA P-256 / SHA-256, subject to cross-platform API verification.
- Key generated locally by the platform provider; private key bytes never leave the provider.
- Control plane stores public-key SubjectPublicKeyInfo (SPKI), SHA-256 SPKI fingerprint, algorithm and assurance metadata only.
- The Rust networking engine receives an opaque signer handle or a narrow sign operation; it never receives private key bytes.
- Each rotation creates a new key pair and key_id. Never overwrite the historical key record.

Platform assurance is recorded as an evidence level, not a user assertion:
- `software`: software-backed key; lowest assurance.
- `os_keystore`: platform keystore/OS-protected key, verified by platform-specific integration.
- `hardware_backed`: StrongBox, Secure Enclave, TPM or equivalent proven by a platform-specific attestation verifier.
- `unknown`: legacy/imported or insufficient evidence.

A client-provided string such as `hardware_backed` is never accepted as proof.

### 3.3 Certificate profile (proposed)
- X.509 v3, TLS client-auth EKU only.
- Key usage: digitalSignature.
- URI SAN exactly: `spiffe://device.nova/tenant/{tenant_id}/device/{device_id}`.
- Pseudonymous identifiers only; no email/account PII.
- Short lifetime. ADR-0005's 24-hour value remains an experimental starting point, not a locked policy; final TTL must be selected after mobile reconnect and CA operational testing.
- CA chain: offline root; constrained online intermediate held behind KMS/HSM or equivalent signing boundary.
- The issuer, not the CSR, sets subject, SAN, EKU, key usage, validity and serial.

The URI SAN profile remains proposed until security review and interoperability testing. Any change to its grammar requires a versioned profile and migration plan.

## 4. Enrollment protocol

### 4.1 Preconditions
1. User authenticates through OIDC Authorization Code + PKCE.
2. Control plane validates issuer, audience, signature, nonce, expiry and subject; it derives the internal user_id from issuer + subject.
3. User selects an authorized tenant context. Membership and enrollment permission are checked server-side.
4. Device creates a fresh P-256 key pair using the platform key provider and produces a CSR. The CSR signature is verified; requested names/extensions are ignored.
5. Client submits only public key material, CSR and non-authoritative platform metadata. No private key material is accepted.

### 4.2 Challenge creation
`POST /v1/device-enrollments/challenges`

Authenticated request includes the CSR/SPKI, requested tenant context and a client-generated idempotency key.

The control plane:
- checks user membership, tenant enrollment policy, per-user/per-tenant quotas and rate limits;
- allocates an opaque device_id and key_id, or uses a pre-authorized invitation slot;
- creates a cryptographically random 256-bit nonce;
- stores a one-time challenge bound to user_id, tenant_id, device_id, key_id, the exact 32-byte public nonce, SPKI fingerprint, CSR hash, OIDC session subject, purpose and expiry;
- returns challenge_id, nonce, exact signing transcript version and expiry.

Challenge TTL: 5 minutes initially, configurable. A challenge is single-use and consumed atomically. Expired or consumed challenges cannot be replayed.

### 4.3 Proof of possession and completion
`POST /v1/device-enrollments/complete`

The device signs a domain-separated, unambiguous transcript using the private key associated with the submitted SPKI. The transcript binds:
- protocol label/version (`NOVA-DEVICE-ENROLLMENT-V1`);
- challenge_id and nonce;
- tenant_id and server-assigned device_id;
- key_id and SPKI SHA-256 fingerprint;
- CSR SHA-256 fingerprint;
- challenge expiry and purpose.

#### Normative transcript encoding (v1 proposal)

To remove serializer ambiguity, v1 uses a binary, length-prefixed transcript. Do not sign JSON, CBOR with unspecified canonicalization, or a client-constructed URI string.

- Prefix: ASCII bytes `NOVA-DEVICE-ENROLLMENT\0V1\0`.
- Fields follow in this exact order:
  1. `audience`: UTF-8 string, unsigned 16-bit big-endian byte length followed by bytes (deployment-specific control-plane audience).
  2. `challenge_id`: 16 bytes in RFC 4122 UUID network byte order (the server-generated UUID's canonical 16-byte representation).
  3. `nonce`: 32 random bytes.
  4. `tenant_id`: UTF-8 string, unsigned 16-bit big-endian byte length followed by bytes.
  5. `device_id`: UTF-8 string, unsigned 16-bit big-endian byte length followed by bytes.
  6. `key_id`: UTF-8 string, unsigned 16-bit big-endian byte length followed by bytes.
  7. `spki_sha256`: exactly 32 bytes.
  8. `csr_sha256`: exactly 32 bytes.
  9. `purpose`: one byte; `0x01` = initial enrollment.
  10. `expires_at_unix_ms`: unsigned 64-bit big-endian integer.
- \`audience\` is valid UTF-8, non-empty, NUL-free and at most 255 bytes. IDs are ASCII matching \`[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\`.
- Hash the complete transcript with SHA-256; sign the 32-byte digest with the challenged key using ECDSA P-256 / SHA-256. Verify using the exact SPKI stored with the challenge.
- The audience is environment-specific to prevent cross-environment replay. The challenge ID, nonce and purpose prevent cross-challenge and cross-operation replay.
- The server reconstructs the transcript from stored challenge fields. It never accepts the client-supplied transcript as authoritative.

The binary format is a prototype specification and has an isolated Go encoder/verifier implementation for test vectors. It remains provisional until protocol/security review freezes v1 before external client interoperability or production enrollment. Any incompatible change requires a new protocol version/prefix.

The server verifies:
1. challenge exists, is unexpired, unused and matches the authenticated user and tenant;
2. CSR signature is valid and its public key exactly matches the challenged SPKI;
3. proof-of-possession signature verifies over the exact transcript;
4. challenge is atomically consumed in the same transaction as device/key activation and certificate issuance intent;
5. tenant policy, device quota and risk checks still pass.

If any check fails, no certificate is issued. Error responses must not reveal whether a particular device ID or account exists.

### 4.4 Issuance
After proof-of-possession succeeds:
- CA service creates the certificate from server-controlled profile fields.
- Issuer records certificate serial, issuer ID, key_id, device_id, not_before, not_after and status.
- Control plane returns certificate chain and profile version over authenticated TLS.
- Device verifies the returned certificate public key matches its local key before installation.
- Device record transitions from `pending` to `active` only after issuance is durably recorded.

The CA signing key is never available to the API process or device. Issuance is idempotent by enrollment transaction ID; retries must not create uncontrolled duplicate active credentials.

## 5. Renewal and key rotation

### Renewal with the same key
- Requires a currently active device certificate (mTLS) and a fresh authenticated control-plane authorization.
- Device proves possession by signing a one-time renewal challenge.
- Server rechecks account membership, tenant policy, device status and revocation freshness.
- Issuer creates a new serial with the same key_id and a new validity window.
- Old certificate remains valid only until its recorded expiry or explicit revocation; overlapping validity must be bounded and policy-controlled.

### Rotation to a new key
- New key is generated locally; private key never leaves device.
- Existing active device authenticates the request and authorizes the replacement key.
- New key independently signs a rotation challenge bound to the old device identity and new SPKI.
- Server verifies both old-key authorization and new-key proof-of-possession.
- New key_id and certificate are issued; activation is atomic.
- Old key/certificate enters `retiring` with a short, explicit overlap window, then is revoked.
- Lost or compromised old key uses account recovery / administrator approval and a higher-risk workflow; do not silently bypass proof-of-possession.

## 6. Device and credential state machines

### Device state
`pending -> active -> suspended -> active`
`active -> revoked`
`pending -> expired | rejected`
`revoked` is terminal. Recovery creates a new device identity or a new enrollment according to policy; it does not reactivate a compromised key.

### Credential state
`pending -> active -> retiring -> expired`
`active -> revoked`
`pending -> rejected`
Credential revocation is terminal. A device can have multiple historical credentials, but only explicitly authorized active key generations may authenticate.

### State transition controls
- Every transition includes actor, reason code, request ID, timestamp and monotonic tenant/device event sequence.
- State transitions use compare-and-swap / optimistic version checks.
- Tenant administrators can only operate within tenant scope.
- High-risk actions require step-up authentication and may require a second administrator for enterprise tenants.

## 7. Revocation distribution and node enforcement

### Event model
Control plane writes a durable, monotonically sequenced revocation event in the same transaction as the state change. Nodes consume an authenticated event stream and persist their last applied sequence/cursor.

Event fields: event_id, sequence, tenant_id, device_id, key_id/certificate_serial, action, reason_code, issued_at, policy_version. Do not include PII or traffic metadata.

### Initial service objectives
- Online nodes receive and apply ordinary revocation events within 60 seconds at p95.
- If a node's revocation/policy state is older than 5 minutes, it fails closed for new device sessions.
- High-risk revoke triggers immediate session drain/close on connected nodes.
- Reconnection performs cursor reconciliation; gaps require a full signed snapshot before accepting new sessions.
- Event delivery is at-least-once; consumers are idempotent by event_id and monotonic sequence.
- A node acknowledges only after durable application. Metrics report lag and cursor health, not user destinations.

These are proposed engineering targets. Load testing and threat modeling must validate them before they become production SLAs.

## 8. Data model (logical)

| Table | Important fields | Constraints |
|---|---|---|
| `devices` | device_id, tenant_id, user_id, state, display_label, created_at, updated_at, version | unique device_id; tenant-scoped access; no private key |
| `device_keys` | key_id, device_id, spki_der, spki_sha256, algorithm, assurance_level, attestation_ref, state, created_at | unique key_id and fingerprint policy; public key only |
| `device_enrollment_challenges` | challenge_id, tenant_id, user_id, device_id, key_id, audience, nonce, spki_sha256, csr_sha256, purpose, expires_at, consumed_at | unique challenge_id; one-time consume; TTL cleanup |
| `device_certificates` | certificate_id, device_id, key_id, issuer_id, serial, not_before, not_after, state, profile_version | unique issuer_id + serial |
| `device_state_events` | event_id, tenant_id, device_id, sequence, actor_id, action, reason_code, created_at | unique event_id; unique tenant/device/sequence |
| `node_revocation_cursors` | node_id, tenant_id or scope, last_sequence, last_applied_at, snapshot_version | node-scoped access |

All tenant-owned rows require tenant_id and database-enforced tenant isolation (RLS where supported). Service roles are narrowly scoped. Node replication/read models expose only the minimum device/certificate state required to authenticate, revoke and drain sessions.

The exact 32-byte nonce is stored with the challenge because the server must reconstruct the byte-exact signed transcript. It is public challenge material (returned to the client), not a secret; it must never be logged. Store only the nonce, not a reusable authentication secret. CSR and certificate bytes are retained only where operationally required, encrypted at rest and subject to a defined retention policy.

## 9. API surface (proposed)

| Method | Route | Purpose |
|---|---|---|
| POST | `/v1/device-enrollments/challenges` | Create enrollment challenge |
| POST | `/v1/device-enrollments/complete` | Verify PoP and issue initial credential |
| GET | `/v1/devices` | List caller-authorized devices |
| GET | `/v1/devices/{device_id}` | Read device state |
| POST | `/v1/devices/{device_id}/renewals` | Renew current credential |
| POST | `/v1/devices/{device_id}/rotations` | Rotate key/certificate |
| POST | `/v1/devices/{device_id}/suspensions` | Suspend device |
| POST | `/v1/devices/{device_id}/revocations` | Revoke device/key |
| GET | `/v1/device-events` | Authorized admin audit view; no traffic history |

Admin routes require tenant-scoped RBAC and step-up auth for revoke/rotation recovery. Internal node event delivery uses a separate authenticated channel, not the public user API.

## 10. Abuse prevention, audit and privacy

- Rate limit challenge creation and completion by account, tenant, device fingerprint and network risk bucket.
- Enforce idempotency keys and atomic one-time challenge consumption.
- Reject malformed/oversized CSRs, unsupported algorithms, duplicate SANs and unexpected critical extensions.
- Apply proof-of-possession before any certificate issuance operation.
- Use generic external errors for account/device enumeration resistance; detailed reason codes remain in restricted security audit.
- Record security events (enrollment accepted/denied, rotation, suspension, revocation, node lag) without private key material, raw nonce, CSR secrets, browsing destinations or payloads.
- Never log access tokens, refresh tokens, private key bytes, signatures over reusable secrets or full certificate request bodies.
- Define retention and deletion for rejected enrollment artifacts and audit metadata.

## 11. Failure semantics

- CA unavailable: enrollment remains pending/retryable; do not activate a device without durable certificate issuance.
- Database transaction conflict: retry idempotently; never consume a challenge without recording the corresponding state transition.
- Revocation stream unavailable: nodes may continue existing sessions only within policy; deny new sessions when freshness exceeds 5 minutes.
- Node cursor gap: fetch and verify a signed snapshot; do not advance cursor across missing events.
- Device key unavailable: require re-enrollment or approved recovery; never fall back to exporting private key bytes.
- Clock uncertainty: reject challenge/certificate operations when clock skew exceeds configured bound; monitor node time synchronization.

## 12. Implementation sequence

1. Freeze the enrollment transcript and certificate profile in a reviewed protocol spec.
2. Add database migrations and RLS tests for device/key/challenge/certificate/event records.
3. Implement challenge issuance and one-time PoP verification in the Go control plane.
4. Add a CA issuer interface backed by a managed signing service; start with a test CA, never production root material.
5. Implement a software test signer and end-to-end enrollment tests; then integrate platform key providers individually.
6. Implement renewal and key rotation with dual-proof tests.
7. Implement durable revocation events, node cursors, freshness fail-closed and session drain.
8. Run abuse, concurrency, replay, tenant-isolation and failure-injection tests.
9. Complete independent security review before enabling real user enrollment.

## 13. Open decisions before implementation

- Final device URI SAN grammar and whether tenant_id is encoded directly or via opaque tenant-scoped identifier.
- Certificate TTL and overlap window.
- OIDC issuer/subject mapping and multi-tenant account semantics.
- Whether first release permits software-backed keys on all platforms or requires a minimum assurance by tenant policy.
- Attestation policy and supported platform evidence formats.
- CA vendor/service, key custody, intermediate rotation and disaster recovery.
- Node revocation event transport, snapshot signing and maximum offline grace.
- Device count quotas and enterprise administrator approval policy.

No production API, database migration, certificate issuer or platform signer should be implemented until these decisions have explicit owners and the protocol/security review is complete.
