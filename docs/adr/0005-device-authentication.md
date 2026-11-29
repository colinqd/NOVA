# ADR-0005: Device Identity and Tunnel Authentication

- **Status:** Proposed for implementation spike; not yet approved for production.
- **Date:** 2026-11-29
- **Owners:** NOVA maintainers
- **Related:** INIT-002, INIT-007, INIT-010

## Context

NOVA must support Android, iOS, Windows, macOS and Linux. A device credential must be individually revocable, prove possession of a device key, and avoid storing private key material in the control plane. Device identity is separate from the human account and enterprise membership.

QUIC uses TLS 1.3 for authentication and permits client authentication during the handshake. RFC 9001 prohibits TLS post-handshake client authentication over QUIC. RFC 9261 Exported Authenticators define a standardized post-handshake identity proof at the application layer, but support in our chosen TLS/QUIC libraries must be verified before relying on it.

## Proposed design

### 1. Separate account login from device identity
- Human sign-in: OIDC/OAuth Authorization Code with PKCE through the system browser.
- Device enrollment: the device generates its own asymmetric key; it submits only the public key and proof of possession.
- Control-plane HTTP access tokens may be sender-constrained with DPoP (RFC 9449). DPoP is an HTTP application-layer proof mechanism, not a client-authentication method by itself and not a replacement for tunnel authentication.
- Tunnel identity: use an X.509 device certificate for mutual TLS during the QUIC handshake, subject to external-signer and platform feasibility tests.

### 2. Key profile
- Preferred initial algorithm: ECDSA over NIST P-256 with SHA-256, using platform cryptographic providers.
- Private keys are generated locally and never exported to the app, engine, control plane or node.
- Rust engine receives an opaque key handle/signer interface; platform-native code performs signing.
- Hardware-backed storage is preferred and its assurance is reported accurately. Software-protected fallback is permitted only under an explicit policy and is never described as hardware-backed.
- Attestation is an optional assurance signal initially. Enterprise policy may later require verified hardware-backed keys; consumer enrollment should not assume every device has StrongBox/TPM/Secure Enclave support.

### 3. Certificate and authorization
- After enrollment proof succeeds, the control plane issues a short-lived, device-scoped client certificate.
- Certificate contains a pseudonymous device identifier, key usage and issuer metadata; it must not contain email, account name or other unnecessary PII.
- Node validates certificate chain, validity, intended EKU, device status and current tenant/subscription entitlement.
- Device revocation and policy updates propagate over the authenticated node control channel.
- Proposed initial engineering targets (to be load-tested and approved): push revocation to online nodes within 60 seconds at p95; deny new sessions when revocation/policy state is older than 5 minutes; immediately drain/close sessions on explicit high-risk revocation.
- Certificate lifetime is a tunable policy. Start experiments with 24-hour certificates; do not finalize the TTL until renewal behavior, offline behavior and CA operations are tested.

### 4. QUIC behavior
- Request client authentication during the initial TLS handshake; do not use TLS post-handshake CertificateRequest in QUIC.
- Keep certificate chains short and prefer compact ECDSA certificates to reduce handshake overhead.
- Disable 0-RTT until replay-sensitive authorization and resumption state are fully specified.
- The QUIC library must support a custom/private-key signer callback or a safe platform bridge. If it cannot, record that as a blocker rather than exporting private keys.
- Evaluate RFC 9261 Exported Authenticators only as a standards-based alternative, and only if the selected TLS library exposes conforming APIs. Do not hand-roll the authenticator.

## Platform key-provider abstraction

Define a common native interface:
- `create_key(profile) -> key_handle, public_key, assurance`
- `sign(key_handle, algorithm, message_or_digest) -> signature`
- `attest(key_handle) -> optional_attestation`
- `delete_key(key_handle)`

Platform implementation candidates:
- Android: Android Keystore; request hardware-backed/StrongBox where available and record the actual security level.
- iOS/macOS: CryptoKit Secure Enclave P-256 signing key when available; Keychain-backed fallback with lower assurance.
- Windows: CNG with Microsoft Platform Crypto Provider / TPM-backed key when available; report software KSP separately.
- Linux: TPM2-backed provider or PKCS#11 integration where provisioned; otherwise encrypted OS-secret-store fallback with explicit lower assurance.

The public key and key assurance metadata may be registered. Private key bytes must never be sent to NOVA servers.

## Alternatives considered

- **Bearer-only device token:** rejected as primary tunnel identity because token theft permits replay until expiry.
- **DPoP for tunnel directly:** not selected; RFC 9449 is defined for OAuth HTTP requests and requires request-specific proof headers.
- **TLS post-handshake client auth:** rejected for QUIC; RFC 9001 prohibits it.
- **RFC 9261 Exported Authenticators:** retained as a candidate; requires TLS library API support and application-level negotiation/validation.
- **Custom signature challenge framing:** not selected while standard TLS client auth is available; avoid designing an unnecessary authentication protocol.

## Security and operational risks
- Hardware-backed support is device-dependent; assurance levels must be visible to policy and telemetry.
- A device key can be used by malware while the device is compromised even if the key cannot be exported.
- Certificate revocation must work across disconnected nodes and regional caches.
- Client certificate identity can correlate a device across sessions; use pseudonymous IDs, minimize logs and document retention.
- Certificate chain size and handshake behavior need performance testing.

## Acceptance criteria for INIT-002 / INIT-007
- [ ] QUIC library proof-of-concept supports client certificate authentication in the initial handshake.
- [ ] Platform signer bridge is demonstrated on Android, Apple, Windows and Linux.
- [ ] Hardware assurance levels can be distinguished without overclaiming.
- [ ] Enrollment, renewal, rotation and device revocation are tested.
- [ ] Node authorization checks tenant/subscription state independently of client claims.
- [ ] No private keys or personal identifiers are included in logs or usage events.
- [ ] Security reviewer approves the final certificate profile and revocation design.
