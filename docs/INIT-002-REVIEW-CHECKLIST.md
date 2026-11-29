# INIT-002 — Security Review Checklist

Do not mark complete until each item has an owner, evidence and reviewer sign-off.

## Identity and credentials
- [ ] Document login/session token format, rotation and revocation.
- [ ] Prove device keys are generated on-device and never uploaded in plaintext.
- [ ] Validate Android Keystore, Apple Keychain/Secure Enclave, Windows CNG/TPM and Linux TPM2/secret-store options.
- [ ] Verify QUIC initial-handshake client certificate support in the selected transport library.
- [ ] Verify the library can sign with a platform-held non-exportable key through a signer callback/bridge.
- [ ] Compare RFC 9261 Exported Authenticators only if a standard library API is available.
- [ ] Compare device mTLS with short-lived proof-of-possession credentials for control-plane HTTP APIs.
- [ ] Set expiry, renewal, lost-device and account-recovery procedures.

## Data plane
- [ ] Node performs authorization independently of client claims.
- [ ] Define fail-closed behavior when policy/revocation status is stale.
- [ ] Enforce destination policy after DNS resolution; block prohibited ranges by default.
- [ ] Bound handshakes, streams, datagrams, memory, CPU and per-device bandwidth.
- [ ] Define UDP anti-abuse and rate limits.

## Control plane and tenancy
- [ ] Define RBAC matrix for personal and enterprise tenants.
- [ ] Add PostgreSQL RLS roles/tests; app role must not own protected tables or have BYPASSRLS.
- [ ] Verify tenant ID comes from authenticated membership.
- [ ] Require MFA and audited operator actions.

## Privacy and operations
- [ ] Usage events contain byte counts and billing dimensions only.
- [ ] Define minimal logs, access controls and retention.
- [ ] Define node credential revocation and incident response.
- [ ] Define signed releases, SBOM and dependency update process.

## Protocol and platform
- [ ] Disable 0-RTT in initial profile.
- [ ] Fuzz parsers and configuration decoders.
- [ ] Validate native VPN permissions/entitlements on all platforms.
- [ ] Complete protocol review and third-party security assessment before production.
