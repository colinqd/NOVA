# INIT-002A — QUIC Initial-Handshake Device mTLS PoC

**Status:** isolated PoC tests pass on the latest head (CI Run #13); pending PR review/merge. This is not production-ready device authentication.

## Objective

Validate ADR-0005's central transport assumption: NOVA nodes can require X.509 device certificates during the initial TLS 1.3 handshake carried by QUIC, then bind the verified certificate identity to authoritative server-side device and tenant state.

## Implementation boundary

The isolated module at `spikes/device-mtls-reference` uses Go 1.26.0 and quic-go v0.66.0. It does not alter the production data plane or combine the INIT-003 CONNECT-UDP and CONNECT-IP Go modules.

The test server:
1. Requires a client certificate with TLS client-auth EKU and a chain anchored in the configured client CA pool.
2. Requires exactly one pseudonymous URI SAN in this form: `spiffe://device.nova/tenant/{tenant-id}/device/{device-id}`.
3. Resolves the device ID in a server-side registry and checks active/revoked status and exact tenant binding.
4. Rejects unknown, revoked/inactive or cross-tenant identities during the TLS handshake.
5. Negotiates a dedicated ALPN, `nova-device-mtls/1`, to prevent accidental protocol confusion.

The client private key is passed to Go TLS through the `crypto.Signer` interface. The PoC wrapper delegates signing but does not expose private-key bytes to the QUIC application. This proves API compatibility only, not hardware-backed storage on any target OS.

## Security properties tested

- Trusted active device certificate succeeds.
- Missing client certificate fails.
- Certificate issued by an untrusted CA fails.
- Expired certificate fails.
- Revoked/inactive device fails.
- Unknown device fails.
- Certificate tenant and registry tenant mismatch fails.
- URI SAN rejects wrong authority, query parameters and malformed paths.
- 0-RTT is disabled on client and server.
- Negative handshake tests reject timeouts as false positives.

## QUIC accept semantics

quic-go exposes two listener modes:
- `quic.Listener.Accept` returns only after the handshake completes. For the production accept path, successful return is therefore after TLS client-certificate and `VerifyConnection` checks have completed.
- `quic.EarlyListener.Accept` (used by this PoC's negative-test harness via `ListenAddrEarly`) exposes an incoming connection before handshake completion. The test waits on `HandshakeComplete` and the connection context so it can observe and assert the actual rejection path instead of allowing a failed handshake to disappear inside `Listener.Accept` until the test context expires.

Do not treat an early connection as authenticated before `HandshakeComplete`. See the quic-go API documentation for `Listener`, `EarlyListener`, `HandshakeComplete` and `Context`.

## Design constraints

- Authentication occurs during the initial TLS 1.3 handshake. Do not use TLS post-handshake CertificateRequest in QUIC.
- 0-RTT remains disabled until replay-sensitive authorization, anti-replay state and resumption semantics are explicitly designed and reviewed.
- The certificate contains pseudonymous identifiers only; no email, account name or other unnecessary PII.
- The certificate establishes device-key possession and device identity, not entitlement. Tenant/subscription authorization and egress policy remain server-side decisions.
- The registry callback must be fast, deterministic and concurrency-safe. Production code must not make network calls from the TLS verification callback.
- Production nodes need a bounded freshness policy for cached revocation/entitlement state, plus explicit session drain behavior for high-risk revocations.

## Not yet proven

- Android Keystore / StrongBox external signer.
- Apple Secure Enclave / Keychain signer.
- Windows CNG / TPM signer.
- Linux TPM2 / PKCS#11 signer.
- Enrollment proof-of-possession, CA issuance, renewal, rotation and key deletion.
- Revocation propagation (initial engineering target: online nodes p95 <= 60 seconds), stale-state fail-closed behavior and active-session drain.
- Certificate profile, CA hierarchy, certificate transparency/audit, compromise recovery and formal security review.
- QUIC handshake latency and certificate-chain size across mobile and desktop devices.

## Next gates

1. Complete code/security review of this isolated PoC.
2. Review and freeze the certificate URI profile and identity registry semantics before issuance.
3. Integrate INIT-007 enrollment, issuance, renewal, rotation and revocation.
4. Add external signer integration tests using platform APIs, one OS at a time.
5. Test revocation freshness and active-session drain before production rollout.

**CI evidence:** [GitHub Actions Run #13](https://github.com/colinqd/NOVA/actions/runs/46274039764) passed dependency verification, positive/negative QUIC handshake tests, race detector and `go vet` on the hardened test harness.
