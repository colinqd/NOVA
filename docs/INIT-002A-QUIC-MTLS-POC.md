# INIT-002A — QUIC Initial-Handshake Device mTLS PoC

**Status:** PoC implementation complete; previous head passed CI Run #8. A follow-up test-hardening commit now rejects context timeouts as false-positive negative tests and is awaiting fresh CI validation. Pending PR review/merge. This is not production-ready device authentication.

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

## Design constraints

- Authentication occurs during the initial TLS 1.3 handshake. Do not use TLS post-handshake CertificateRequest in QUIC.
- 0-RTT remains disabled until replay-sensitive authorization, anti-replay state and resumption semantics are explicitly designed and reviewed.
- The certificate contains pseudonymous identifiers only; no email, account name or other unnecessary PII.
- The certificate establishes device-key possession and device identity, not entitlement. Tenant/subscription authorization and egress policy remain server-side decisions.
- The registry callback must be fast, deterministic and concurrency-safe. Production code must not make network calls from the TLS verification callback.
- **Do not authorize immediately after Listener.Accept:** quic-go returns a connection before the TLS handshake is complete. The server must wait for HandshakeComplete and verify the connection has not failed before treating the peer identity as authenticated.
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

1. Review and merge the isolated PoC only after code/security review.
2. Review and freeze the certificate URI profile and identity registry semantics before issuance.
3. Design enrollment, issuance, renewal, rotation and revocation under INIT-007.
4. Add external signer integration tests using platform APIs, one OS at a time.
5. Test revocation freshness and active-session drain before production rollout.

**CI evidence:** [GitHub Actions Run #8](https://github.com/colinqd/NOVA/actions/runs/46241250768) completed successfully for the previous test harness. The current head includes an additional assertion that a negative case must fail with an observed TLS/QUIC error, not merely a context deadline; fresh CI is required to validate this stricter condition.
