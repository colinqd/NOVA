# QUIC / HTTP/3 / MASQUE Library Candidates

Evaluation shortlist as of 2026-11-29. Exact versions must be pinned before benchmark runs.

| Stack | Layer / standards | Current evidence | License / toolchain | Decision |
|---|---|---|---|---|
| quic-go + masque-go v0.6.0 | QUIC, HTTP/3, RFC 9298 CONNECT-UDP | Loopback UDP echo integration and allowlist/auth rejection tests pass in an isolated Go module; independent peer still pending | MIT; Go 1.26.0; tagged dependency quic-go v0.63.0 | Primary Go reference for UDP |
| quic-go + connect-ip-go v0.8.0 | HTTP/3, RFC 9484 CONNECT-IP | Loopback synthetic IPv4 packet, privileged Linux TUN bidirectional UDP forwarding, and independent Rust Quinn/h3 client interoperability pass | MIT; Go 1.26.0; tagged dependency quic-go v0.66.0 | Primary Go reference for IP tunnel |
| Quinn + Hyperium h3 (`howyay/connect-ip-rs`) | Independent Rust QUIC + HTTP/3 CONNECT-IP client | Pinned Rust client interoperates with NOVA's connect-ip-go v0.8.0 proxy: address/route capsules and three IPv4 packet round trips pass | Rust toolchain; repository pinned to commit `2f2ffbb019fd13ac9141eac6f5f0d547c7c62d09`; MIT OR Apache-2.0 | Independent RFC 9484 peer validated |
| quiche | QUIC + HTTP/3 | Mature QUIC/H3 stack; verify feature coverage and integration burden for RFC 9298/9484 | Verify exact version and license | Comparison candidate |
| MsQuic | QUIC transport API | Useful platform/performance comparator, especially Windows | Verify bindings, packaging and license | Optional comparator |

## Concrete findings
- masque-go v0.6.0 implements RFC 9298 CONNECT-UDP and provides both client and proxy.
- connect-ip-go v0.8.0 implements RFC 9484 CONNECT-IP and provides client/proxy implementations, including remote-access VPN and site-to-site VPN use cases.
- The two tagged modules pin different quic-go versions, v0.63.0 and v0.66.0 respectively. Keep them in separate Go modules until a mutually supported version is verified.
- quic-go v0.66.0 includes a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change. A compile-only import is not enough to establish runtime compatibility; the current loopback, privileged TUN and independent Rust peer tests provide functional evidence.
- The independent RFC 9484 test uses Rust Quinn + Hyperium h3 client against NOVA's current Go v0.8.0 proxy. It validates address/route capsules and three reverse-direction IPv4 packet replies, including TTL and header checksum checks.
- Both Go projects use MIT licenses and require Go 1.26.0.
- quic-go exposes HTTP/3 and HTTP Datagrams, while CONNECT-UDP and CONNECT-IP are separate higher-level implementations.

## Required security integration
The upstream reference modules do not provide NOVA identity, tenant authorization, revocation, quotas, egress policy, enterprise RBAC, billing or privacy-preserving metering. Those remain NOVA responsibilities.

## Evidence limitations
- CONNECT-UDP currently has same-library client/proxy tests only; independent RFC 9298 peer interoperability remains open.
- CONNECT-IP independent interoperability uses one Rust client implementation against the Go proxy; it is not a multi-vendor matrix.
- The TUN test covers Linux IPv4 UDP only; it does not prove IPv6, MTU/fragmentation, packet loss, roaming/handover or high-concurrency behavior.
- Synthetic TLS and test bearer credentials are not device mTLS or external platform keystore integration.
- No performance benchmark has been run.
