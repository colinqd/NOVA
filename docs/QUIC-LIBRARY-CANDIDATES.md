# QUIC / HTTP/3 / MASQUE Library Candidates

Evaluation shortlist as of 2026-11-29. Exact versions must be pinned before benchmark runs.

| Stack | Layer / standards | Current evidence | License / toolchain | Decision |
|---|---|---|---|---|
| quic-go + masque-go v0.6.0 | QUIC, HTTP/3, RFC 9298 CONNECT-UDP | Loopback UDP echo integration and allowlist/auth rejection tests pass in an isolated Go module | MIT; Go 1.26.0; tagged dependency quic-go v0.63.0 | Primary Go reference for UDP |
| quic-go + connect-ip-go v0.8.0 | HTTP/3, RFC 9484 CONNECT-IP | Loopback control capsules and synthetic IPv4 packet data-path integration test passes; no OS TUN yet | MIT; Go 1.26.0; tagged dependency quic-go v0.66.0 | Primary Go reference for IP tunnel |
| Quinn + h3 / h3-quinn | Rust QUIC + HTTP/3 | Suitable Rust integration path; full CONNECT-UDP/CONNECT-IP implementation and interoperability must be proven | Verify exact crate versions, support and license at spike time | Rust candidate; not yet selected |
| quiche | QUIC + HTTP/3 | Mature QUIC/H3 stack; verify feature coverage and integration burden for RFC 9298/9484 | Verify exact version and license | Comparison candidate |
| MsQuic | QUIC transport API | Useful platform/performance comparator, especially Windows | Verify bindings, packaging and license | Optional comparator |

## Concrete findings
- masque-go v0.6.0 implements RFC 9298 CONNECT-UDP and provides both client and proxy.
- connect-ip-go v0.8.0 implements RFC 9484 CONNECT-IP and provides client/proxy implementations, including remote-access VPN and site-to-site VPN use cases.
- The two tagged modules pin different quic-go versions, v0.63.0 and v0.66.0 respectively. Keep them in separate Go modules until a mutually supported version is verified.
- quic-go v0.66.0 includes a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change. A compile-only import is not enough to establish runtime compatibility; the current isolated loopback data-path tests provide stronger functional evidence.
- Both projects use MIT licenses and require Go 1.26.0.
- quic-go exposes HTTP/3 and HTTP Datagrams, while CONNECT-UDP and CONNECT-IP are separate higher-level implementations.

## Required security integration
The upstream reference modules do not provide NOVA identity, tenant authorization, revocation, quotas, egress policy, enterprise RBAC, billing or privacy-preserving metering. Those remain NOVA responsibilities.

## Evidence limitations
- Current CONNECT-UDP and CONNECT-IP tests use the upstream client and server packages in one process/CI job. They are not independent-peer interoperability evidence.
- CONNECT-IP test verifies IP packet exchange at the library API boundary only. TUN creation, OS route installation and real kernel packet forwarding remain untested.
- Synthetic TLS and test bearer credentials are not device mTLS or external platform keystore integration.
- No performance benchmark has been run.
