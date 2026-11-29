# QUIC / HTTP/3 / MASQUE Library Candidates

Evaluation shortlist as of 2026-11-29. Exact versions must be pinned before benchmark runs.

| Stack | Layer / standards | Current evidence | License / toolchain | Decision |
|---|---|---|---|---|
| quic-go + masque-go | QUIC v1, HTTP/3, RFC 9298 CONNECT-UDP | Official client and proxy implementations; DATAGRAM + Extended CONNECT | MIT; current go.mod requires Go 1.26.0, quic-go v0.65.0 | Primary Go reference for UDP |
| quic-go + connect-ip-go | HTTP/3, RFC 9484 CONNECT-IP | Official client and proxy; remote-access and site-to-site VPN use cases | MIT; current go.mod requires Go 1.26.0, quic-go v0.66.0 | Primary Go reference for IP tunnel |
| Quinn + h3 / h3-quinn | Rust QUIC + HTTP/3 | Suitable Rust integration path; full CONNECT-UDP/CONNECT-IP implementation and interoperability must be proven | Verify exact crate versions, support and license at spike time | Rust candidate; not yet selected |
| quiche | QUIC + HTTP/3 | Mature QUIC/H3 stack; verify feature coverage and integration burden for RFC 9298/9484 | Verify exact version and license | Comparison candidate |
| MsQuic | QUIC transport API | Useful platform/performance comparator, especially Windows | Verify bindings, packaging and license | Optional comparator |

## Concrete findings
- masque-go README states it implements RFC 9298 CONNECT-UDP and provides both client and proxy.
- connect-ip-go README states it implements RFC 9484 CONNECT-IP and provides client/proxy implementations, including remote-access VPN and site-to-site VPN use cases.
- Both projects use MIT licenses and currently require Go 1.26.0.
- quic-go exposes HTTP/3 and HTTP Datagrams, while CONNECT-UDP and CONNECT-IP are separate higher-level implementations.

## Required security integration
The upstream MASQUE libraries do not define NOVA's account/device/tenant model. NOVA must add:
- QUIC server certificate validation and client identity.
- Device certificate/credential revocation.
- Tenant/subscription authorization before accepting CONNECT.
- DNS and egress policy before socket/packet forwarding.
- Per-device, per-tenant and per-node limits.
- Aggregate usage metering without destination-history collection.
- Auditable operator actions, but no arbitrary remote command execution.

## Selection criteria
1. Standards conformance and independent interop.
2. QUIC v1/TLS 1.3 correctness and client certificate support during the initial handshake.
3. Platform support and non-exportable private-key signer integration.
4. CONNECT-UDP and CONNECT-IP behavior, MTU and datagram handling.
5. Maintenance, CVE response, dependency graph and license.
6. Backpressure, cancellation, resource limits and observability.
