# INIT-003 — QUIC / MASQUE Technical Spike

**Status:** upstream reference packages compile in CI; a CONNECT-UDP loopback end-to-end test has been added and awaits CI execution. CONNECT-IP packet tests, independent interoperability and performance evidence remain pending.

## Objective
Determine whether standard MASQUE over HTTP/3/QUIC meets NOVA's TCP, UDP and IP-tunneling requirements. Custom NOVA framing is not approved unless a measured standards gap remains.

## Correct comparison
MASQUE defines proxy/tunneling semantics over HTTP/3, which runs over QUIC. It is not an alternative transport to QUIC.

Evaluate:
- CONNECT-UDP (RFC 9298) for UDP.
- CONNECT-IP (RFC 9484) for IP packet tunneling.
- A narrow direct QUIC application protocol only as a measured comparison.
- Existing VLESS/Xray and Hysteria 2 adapters as compatibility baselines.

## Reference implementation findings (2026-11-29)
- `quic-go/masque-go` implements RFC 9298 CONNECT-UDP and provides client and proxy implementations. The pinned module currently uses Go 1.26.0 and masque-go v0.6.0. License: MIT.
- `quic-go/connect-ip-go` implements RFC 9484 CONNECT-IP and provides client and proxy implementations. The pinned module currently uses Go 1.26.0 and connect-ip-go v0.8.0. License: MIT.
- `quic-go` documents HTTP/3, HTTP Datagrams, CONNECT-UDP and CONNECT-IP as separate packages. QUIC DATAGRAM support alone must not be mistaken for a full MASQUE implementation.
- These packages provide protocol building blocks, not NOVA user/device identity, tenant authorization, quota accounting, billing or enterprise policy.
- The CONNECT-UDP proxy path resolves a requested destination and opens a UDP socket. NOVA must validate tenant policy and prohibit private, loopback, link-local and metadata ranges before opening any socket.

## Runtime test added
`spikes/masque-reference/connect_udp_integration_test.go` creates a loopback-only UDP echo target and HTTP/3 MASQUE proxy using the pinned upstream reference client and proxy packages. It verifies:
- Successful UDP datagram round-trip through CONNECT-UDP.
- HTTP 401 for a request without the test authorization header.
- HTTP 403 for a target outside the exact allowlist, with rejection before calling the upstream proxy's socket-opening method.
- TLS server authentication with a generated, short-lived test certificate.

This is functional same-library loopback coverage only. It does not prove independent implementation interoperability, QUIC mTLS/device identity, revoked-device handling, production egress enforcement or CONNECT-IP packet forwarding. CI execution is pending; no runtime pass is claimed yet.

## Local execution constraint
The earlier engineering container had Go 1.23.2 while the pinned upstream modules require Go 1.26.0; toolchain auto-download was blocked by outbound DNS/network restrictions. The branch's GitHub Actions workflow pins Go 1.26.0 to run the tests. No local build or performance result is claimed.

## Test matrix
- **Now in branch:** package compilation, CONNECT-UDP loopback UDP echo, unauthenticated rejection, exact destination allowlist rejection, test server certificate validation.
- **Next:** QUIC initial-handshake client certificate authentication and external signer integration; revoked device and tenant/subscription authorization; DNS rebinding and destination policy; IPv4/IPv6; oversized datagrams; idle timeout; backpressure; concurrent flows and resource limits.
- CONNECT-IP packet throughput, packet loss, jitter, MTU and test-TUN behavior.
- TCP/HTTP/3 and UDP CONNECT-UDP throughput and p50/p95/p99 latency.
- Cold/warm connection establishment and server authentication.
- CPU/RSS at idle and increasing concurrent flow levels.
- Wi-Fi/cellular handover, packet loss, RTT, NAT rebinding, IPv4/IPv6 and DNS behavior.
- Independent MASQUE interoperability.

## Reproducibility
Record Go version, module versions and checksums, OS/kernel, CPU, memory, NIC, network emulator settings, test duration, concurrency, raw non-sensitive results and scripts. No browsing-destination or payload logs may be retained in test artifacts.

## Decision gate
Use the standard MASQUE stack if it meets latency, throughput, platform and interoperability requirements. Select a narrow NOVA application protocol only when a documented gap cannot be met by CONNECT-UDP/CONNECT-IP or a mature implementation. No custom cryptography or custom congestion control.
