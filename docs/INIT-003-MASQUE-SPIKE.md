# INIT-003 — QUIC / MASQUE Technical Spike

**Status:** reference implementations identified; execution/benchmark evidence pending.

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
- `quic-go/masque-go` implements RFC 9298 CONNECT-UDP and provides client and proxy implementations. The current repository go.mod declares Go 1.26.0 and quic-go v0.65.0. License: MIT.
- `quic-go/connect-ip-go` implements RFC 9484 CONNECT-IP and provides client and proxy implementations. The current repository go.mod declares Go 1.26.0 and quic-go v0.66.0. License: MIT.
- `quic-go` documents HTTP/3, HTTP Datagrams, CONNECT-UDP and CONNECT-IP as separate packages. QUIC DATAGRAM support alone must not be mistaken for a full MASQUE implementation.
- These packages provide protocol building blocks, not NOVA user/device identity, tenant authorization, quota accounting, billing or enterprise policy.
- The CONNECT-UDP proxy path resolves a requested destination and opens a UDP socket. NOVA must validate tenant policy and prohibit private, loopback, link-local and metadata ranges before opening any socket.

## Local execution constraint
The current engineering container has Go 1.23.2, while the current masque-go and connect-ip-go modules require Go 1.26.0. Go toolchain auto-download was attempted but outbound DNS/network access was unavailable. No local build or performance result is claimed. Run the spike in a Go 1.26 CI runner or developer machine.

## Test matrix
- TCP/HTTP/3 and UDP CONNECT-UDP throughput and p50/p95/p99 latency.
- CONNECT-IP packet throughput, packet loss, jitter and MTU behavior.
- Cold/warm connection establishment and server authentication.
- QUIC initial-handshake client certificate authentication and external signer integration.
- CPU/RSS at idle and increasing concurrent flow levels.
- Wi-Fi/cellular handover, packet loss, RTT, NAT rebinding, IPv4/IPv6 and DNS behavior.
- Private/loopback/link-local/metadata destination rejection and DNS-rebinding tests.
- Resource exhaustion, stream limits, datagram size limits, idle timeout and backpressure.
- Interoperability with an independent MASQUE implementation.

## Reproducibility
Record Go version, module versions and checksums, OS/kernel, CPU, memory, NIC, network emulator settings, test duration, concurrency, raw non-sensitive results and scripts. No browsing-destination or payload logs may be retained in test artifacts.

## Decision gate
Use the standard MASQUE stack if it meets latency, throughput, platform and interoperability requirements. Select a narrow NOVA application protocol only when a documented gap cannot be met by CONNECT-UDP/CONNECT-IP or a mature implementation. No custom cryptography or custom congestion control.
