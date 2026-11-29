# INIT-003 — QUIC / MASQUE Technical Spike

## Objective
Determine whether standardized MASQUE over HTTP/3/QUIC meets NOVA's TCP, UDP and IP-tunneling requirements. Propose custom NOVA framing only when tests identify a concrete unmet requirement.

## Correct comparison
MASQUE defines proxy/tunneling semantics over HTTP/3, which runs over QUIC. It is not an alternative transport to QUIC.

Candidates:
- HTTP/3 + CONNECT-UDP (RFC 9298).
- HTTP/3 + CONNECT-IP (RFC 9484).
- Direct QUIC application protocol as a measured comparison only.
- Existing compatibility engines as baselines.

## Implementation candidates
Evaluate Quinn + h3/h3-quinn, quiche and MsQuic. Record exact versions, maturity, platform support, maintenance, license, security advisories, DATAGRAM support and required MASQUE extensions. Do not infer full MASQUE support from QUIC DATAGRAM support alone.

## Test matrix
- TCP throughput and p50/p95/p99 latency.
- UDP throughput, loss, jitter and maximum usable datagram size.
- Cold/warm handshake and DNS latency.
- CPU and RSS at idle and increasing concurrent-flow levels.
- Packet loss/RTT profiles and Wi-Fi ↔ cellular handover.
- MTU changes, NAT rebinding, IPv4/IPv6 and DNS behavior.
- Server resource exhaustion, backpressure and rate limits.
- Interoperability with at least one independent MASQUE implementation.

## Reproducibility
Record OS/kernel, CPU, memory, NIC, network emulator, implementation commit/version, build flags, test duration, concurrency, raw non-sensitive results and scripts. Never publish user traffic or destination history.

## Decision gate
Choose standards-based MASQUE if it meets requirements with acceptable interoperability and platform coverage. Choose a narrow NOVA application protocol only with documented gaps, benchmark evidence, threat analysis and independent review. Custom cryptography and custom congestion control are out of scope.
