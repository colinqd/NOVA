# INIT-003 — QUIC / MASQUE Technical Spike

**Status:** standards references pinned in separate Go modules; CONNECT-UDP loopback integration test is present but runtime CI validation is still pending. CONNECT-IP packet forwarding, independent interoperability and performance evidence remain pending.

## Objective
Determine whether standard MASQUE over HTTP/3/QUIC meets NOVA's TCP, UDP and IP-tunneling requirements. Custom NOVA framing is not approved unless a measured standards gap remains.

## Correct comparison
MASQUE defines proxy/tunneling semantics over HTTP/3, which runs over QUIC. It is not an alternative transport to QUIC.

Evaluate:
- CONNECT-UDP (RFC 9298) for UDP.
- CONNECT-IP (RFC 9484) for IP packet tunneling.
- A narrow direct QUIC application protocol only as a measured comparison.
- Existing VLESS/Xray and Hysteria 2 adapters as compatibility baselines.

## Reference implementations and dependency compatibility (2026-11-29)
- `quic-go/masque-go v0.6.0` implements RFC 9298 CONNECT-UDP and provides client and proxy implementations. Its tagged go.mod pins `quic-go v0.63.0`; Go 1.26.0; MIT.
- `quic-go/connect-ip-go v0.8.0` implements RFC 9484 CONNECT-IP and provides client and proxy implementations. Its tagged go.mod pins `quic-go v0.66.0`; Go 1.26.0; MIT.
- These versions are intentionally kept in **separate Go modules** under `spikes/masque-reference` and `spikes/connect-ip-reference`. Combining them causes Go minimum-version selection to upgrade the CONNECT-UDP module's quic-go dependency to v0.66.0.
- quic-go v0.66.0 includes a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change. The runtime timeout observed when both libraries were placed in one module is consistent with this dependency mismatch; isolation is the corrective experiment, and must still pass CI before the issue is considered resolved.
- QUIC DATAGRAM support alone is not a full MASQUE implementation. The two RFCs remain separate protocol layers and require dedicated reference implementations.
- These packages provide protocol building blocks, not NOVA user/device identity, tenant authorization, quota accounting, billing or enterprise policy.
- The CONNECT-UDP proxy opens outbound UDP sockets. NOVA must validate tenant policy and prohibit private, loopback, link-local and metadata ranges before opening any socket.

## Current test coverage
- CONNECT-UDP module: real loopback UDP echo through HTTP/3 CONNECT-UDP; missing authorization returns HTTP 401; target outside the exact test allowlist returns HTTP 403. The test uses synthetic TLS material and a test-only auth header.
- CONNECT-IP module: package compile smoke only. No TUN creation, IP packet forwarding or packet interoperability is claimed.
- These are same-library reference tests, not independent implementation interoperability.
- CI executes each module separately with Go 1.26.0 and the race detector. Runtime pass remains pending until the workflow completes successfully.

## Test matrix
- **Next:** QUIC initial-handshake client certificate authentication and external signer integration; revoked device and tenant/subscription authorization; DNS rebinding and destination policy; IPv4/IPv6; oversized datagrams; idle timeout; backpressure; concurrent flows and resource limits.
- CONNECT-IP packet throughput, packet loss, jitter, MTU and test-TUN behavior.
- TCP/HTTP/3 and UDP CONNECT-UDP throughput and p50/p95/p99 latency.
- Cold/warm connection establishment and server authentication.
- CPU/RSS at idle and increasing concurrent flow levels.
- Wi-Fi/cellular handover, packet loss, RTT, NAT rebinding, IPv4/IPv6 and DNS behavior.
- Independent MASQUE interoperability.

## Reproducibility
Record each module's Go version, module versions and checksums, OS/kernel, CPU, memory, NIC, network emulator settings, test duration, concurrency, raw non-sensitive results and scripts. Do not retain browsing-destination or payload logs in test artifacts.

## Decision gate
Use the standard MASQUE stack if it meets latency, throughput, platform and interoperability requirements. Select a narrow NOVA application protocol only when a documented gap cannot be met by CONNECT-UDP/CONNECT-IP or a mature implementation. No custom cryptography or custom congestion control.
