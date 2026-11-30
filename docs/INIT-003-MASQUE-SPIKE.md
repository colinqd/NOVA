# INIT-003 — QUIC / MASQUE Technical Spike

**Status:** standards references are pinned in separate Go modules. CONNECT-UDP and CONNECT-IP both pass independent cross-implementation interoperability; Linux TUN IPv4 UDP forwarding and the five-repetition loopback benchmark also pass in GitHub Actions. Production authentication, platform signer feasibility and realistic network-condition testing remain open.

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
- quic-go v0.66.0 includes a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change. The runtime timeout observed when both libraries were placed in one module was consistent with this dependency mismatch; module isolation is now verified by the passing runtime tests.
- QUIC DATAGRAM support alone is not a full MASQUE implementation. The two RFCs remain separate protocol layers and require dedicated reference implementations.
- These packages provide protocol building blocks, not NOVA user/device identity, tenant authorization, quota accounting, billing or enterprise policy.
- The CONNECT-UDP proxy opens outbound UDP sockets. NOVA must validate tenant policy and prohibit private, loopback, link-local and metadata ranges before opening any socket.

## Current test coverage

**CONNECT-UDP — passed**
- A process-local UDP echo target and HTTP/3 MASQUE proxy/client are bound to IPv4 loopback.
- A real synthetic UDP datagram traverses CONNECT-UDP and returns byte-for-byte.
- Missing test authorization returns HTTP 401.
- A target outside the exact test allowlist returns HTTP 403 before the upstream proxy opens an outbound UDP socket.
- Go race detector passes.
- Go race detector passes.

**CONNECT-UDP independent implementation interoperability — passed**
- Independent peer: `Kotodian/masque-rs` pinned to `a2ea5d62c9996f3b4bb2abae1b7758fb30fade2a`, using the Rust `quiche` implementation.
- Its E2E client connects directly to NOVA's Go `masque-go v0.6.0 / quic-go v0.63.0` proxy; the protocol implementation is not modified (only the test launcher is adapted).
- Four independent checks pass: successful UDP datagram round-trip, policy denial (HTTP 403), malformed URI rejection (HTTP 400), and non-CONNECT request rejection (HTTP 404).
- This validates an independent RFC 9298 client/server interop path, not broad multi-vendor or production authentication coverage.

**CONNECT-IP packet transport — passed**
- Client and proxy establish an HTTP/3 CONNECT-IP session on IPv4 loopback.
- Address-assignment and route-advertisement capsules are exchanged and verified.
- A synthetic IPv4 packet traverses the CONNECT-IP QUIC DATAGRAM path and is received by the server-side packet API.
- The test verifies source/destination preservation, TTL decrement and IPv4 header checksum recalculation.
- Go race detector passes.

**CONNECT-IP independent implementation interoperability — passed**
- The independent peer is `howyay/connect-ip-rs` pinned to commit `2f2ffbb019fd13ac9141eac6f5f0d547c7c62d09` (Rust Quinn + Hyperium h3).
- Its Rust client connects to NOVA's current `connect-ip-go v0.8.0 / quic-go v0.66.0` HTTP/3 proxy, not to the peer repository's historical Go server.
- The two implementations exchange HTTP/3 CONNECT-IP address-assignment and route-advertisement capsules.
- Three IPv4 packets are sent from the Rust client and returned by the Go proxy. The test checks the reverse-direction source/destination addresses, TTL decrement to 63 and valid IPv4 header checksum on each reply.
- Only the test launcher and synthetic IPv4 fixture are adapted by `scripts/interop/patch-connect-ip-rs.py`; the Rust Quinn/h3 protocol implementation remains the pinned upstream implementation.
- GitHub Actions reports `All 3 packets echoed successfully — interop verified!`; Cargo test 1/1 passed.

**Linux TUN / kernel forwarding — passed**
- A privileged Linux-only test creates separate client and server network namespaces, each with its own TUN interface, /32 address and route.
- A UDP request from a socket in the client namespace is routed by the kernel into the client TUN, forwarded through the CONNECT-IP session, and injected via the server TUN into the server namespace's kernel.
- The server UDP socket echoes the payload; the response returns through the server TUN, CONNECT-IP, and client TUN to the client UDP socket.
- TUN interfaces and namespaces are test-scoped and cleaned up. The runner's default network namespace is not modified.

**Scope boundaries**
- Independent RFC 9298 CONNECT-UDP and RFC 9484 CONNECT-IP interop both pass against independent Rust implementations. Each is currently a single independent peer; this is not a multi-vendor matrix.
- The TUN test covers Linux IPv4 UDP forwarding only. IPv6, MTU/fragmentation, packet loss, handover, route changes and large-scale concurrency are not yet covered.
- Synthetic test TLS certificates and bearer headers do not validate NOVA device mTLS, platform-held private keys, external signers, revocation, tenant authorization or production egress policy.
- Five-repetition CONNECT-UDP loopback microbenchmark completed on GitHub Actions run [46238553040](https://github.com/colinqd/NOVA/actions/runs/46238553040). Median one-way application goodput: 64 B payload, 9.29/27.55 Mbps at 1/4 tunnels; 512 B, 71.98/199.53 Mbps; 1200 B, 153.44/414.49 Mbps. Median p95 RTT across scenarios: 0.095–0.140 ms. These are same-host loopback measurements on one 4-vCPU CI runner, not public-network performance or capacity claims. See `docs/INIT-003-BENCHMARKS.md` for methodology and limitations.

## Test matrix
- Independent CONNECT-UDP (RFC 9298) interoperability with another MASQUE implementation.
- IPv4/IPv6, MTU behavior, fragmentation, packet loss, route changes, interface teardown and mobile handover.
- QUIC initial-handshake client certificate authentication and external signer integration; revoked-device and tenant/subscription authorization.
- DNS rebinding and destination policy; oversized datagrams; idle timeout; backpressure; concurrent flows and resource limits.
- TCP/HTTP/3 and UDP CONNECT-UDP throughput and p50/p95/p99 latency.
- Cold/warm connection establishment and server authentication.
- CPU/RSS at idle and increasing concurrent flow levels.
- Wi-Fi/cellular handover, packet loss, RTT, NAT rebinding, IPv4/IPv6 and DNS behavior.

## Reproducibility
Record each module's Go version, module versions and checksums, OS/kernel, CPU, memory, NIC, network emulator settings, test duration, concurrency, raw non-sensitive results and scripts. Do not retain browsing-destination or payload logs in test artifacts.

## Decision gate
Use the standard MASQUE stack if it meets latency, throughput, platform and interoperability requirements. Select a narrow NOVA application protocol only when a documented gap cannot be met by CONNECT-UDP/CONNECT-IP or a mature implementation. No custom cryptography or custom congestion control.
