# ADR-0006: MASQUE Reference Stack for INIT-003

- **Status:** Proposed for spike; production selection pending.
- **Date:** 2026-11-29
- **Related:** INIT-003, INIT-010, ADR-0005

## Decision under evaluation
Use the upstream quic-go ecosystem as the standards reference implementation for the MASQUE comparison:
- `quic-go/masque-go v0.6.0` for RFC 9298 CONNECT-UDP.
- `quic-go/connect-ip-go v0.8.0` for RFC 9484 CONNECT-IP.

Do not treat these as the final production stack by default. They provide a concrete standards baseline that can be measured and used for interoperability tests.

## Dependency isolation decision
Keep the two upstream libraries in separate Go modules:
- `spikes/masque-reference`: Go 1.26.0, masque-go v0.6.0, quic-go v0.63.0.
- `spikes/connect-ip-reference`: Go 1.26.0, connect-ip-go v0.8.0, quic-go v0.66.0.

Rationale: the tagged modules require different quic-go versions. Putting them in one module invokes Go minimum-version selection and upgrades the lower version. quic-go v0.66.0 also contains a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change, and the combined-module CONNECT-UDP test timed out while waiting for a response. Separate modules remove this unintended dependency upgrade. The isolated modules now pass functional loopback tests and race detection in CI.

This is an experimental compatibility boundary, not a final commitment to separate production processes or binaries. A future unified runtime may be considered only after the upstream libraries support a common quic-go version and runtime interoperability tests pass.

## Current evidence
- CONNECT-UDP: loopback UDP datagram round-trip through HTTP/3 CONNECT-UDP; test authorization rejection; exact destination allowlist rejection before outbound socket creation; race detector pass.
- CONNECT-IP library packet test: address assignment and route capsules; synthetic IPv4 packet carried over QUIC DATAGRAM; TTL decrement and IPv4 header checksum verified; race detector pass.
- CONNECT-IP Linux TUN: privileged CI creates two temporary network namespaces and TUN devices, routes a kernel-generated UDP request through CONNECT-IP, and returns the echoed UDP response to the client socket. Test cleanup removes temporary interfaces/namespaces.
- **Independent RFC 9484 interoperability:** the pinned Rust `howyay/connect-ip-rs` client (Quinn + Hyperium h3, commit `2f2ffbb019fd13ac9141eac6f5f0d547c7c62d09`) connects to NOVA's current `connect-ip-go v0.8.0 / quic-go v0.66.0` server. Address-assignment and route-advertisement capsules are exchanged; three IPv4 packets are returned with reverse-direction addresses, TTL decrement and valid IPv4 checksums. The Rust client's protocol implementation is not modified; only the test launcher and synthetic IPv4 fixture are adapted.
- Repository contract CI and the full MASQUE workflow pass on the current PR head.

Independent protocol interoperability is demonstrated for CONNECT-IP only. CONNECT-UDP still needs an independent RFC 9298 peer. The Linux test covers IPv4 UDP only. Synthetic TLS certificates and bearer tokens do not prove NOVA device mTLS, hardware-backed external signers, revocation, tenant policy or billing/metering behavior.

## Constraints
- A standards proxy is not a secure commercial service by itself. NOVA must enforce mTLS/device identity, tenant policy, egress restrictions, quotas, revocation and privacy-preserving metering.
- The CONNECT-UDP proxy opens outbound UDP sockets. Destination validation must occur before network socket creation.
- Production integration requires QUIC initial-handshake client authentication and platform-backed signer feasibility tests.
- No throughput, latency percentile, CPU/RSS, weak-network or handover benchmarks have been completed.

## Consequences
- The first benchmark may run as isolated Go reference server/client modules, while the cross-platform production client engine remains a separate language/ABI decision.
- Quinn/h3 now has demonstrated CONNECT-IP client interoperability with the current Go reference. Quinn/h3 CONNECT-UDP compatibility, quiche and MsQuic remain to be evaluated.
- No custom NOVA frame format is justified yet.
