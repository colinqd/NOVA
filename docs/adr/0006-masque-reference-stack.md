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

Rationale: the tagged modules require different quic-go versions. Putting them in one module invokes Go minimum-version selection and upgrades the lower version. quic-go v0.66.0 also contains a breaking HTTP/3 `HTTPStreamer.HTTPStream` behavior change, and the combined-module CONNECT-UDP test timed out while waiting for a response. Separate modules remove this unintended dependency upgrade and let CI validate each library against its declared baseline.

This is an experimental compatibility boundary, not a final commitment to separate production processes or binaries. A future unified runtime may be considered only after the upstream libraries support a common quic-go version and runtime interoperability tests pass.

## Constraints
- A standards proxy is not a secure commercial service by itself. NOVA must enforce mTLS/device identity, tenant policy, egress restrictions, quotas, revocation and privacy-preserving metering.
- The CONNECT-UDP proxy opens outbound UDP sockets. Destination validation must occur before network socket creation.
- Production integration requires QUIC initial-handshake client authentication and platform-backed signer feasibility tests.
- The current loopback test uses synthetic credentials and is not evidence of production authentication or independent-peer interoperability.

## Consequences
- The first benchmark may run as isolated Go reference server/client modules, while the cross-platform production client engine remains a separate language/ABI decision.
- Rust Quinn/h3 and quiche remain candidates until their RFC 9298/9484 interoperability is proven.
- No custom NOVA frame format is justified yet.
