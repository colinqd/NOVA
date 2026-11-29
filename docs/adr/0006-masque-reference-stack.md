# ADR-0006: MASQUE Reference Stack for INIT-003

- **Status:** Proposed for spike; production selection pending.
- **Date:** 2026-11-29
- **Related:** INIT-003, INIT-010, ADR-0005

## Decision under evaluation
Use the upstream quic-go ecosystem as the standards reference implementation for the MASQUE comparison:
- `quic-go/masque-go` for RFC 9298 CONNECT-UDP.
- `quic-go/connect-ip-go` for RFC 9484 CONNECT-IP.

Do not treat these as the final production stack by default. They provide a concrete standards baseline that can be measured and used for interoperability tests.

## Rationale
Both packages publish client and proxy implementations for the relevant RFCs, and both are MIT-licensed. This is more complete than assembling HTTP/3, HTTP Datagrams and CONNECT semantics from a low-level QUIC library before the standard baseline is understood.

## Constraints
- Current module manifests require Go 1.26.0; the current local container has Go 1.23.2 and cannot download the newer toolchain due outbound network restrictions.
- A standards proxy is not a secure commercial service by itself. NOVA must enforce mTLS/device identity, tenant policy, egress restrictions, quotas, revocation and privacy-preserving metering.
- The CONNECT-UDP proxy opens outbound UDP sockets. Destination validation must occur before network socket creation.
- Production integration requires QUIC initial-handshake client authentication and platform-backed signer feasibility tests.

## Consequences
- The first benchmark may run as a Go reference server/client, while the cross-platform production client engine remains a separate language/ABI decision.
- Rust Quinn/h3 and quiche remain candidates until their RFC 9298/9484 interoperability is proven.
- No custom NOVA frame format is justified yet.
