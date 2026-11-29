# NOVA Protocol v0.1 — Draft

**Status: not frozen; no production compatibility promise.** This document defines evaluation boundaries, not a final wire format.

## Design rule
Use standardized transport and cryptography. NOVA must not define a cipher, key exchange, TLS replacement, congestion controller or ad-hoc obfuscation scheme.

## Candidates
- MASQUE over HTTP/3/QUIC: evaluate CONNECT-UDP (RFC 9298) and CONNECT-IP (RFC 9484).
- A narrow NOVA application protocol over QUIC may be considered only if measurable requirements cannot be met by MASQUE or another established standard.
- Compatibility adapters remain separate: VLESS/Xray-core and Hysteria 2.

## Security baseline
- QUIC v1 with TLS 1.3 provided by a maintained implementation.
- Authenticate server; device authentication remains an open decision pending cross-platform proof-of-possession testing.
- Device credentials are unique, scoped and revocable.
- 0-RTT is disabled in the initial profile.
- Reject unsupported versions and malformed/unknown critical parameters; never silently downgrade.
- Enforce per-device, per-tenant, per-flow and per-node resource limits.
- Key update uses the underlying TLS/QUIC implementation.

## Candidate logical messages
Only if custom application framing is justified: SETTINGS, AUTHZ_RESULT, OPEN_FLOW, FLOW_ACCEPT, FLOW_REJECT, CLOSE_FLOW, PING, PONG, GOAWAY and ERROR. Every message needs bounded length, explicit versioning, strict validation and defined state transitions.

## Stream model
- Reliable TCP-like flows map to one QUIC bidirectional stream per flow.
- UDP associations may use QUIC DATAGRAM only after validating negotiation, maximum datagram size, congestion behavior and abuse controls.
- No custom datagram fragmentation in v0.1.
- DNS handling and IP tunneling require explicit privacy and policy decisions.

## Deferred decisions
Wire identifiers, frame encoding, device certificate enrollment, token binding, resumption, custom ALPN, multipath and post-quantum hybrid profile are not frozen.

## Acceptance gates
Interop tests, parser fuzzing, downgrade/replay tests, revocation tests, Wi-Fi/cellular handover tests, MTU tests, and reproducible latency/throughput/CPU/memory benchmarks. Independent protocol review is required before production.
