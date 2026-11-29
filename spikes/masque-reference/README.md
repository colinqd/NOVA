# MASQUE Reference Spike — CONNECT-UDP

This directory is an isolated Go module for the RFC 9298 CONNECT-UDP reference implementation. It intentionally does not vendor third-party code.

## Pinned compatibility set
- Go 1.26.0.
- `github.com/quic-go/masque-go v0.6.0`.
- `github.com/quic-go/quic-go v0.63.0`.
- `github.com/yosida95/uritemplate/v3 v3.0.2`.

**Do not combine this module with `spikes/connect-ip-reference`.** The pinned CONNECT-IP reference requires quic-go v0.66.0, while masque-go v0.6.0 declares quic-go v0.63.0. Go's minimum-version selection would upgrade the shared module to v0.66.0. quic-go v0.66.0 also changed HTTP/3 `HTTPStreamer.HTTPStream` behavior. Keep the reference modules isolated until upstream compatibility is explicitly verified.

## Run

```sh
go mod download
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
```

## Current automated coverage
The CONNECT-UDP integration test starts:
1. A UDP echo listener bound only to IPv4 loopback.
2. An HTTP/3 MASQUE proxy bound only to IPv4 loopback with a short-lived self-signed test TLS certificate.
3. A client using the upstream `masque.Transport` and `masque.Conn` API.

It asserts a real UDP payload round-trip and two denial paths: missing test authorization (HTTP 401) and a destination outside the exact test allowlist (HTTP 403). The allowlist check occurs before calling `masque.Proxy.Proxy`, the upstream method that opens the outbound UDP socket. A logical test hostname is mapped to the loopback-only echo listener after allowlist validation.

**Independent interoperability:** CI also runs a pinned external Rust/quiche client from `Kotodian/masque-rs` against the Go proxy. Four RFC 9298 checks pass: UDP datagram round-trip, policy denial (403), malformed URI (400), and non-CONNECT rejection (404). This is independent client/server interoperability, but only one external peer implementation.

**Scope limitation:** the loopback integration test TLS certificate authenticates the proxy only; the test bearer header is not NOVA device authentication and does not validate QUIC mTLS, revocation, tenant policy or production egress controls.

## Remaining work
1. Prove QUIC initial-handshake client certificate authentication and platform-backed external signer support.
2. Add revoked-device and tenant/subscription authorization tests backed by NOVA's control plane.
3. Add DNS rebinding and IPv4/IPv6 egress-policy tests with validation before socket creation.
4. Add oversized datagram, idle timeout, backpressure, resource-limit and concurrent-flow tests.
5. Expand independent interoperability to additional implementations and protocol cases.
6. Extend latency/throughput/CPU/RSS benchmarking to controlled hardware and network conditions.
7. Repeat under loss, delay, jitter, MTU changes and NAT rebinding.

## Safety rules
- Never expose an unauthenticated open proxy.
- Default-deny private, loopback, link-local and cloud metadata address ranges in production policy.
- Resolve and validate destinations before dialing; account for DNS rebinding.
- Bound streams, datagrams, rates, memory, idle lifetime and concurrent sessions.
- Do not log payloads, visited domains or DNS query names.
- Use only synthetic test traffic and test credentials.
