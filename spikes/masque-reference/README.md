# MASQUE Reference Spike

This directory defines the reproducible reference spike for INIT-003. It intentionally does not vendor third-party code.

## Prerequisites
- Go 1.26.0 or newer.
- Linux host for TUN/CONNECT-IP tests; root/capabilities may be required for packet-device setup.
- Test CA and short-lived test certificates only. Never use production credentials.
- The CONNECT-UDP loopback test uses a process-local UDP echo target and synthetic test credentials.

## Upstream components
- CONNECT-UDP: https://github.com/quic-go/masque-go
- CONNECT-IP: https://github.com/quic-go/connect-ip-go
- QUIC / HTTP/3: https://github.com/quic-go/quic-go

Pin exact tags and checksums in the eventual `go.mod`; do not follow floating branches in benchmark reports.

## Current automated coverage
Run from this directory:

```sh
go mod tidy -diff
go test -count=1 ./...
go test -race -count=1 ./...
```

The CONNECT-UDP integration test starts:
1. A UDP echo listener bound only to IPv4 loopback.
2. An HTTP/3 MASQUE proxy bound only to IPv4 loopback with a short-lived self-signed test TLS certificate.
3. A client using the upstream `masque.Transport` and `masque.Conn` API.

It asserts a real UDP payload round-trip and two denial paths: missing test authorization (HTTP 401) and a destination outside the exact test allowlist (HTTP 403). The allowlist check occurs before calling `masque.Proxy.Proxy`, which is the point where the upstream proxy opens its outbound UDP socket.

**Scope limitation:** this is a same-library client/proxy loopback functional test, not independent implementation interoperability. The test TLS certificate authenticates the proxy only; the test bearer header is not NOVA device authentication and does not validate QUIC mTLS, revocation, tenant policy or production egress controls.

## Remaining test procedure
1. Add QUIC initial-handshake client certificate authentication and prove platform-backed external signer support.
2. Add revoked-device and tenant/subscription authorization tests backed by NOVA's control plane.
3. Add DNS rebinding and IPv4/IPv6 egress-policy tests with resolution and validation before socket creation.
4. Add oversized datagram, idle timeout, backpressure, resource-limit and concurrent-flow tests.
5. Repeat against CONNECT-IP with a test TUN interface and packet generator.
6. Interoperate with an independently implemented MASQUE peer.
7. Capture latency/throughput/CPU/RSS results with hardware and network conditions recorded.
8. Repeat under loss, delay, jitter, MTU changes and NAT rebinding.

## Safety rules
- Never expose an unauthenticated open proxy.
- Default-deny private, loopback, link-local and cloud metadata address ranges in production policy.
- Resolve and validate destinations before dialing; account for DNS rebinding.
- Bound streams, datagrams, rates, memory, idle lifetime and concurrent sessions.
- Do not log payloads, visited domains or DNS query names.
- Use only synthetic test traffic and test credentials.

## Local environment note
The previous agent container had Go 1.23.2, while the current upstream module manifests require Go 1.26.0. Its automatic toolchain download could not reach proxy.golang.org. The GitHub Actions workflow pins Go 1.26.0 and is the execution environment for this spike; no performance numbers are asserted.
