# MASQUE Reference Spike

This directory defines the reproducible reference spike for INIT-003. It intentionally does not vendor third-party code.

## Prerequisites
- Go 1.26.0 or newer.
- Linux host for TUN/CONNECT-IP tests; root/capabilities may be required for packet-device setup.
- Test CA and short-lived test certificates only. Never use production credentials.
- UDP echo target and an independently implemented MASQUE client/server for interoperability.

## Upstream components
- CONNECT-UDP: https://github.com/quic-go/masque-go
- CONNECT-IP: https://github.com/quic-go/connect-ip-go
- QUIC / HTTP/3: https://github.com/quic-go/quic-go

Pin exact tags and checksums in the eventual `go.mod`; do not follow floating branches in benchmark reports.

## Test procedure
1. Start a controlled UDP echo target and record its endpoint.
2. Start an HTTP/3 CONNECT-UDP proxy using the upstream masque-go API.
3. Require QUIC initial-handshake client certificate authentication.
4. Add a NOVA authorization layer before CONNECT acceptance and an egress validator before opening the UDP socket.
5. Run client tests for successful UDP echo, unauthorized credentials, revoked device, disallowed destination, oversized datagram, idle timeout and backpressure.
6. Repeat against CONNECT-IP with a test TUN interface and packet generator.
7. Capture latency/throughput/CPU/RSS results with hardware and network conditions recorded.
8. Repeat under loss, delay, jitter, MTU changes and NAT rebinding.

## Safety rules
- Never expose an unauthenticated open proxy.
- Default-deny private, loopback, link-local and cloud metadata address ranges.
- Resolve and validate destinations before dialing; account for DNS rebinding.
- Bound streams, datagrams, rates, memory, idle lifetime and concurrent sessions.
- Do not log payloads, visited domains or DNS query names.
- Use only synthetic test traffic and test credentials.

## Local environment note
The agent container currently has Go 1.23.2. Current upstream module manifests require Go 1.26.0. The automatic toolchain download could not reach proxy.golang.org in this environment. Build and benchmark execution must therefore occur in a Go 1.26-enabled runner or developer machine; no performance numbers are asserted by this spike.
