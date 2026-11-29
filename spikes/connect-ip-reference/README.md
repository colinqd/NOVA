# MASQUE Reference Spike — CONNECT-IP

This is an isolated Go module for the RFC 9484 CONNECT-IP reference implementation. It intentionally does not vendor third-party code.

## Pinned compatibility set
- Go 1.26.0.
- `github.com/quic-go/connect-ip-go v0.8.0`.
- `github.com/quic-go/quic-go v0.66.0`.
- `github.com/yosida95/uritemplate/v3 v3.0.2`.

**Keep this module separate from `spikes/masque-reference`.** The CONNECT-UDP reference uses quic-go v0.63.0; CONNECT-IP uses v0.66.0. Combining the modules triggers Go minimum-version selection and silently changes the CONNECT-UDP dependency graph.

## Run

```sh
go mod tidy -diff
go mod download
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
```

## Current automated coverage

The test starts an HTTP/3 CONNECT-IP proxy and client on IPv4 loopback only. It uses a short-lived self-signed test certificate and synthetic test bearer credential.

It verifies:
1. A CONNECT-IP session is established over HTTP/3/QUIC.
2. Address-assignment and route-advertisement capsules are exchanged.
3. A synthetic IPv4 packet is sent by the client over the CONNECT-IP QUIC DATAGRAM path and received by the proxy-side packet API.
4. Source and destination addresses are preserved.
5. IPv4 TTL is decremented and the header checksum is recalculated.

All packet traffic remains within the test process; no packet is routed to a public or external destination.

**Scope limitation:** this is same-library loopback protocol/data-path coverage, not independent implementation interoperability. The test does not create a TUN device, install operating-system routes, exercise a kernel network stack, or benchmark MTU/packet loss/throughput. Synthetic test TLS and bearer credentials do not validate NOVA device mTLS, platform keystore signers, revocation or tenant authorization.

## Remaining work
1. Add Linux TUN device integration and bidirectional userspace/kernel packet forwarding.
2. Test IPv4/IPv6, MTU limits, fragmentation, packet loss, route changes and teardown.
3. Interoperate with an independently implemented RFC 9484 peer.
4. Add NOVA device authentication, tenant policy, revocation and egress enforcement around CONNECT-IP.
5. Measure throughput, latency percentiles, CPU and RSS under repeatable conditions.
