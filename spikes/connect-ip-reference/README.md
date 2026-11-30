# MASQUE Reference Spike — CONNECT-IP

This is an isolated Go module for the RFC 9484 CONNECT-IP reference implementation. It intentionally does not vendor third-party code.

## Pinned compatibility set
- Go 1.26.0.
- `github.com/quic-go/connect-ip-go v0.8.0`.
- `github.com/quic-go/quic-go v0.66.0`.
- `github.com/yosida95/uritemplate/v3 v3.0.2`.

**Keep this module separate from `spikes/masque-reference`.** The CONNECT-UDP reference uses quic-go v0.63.0; CONNECT-IP uses v0.66.0. Combining the modules triggers Go minimum-version selection and silently changes the CONNECT-UDP dependency graph.

## Run the ordinary loopback suite

```sh
go mod tidy -diff
go mod download
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
```

## Current automated coverage

**Library-level CONNECT-IP packet test**
- Establishes an HTTP/3 CONNECT-IP session on IPv4 loopback.
- Verifies address-assignment and route-advertisement capsule exchange.
- Sends a synthetic IPv4 packet over the CONNECT-IP QUIC DATAGRAM path and receives it on the proxy-side packet API.
- Verifies source/destination preservation, TTL decrement and IPv4 header checksum recalculation.

**Privileged Linux TUN integration**
- Runs only with the `nova_tun_integration` build tag on Linux, as root/CAP_NET_ADMIN, with `/dev/net/tun` and iproute2 available.
- Creates two temporary network namespaces, each with its own TUN device, /32 interface address and route to the peer address.
- Opens UDP sockets inside the respective namespaces. A client UDP payload is routed by the Linux kernel into the client TUN, carried over HTTP/3 CONNECT-IP, injected through the server TUN into the server kernel, and echoed by the server UDP socket.
- The reply traverses the reverse TUN / CONNECT-IP path and is received by the original client UDP socket.
- The test removes the TUN devices and temporary namespaces during cleanup; it does not alter routes in the runner's default namespace.

Run the privileged test manually:

```sh
sudo go test -tags=nova_tun_integration -run '^TestConnectIPLinuxTUNUDPForwarding$' -count=1 ./...
```

The GitHub Actions workflow runs this step with sudo after the non-privileged protocol and race tests.

**Independent RFC 9484 peer interoperability**
- The CI checks out `howyay/connect-ip-rs` at immutable commit `2f2ffbb019fd13ac9141eac6f5f0d547c7c62d09`, using the Rust Quinn + Hyperium h3 client.
- The Rust client connects to `cmd/interop-proxy`, which uses this module's current `connect-ip-go v0.8.0` / `quic-go v0.66.0` server APIs.
- The implementations exchange address-assignment and route-advertisement capsules, then complete three IPv4 packet round trips over QUIC DATAGRAM.
- The Rust test asserts reverse-direction packet addresses, TTL decrement to 63 and a valid IPv4 checksum on every reply.
- `scripts/interop/patch-connect-ip-rs.py` only adapts the external test launcher and fixes the synthetic IPv4 test fixture checksum; the Rust Quinn/h3 protocol implementation remains unchanged.

**Scope limitation:** the independent peer test validates CONNECT-IP only. It does not establish independent CONNECT-UDP interoperability. The Linux TUN test covers IPv4 UDP forwarding only; it does not establish IPv6, MTU/fragmentation, packet-loss, handover, route-change or high-concurrency behavior. Synthetic TLS and bearer credentials do not validate NOVA device mTLS, platform keystore signers, revocation or tenant authorization.

## Remaining work
1. Interoperate with an independently implemented RFC 9298 CONNECT-UDP peer.
2. Test IPv4/IPv6, MTU limits, fragmentation, packet loss, route changes and teardown.
3. Add NOVA device authentication, tenant policy, revocation and egress enforcement around CONNECT-IP.
4. Measure throughput, latency percentiles, CPU and RSS under repeatable conditions.
