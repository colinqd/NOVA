# NOVA Architecture v0.1

**Status:** architecture baseline; implementation and platform feasibility must be validated.

## Product boundary
NOVA is a cross-platform network-access product for personal subscriptions and enterprise tenants. Clients target Android, iOS, Windows, macOS and Linux. Compatibility targets are VLESS through an isolated Xray-core adapter and Hysteria 2 through an isolated adapter. New transport work is gated by INIT-003.

## Plane separation
- **Client plane:** Flutter presentation, native VPN/TUN lifecycle adapter, Rust engine, local secure credential storage.
- **Control plane:** Go modular monolith exposing REST/OpenAPI; identity, device enrollment, subscription, tenant membership/RBAC, node registry, policy distribution, billing events, audit and metering ingestion.
- **Data plane:** regional node ingress, protocol adapters, authorization, DNS/egress policy, forwarding, byte counters and health reporting.
- **Operations plane:** CI/CD, KMS/secrets, observability, incident response, release signing and SBOM.

Control plane configures and authorizes; it does not carry user payload traffic. Nodes enforce policy locally and fail closed when required authorization state is stale.

## Module boundaries
- `nova-engine`: packet I/O, routing, flow lifecycle and resource limits; no UI, billing or database dependency.
- `nova-protocol`: versioned message model and codec; no cryptographic primitive implementation.
- `nova-transport`: QUIC/HTTP3 adapters behind interfaces.
- `control-plane`: business APIs and persistence; no packet forwarding.
- `node-agent`: authenticated control channel, config sync, heartbeat and usage batches; no arbitrary remote shell.
- `compat/xray`, `compat/hysteria2`: isolated process adapters with explicit version and license inventory.
- `platform/*`: OS VPN lifecycle and secure storage integration.

## Technology baseline
Flutter UI; Rust engine; Go control plane/node agent; PostgreSQL; REST/OpenAPI; gRPC+mTLS for node control; QUIC v1 and HTTP/3 for the transport spike. Prometheus-style operational metrics only; no destination-history telemetry.

## Data flow
1. User authenticates with control plane.
2. Device enrollment proves possession of a device-generated key.
3. Control plane authorizes device, subscription/tenant, region and policy.
4. Client obtains a short-lived connection profile.
5. Client connects to a node using a supported adapter.
6. Node authenticates and enforces egress policy.
7. Node emits aggregate usage counters and health metrics.
8. Credential revocation and policy changes propagate over authenticated control channel.

## v0.1 non-goals
No custom cipher, key exchange, QUIC implementation, congestion control or ad-hoc obfuscation. No multi-path scheduler before support validation. No 0-RTT for replay-sensitive authorization. No destination-history billing. No arbitrary node command execution.

## Architecture gates
INIT-002 must approve threat model, identity lifecycle, tenant isolation and operations. INIT-003 must demonstrate interoperability and benchmark evidence before custom framing is approved. Production requires fuzzing, independent security review, platform entitlement review and license/SBOM review.
