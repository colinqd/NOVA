# NOVA

**Status: architecture baseline / pre-alpha.** NOVA/1 is a draft. This repository bootstrap is not production software and has not been independently audited.

NOVA is a cross-platform secure network-access product for individual and enterprise customers. The delivery strategy is hybrid: integrate mature, independently maintained protocol engines first, while evaluating a standards-first QUIC/MASQUE data plane before freezing any custom NOVA framing.

## Product scope

- Clients: Android, iOS, Windows, macOS, Linux.
- Compatibility: VLESS via an Xray-core adapter and Hysteria 2 via a separate adapter.
- New transport: evaluate MASQUE over HTTP/3/QUIC against a narrowly scoped NOVA application protocol.
- Markets: personal subscriptions and multi-tenant enterprise access.
- Priorities: low latency, high security, privacy by design, predictable operations.

## Architecture principles

1. Separate the control plane (identity, subscription, tenant policy, node lifecycle) from the data plane (packet handling and proxy forwarding).
2. Keep the network engine independent from Flutter UI and the Go control plane.
3. Prefer mature, standardized cryptographic and transport implementations; never invent cryptographic primitives.
4. Treat protocol design as gated by interoperability, fuzzing, threat review, and reproducible benchmarks.
5. Minimize telemetry. Do not collect browsing destinations or payload contents for billing.

## Repository map

- `docs/ARCHITECTURE.md` — system architecture and module boundaries.
- `docs/PROTOCOL-v0.1.md` — draft protocol scope; not frozen.
- `docs/THREAT-MODEL.md` — assets, trust boundaries, threats, mitigations.
- `docs/INIT-001-REPO-GOVERNANCE.md` — repository governance and branch rules.
- `docs/INIT-002-REVIEW-CHECKLIST.md` — security review gates.
- `docs/INIT-003-MASQUE-SPIKE.md` — QUIC/MASQUE experiment plan.
- `docs/QUIC-LIBRARY-CANDIDATES.md` — implementation candidates.
- `docs/ROADMAP.md` — milestones and task sequencing.
- `api/openapi.yaml` — initial API contract.
- `db/migrations/0001_core.sql` — initial data model migration.
- `control-plane/proto/node_control.proto` — node control-channel draft.

## Development status

The repository contains design, governance, CI and validation scaffolding. It does not yet contain a production proxy engine or deployable client.

See [Implementation Status](docs/IMPLEMENTATION-STATUS.md), [Roadmap](docs/ROADMAP.md) and the [GitHub Issues](https://github.com/colinqd/NOVA/issues).

## Security and licensing

Report security concerns privately to the repository owner. See [SECURITY.md](SECURITY.md).

No project-wide source license has been selected yet. Third-party components remain governed by their own licenses; see [LICENSE-DECISION.md](LICENSE-DECISION.md). Do not assume compatibility code can be redistributed without a component-by-component license review.
