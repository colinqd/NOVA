# NOVA Threat Model

**Status:** initial STRIDE-oriented model; review required.

## Assets
User and enterprise credentials; device private keys and authorization state; session/node control credentials; tenant policies and entitlements; payload confidentiality/integrity; node integrity/availability/egress reputation; signing keys and build provenance.

## Trust boundaries
Client UI ↔ local engine/native VPN host; client ↔ node ingress; client ↔ control API; control plane ↔ node agent; node ↔ destination network; tenant ↔ tenant data; build/release system ↔ deployed binaries.

## Threats and required mitigations
- **Credential theft/replay:** per-device credentials, short lifetimes, proof of possession, rotation/revocation, rate limits; never place tokens in URLs or logs.
- **Malicious client:** enforce authorization and egress policy at node; do not trust client-supplied tenant/quota claims.
- **Node compromise:** least privilege, isolated processes, scoped identity, credential revocation, immutable deployment images.
- **Control-plane compromise:** operator MFA, RBAC, audited changes, short-lived node credentials, KMS-backed secrets.
- **Tenant leakage:** tenant-scoped queries, PostgreSQL RLS, authorization tests; organization scope derived from authenticated membership.
- **SSRF/internal pivot:** block loopback/private/link-local/metadata ranges by default; re-check after DNS resolution and redirects.
- **DNS leakage/rebinding:** explicit resolver policy; avoid logging query names; prevent rebinding to prohibited ranges.
- **UDP abuse:** authenticated association creation, rate/byte caps and per-device/node quotas.
- **Resource exhaustion:** bounded frames, stream limits, handshake/idle timeouts, backpressure and admission control.
- **Supply chain/update:** pinned Actions, dependency/license review, SBOM, signed artifacts and rollback protection.
- **Metadata exposure:** minimize retention and restrict operational access.
- **Protocol bugs/downgrade:** strict version negotiation, fuzzing and fail-closed parsing.
- **Operator misuse:** least privilege, audit trail and dual control for high-impact operations.

## Assumptions
NOVA cannot protect a compromised endpoint or destination service. Network metadata visible to the hosting network may remain observable. Draft status does not imply independent audit. Legal, privacy, export-control and abuse-response requirements require jurisdiction-specific review.

## Release-blocking questions
Device mTLS vs short-lived proof-of-possession token; revocation propagation/offline behavior; RLS roles; default egress policy; node key recovery; logs/retention/support access; incident response.
