# NOVA Roadmap

## M0 — Repository and architecture baseline
Repository governance, CI, PR templates, threat model, privacy model, transport and platform feasibility. Acceptance: CI green, owner-reviewed ADRs and no unresolved critical architecture blocker.

## M1 — Small vertical network prototype
Rust workspace, engine interfaces, Linux TUN harness and one client-to-node TCP flow. Select QUIC/HTTP3 or MASQUE path from INIT-003 evidence. Acceptance: repeatable end-to-end test, resource limits and no custom cryptography.

## M2 — Control plane and compatibility
Go modular monolith, PostgreSQL migrations and tenant isolation; user/device enrollment; node registry and authenticated node control; isolated VLESS/Xray and Hysteria 2 adapters. Acceptance: revocation, quota accounting and tenant-isolation tests.

## M3 — Client platform expansion
Android and Linux first, then Windows, macOS and iOS native VPN adapters. Keep Flutter UI separate from engine and OS VPN lifecycle. Acceptance: platform permission, lifecycle, DNS and leak tests.

## M4 — Alpha and security validation
Interop tests, parser fuzzing, dependency/license audit, external security review, incident response, monitoring and signed release pipeline. Acceptance: no unresolved critical/high security findings.

## M5 — Commercial beta
Subscription and enterprise administration, billing, support workflows, multi-region deployment and SLOs. Acceptance: load test, disaster recovery, privacy review and release sign-off.
