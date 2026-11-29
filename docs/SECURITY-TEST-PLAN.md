# Security Test Plan

Required before production:
- Unit/property tests for codecs and policy parsers.
- Coverage-guided fuzzing for protocol frames, configuration and API payloads.
- Replay, downgrade, expiry, revocation and clock-skew tests.
- Cross-tenant authorization and PostgreSQL RLS tests.
- SSRF, DNS rebinding, IPv4/IPv6 and metadata-range egress tests.
- UDP abuse, datagram size and rate-limit tests.
- Resource exhaustion, stream flood and slow-client tests.
- Platform DNS/IPv6 leak, sleep/resume and network-handover tests.
- Dependency/license scan, SBOM and signed-release verification.
- Independent security review with findings tracked to remediation.
