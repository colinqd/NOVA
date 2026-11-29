# Security Policy

NOVA is pre-alpha and is not suitable for protecting production traffic.

## Reporting
Do not open public issues for exploitable vulnerabilities. Contact the repository owner privately through GitHub's security advisory/reporting workflow. Include affected commit, component, impact and a minimal reproducible case. Do not include real user traffic or secrets.

## Security priorities
- Device credentials are scoped to one device and revocable.
- Private keys are generated and retained in OS-backed secure storage where supported.
- Control-plane/node-agent communication uses authenticated TLS.
- Authorization is enforced at the node; client-supplied policy is never trusted.
- Egress policy blocks private, loopback, link-local and metadata-service destinations unless explicitly allowed.
- Usage metering records byte counts and billing dimensions, not browsing destinations or payload content.
- Logs redact credentials, tokens and unnecessary personal/network metadata.

## Release gate
No production release before threat-model review, dependency/license audit, parser fuzzing, platform VPN review, external security assessment, and documented incident/revocation procedures.
