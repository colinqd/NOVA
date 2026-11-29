# Contributing

NOVA is pre-alpha. Changes to transport, authentication, cryptography, egress policy, metering or tenant isolation require design review.

## Workflow
1. Open an issue with problem statement and acceptance criteria.
2. For architectural changes, add/update an ADR under `docs/adr/`.
3. Use a focused branch and pull request; do not push feature work directly to `main`.
4. Include unit/integration tests and update relevant docs.
5. Never commit credentials, private keys, customer data, sensitive packet captures or production configuration.

## Engineering requirements
- Prefer safe Rust; document every `unsafe` block and its invariants.
- Keep protocol and engine crates independent of UI and billing code.
- Pin GitHub Actions by full commit SHA.
- Do not introduce cryptographic primitives or custom encryption.
- Record benchmark environment, versions, flags and methodology.
- Review third-party dependencies for maintenance, security and license obligations.
