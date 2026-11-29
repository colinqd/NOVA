# INIT-001 — Repository Governance

## Repository facts
- Repository: https://github.com/colinqd/NOVA
- Default branch: `main`
- Current visibility: public
- Repository owner has admin/push permissions.

## Required settings for main
Configure in GitHub Settings → Rules → Rulesets (or Branches → Branch protection rules):

1. Target branch `main`.
2. Require a pull request before merging.
3. Require status check `repository-contract` to pass.
4. Require conversation resolution.
5. Require review for changes to protocol, security, database and release workflows.
6. Dismiss stale approvals after new commits.
7. Block force pushes and branch deletion.
8. Do not require signed commits until signing is configured and tested.

The GitHub connector used for this bootstrap does not expose write access to branch protection/rulesets. The repository owner must apply these settings through GitHub UI.

## CI and supply chain
- Actions are pinned to full commit SHAs.
- CI currently runs a Python repository-contract test suite.
- Dependabot checks GitHub Actions weekly.
- Expand Dependabot ecosystems when the corresponding Cargo, Go, Flutter and native manifests are introduced.
- Security-sensitive changes should be reviewed by CODEOWNERS.

## Change management
Architecture decisions affecting transport, identity, cryptography, tenant isolation, telemetry or licensing require an ADR and review. Never commit credentials, private keys, signing material, user traffic or production secrets.
