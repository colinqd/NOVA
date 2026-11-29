# INIT-007 — OIDC Identity and Tenant Principal Resolution

Status: provider-neutral middleware and PostgreSQL identity mapping prototype. No provider-specific token verifier is selected or shipped.

## Request flow

1. The client sends an OAuth 2.0 Bearer access token to a tenant-scoped route:
   /v1/organizations/{organization_id}/device-enrollment/challenges
   or
   /v1/organizations/{organization_id}/device-enrollment/completions
2. The authn middleware parses the Bearer header and passes the opaque token to an injected AccessTokenVerifier.
3. The verifier must validate the token's cryptographic signature or introspection result, exact issuer, configured audience/resource, expiry, not-before, token type and allowed algorithms. JWT verification must support JWKS key rotation and reject alg=none. Opaque-token deployments must use the provider's authenticated introspection endpoint.
4. The middleware takes issuer and subject only from the verified result, not from headers or JSON. Invalid tokens map to 401, missing/revoked tenant membership maps to 403, and verifier or database infrastructure outages map to 503 without leaking internal details.
5. The middleware treats organization_id in the URL path as an untrusted tenant selector and calls PrincipalResolver.
6. PostgreSQL resolves the exact issuer+subject mapping to a NOVA user and confirms that user, organization and membership are all active.
7. Only then is the resulting service.Principal attached to request context for the enrollment handler.

## Identity mapping

Migration 0004 creates user_identities:
- Exact issuer + subject pair is unique.
- A user can have explicit mappings for multiple issuers.
- Mapping status is active or revoked.
- Revocation is immediate for subsequent principal-resolution requests.
- Email is not used as a linking key.
- Unknown subjects are not auto-provisioned.
- Organization membership is checked separately on every request.

Account linking and initial identity provisioning must be an authenticated administrative/account-recovery flow with explicit proof of control. It is not part of enrollment.

## Interfaces

- AccessTokenVerifier: provider adapter verifies an access token and returns issuer+subject.
- PrincipalResolver: maps verified issuer+subject plus path-selected organization to a service.Principal.
- TenantSelector: defaults to the canonical organization-scoped URL path.
- The HTTP handler rejects a context principal whose organization does not match the path.

The provider-specific verifier is intentionally not implemented until the OIDC issuer, API audience/resource, token format (JWT vs opaque), supported signing algorithms and introspection/JWKS endpoints are selected. Do not implement JWT parsing or cryptographic verification in application code.

## Tests

- Unit tests verify missing/malformed/invalid bearer rejection, verified subject propagation, tenant path binding and membership denial.
- PostgreSQL integration tests verify exact identity mapping, active membership, wrong-tenant rejection and revoked-identity rejection.
- Test issuer identities are synthetic; no real provider credentials or tokens are stored.

## Production gates

- Select OIDC provider and issuer URL.
- Select access-token audience/resource and JWT-vs-opaque contract.
- Implement and review the provider-specific AccessTokenVerifier using a maintained OIDC/JWT library or authenticated introspection.
- Provision identity mappings only through an explicit secure account-linking flow.
- Add distributed rate limiting, audit telemetry, RLS and least-privilege DB roles.
- Decide token revocation/freshness strategy and session invalidation behavior.
