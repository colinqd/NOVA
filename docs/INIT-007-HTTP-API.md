# INIT-007 — Enrollment HTTP API

Status: handler prototype; OIDC provider integration and production deployment are not included.

## Routes

Both routes require POST and application/json.

### Create challenge

POST /v1/organizations/{organization_id}/device-enrollment/challenges

Required header:
- Idempotency-Key: 1–128 characters; reused only for the same enrollment request while the challenge is unused and unexpired.

Request body:
- platform: android, ios, windows, macos or linux. This is a client-reported hint, not attestation.
- csr_der: standard Base64-encoded DER PKCS#10 CSR.

Response 201:
- challenge_id
- device_id
- key_id
- expires_at_unix_ms
- transcript: Base64-encoded canonical PoP v1 transcript. The client hashes these exact bytes with SHA-256 and signs the digest with its P-256 device key.

The response is Cache-Control: no-store.

### Complete enrollment

POST /v1/organizations/{organization_id}/device-enrollment/completions

Request body:
- challenge_id: canonical lowercase UUID.
- csr_der: standard Base64-encoded DER PKCS#10 CSR.
- proof: standard Base64-encoded ECDSA signature over SHA-256(transcript).

Response 202:
- issuance_job_id

The CA is not called synchronously. Certificate issuance is handled by the outbox worker.

## Authentication and tenant binding

The authn middleware validates a bearer token through a provider-specific AccessTokenVerifier, extracts the organization selector from the route path, and resolves the verified issuer+subject against an explicit NOVA user identity and active organization membership. The handler checks that the resolved principal matches the organization in the path. No organization/user headers or JSON fields are trusted. The provider-specific token verifier must validate signature/introspection, issuer, configured audience/resource, expiry, not-before, token type and allowed algorithms; no verifier implementation is selected yet.

A RateLimiter interface is mandatory at handler construction. The ratelimit package provides a shared PostgreSQL fixed-window implementation keyed by organization, user and operation. Prototype defaults are 5 challenge requests/minute and 10 completion requests/minute; tune before production. Database errors fail closed with 503, exceeded limits return 429. This is not an IP/global DDoS defense.

## Input and error handling

- Maximum JSON request body: 24 KiB.
- CSR DER limit: 16 KiB (enforced by the service).
- Proof limit: 128 bytes.
- Unknown JSON fields and trailing JSON values are rejected.
- No request body, CSR, proof, transcript, nonce or certificate is logged by the handler.
- Generic error codes avoid returning database or cryptographic internals.
- Idempotency conflict maps to 409; invalid request to 400; rejected proof to 403; missing principal to 401; rate limit to 429.

## Deployment gates

- Integrate the host's OIDC verifier and tenant membership authorization.
- Supply a distributed rate limiter with documented limits and abuse telemetry.
- Add request correlation and security audit events without logging sensitive enrollment material.
- Provision least-privilege DB roles and tenant RLS before enabling the routes in a deployed control plane.
- Add deployment-level authentication, tenant-isolation and abuse tests.
