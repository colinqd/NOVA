# NOVA Node CA profile (engineering spike)

This module issues node-only X.509 client certificates. It is deliberately not a complete CA service: it does not create, persist, rotate, back up, or protect CA private keys; it does not consume enrollment grants or persist issuance records; and it does not activate nodes.

## Security contract

- Production must inject a crypto.Signer backed by an approved KMS/HSM or controlled external signer. Never generate a production CA key in this module or store it in the application database, environment variables, source control, or a container image.
- The signer public key must match the configured CA certificate and use ECDSA P-256.
- CSRs must have a valid signature and an ECDSA P-256 public key. CSR subject attributes are ignored; identity is assigned by the control plane.
- Leaf certificates contain exactly one spiffe://nova/node/<lowercase-uuid> URI SAN, clientAuth EKU, digitalSignature key usage, no CA bit, and no account/tenant/email/DNS identity.
- Requested lifetime is bounded by a configured maximum (at most 24 hours in this spike) and the CA certificate expiry.
- Enrollment capability consumption, node lifecycle authorization, certificate persistence, and node activation must be implemented transactionally by the caller before this issuer is wired to an endpoint.

## Local validation

Run go test -race ./... and go vet ./... from this directory.

Tests generate an ephemeral CA key in-process only. Those keys are test fixtures and must never be reused outside tests.
