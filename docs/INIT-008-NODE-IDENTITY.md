# INIT-008: Node Identity and mTLS Trust Design

- **Status:** Proposed; security review required before production use.
- **Date:** 2026-11-30
- **Related:** INIT-002, INIT-007, INIT-008, ADR-0005, PRs #42 and #43.

## 1. Purpose and security boundary

NOVA nodes are infrastructure principals, not user devices. A node identity MUST be distinct from a device certificate, user identity, organization membership, or a client-supplied node identifier.

This design establishes the authentication boundary required before exposing the node revocation-event pull/ack service. It does not expose an endpoint, issue production certificates, or claim a production CA exists.

## 2. Identity model

- Assign every provisioned node one immutable UUID (node_id).
- Bind the node to exactly one organization/tenant and an explicit lifecycle state (pending, active, suspended, revoked).
- Authenticate the node with a dedicated X.509 client certificate issued by a node-only intermediate CA. The node CA MUST be distinct from the device certificate issuer.
- Encode the immutable node identity as a URI SAN: spiffe://nova/node/<node-uuid>. Do not use CN, DNS SAN, request JSON, gRPC metadata, or an arbitrary HTTP header as the authoritative identity.
- Use a dedicated client-auth EKU and a narrowly defined certificate profile. Reject certificates with missing/duplicate/invalid URI SAN, wrong issuer, wrong EKU, unsupported key algorithm, invalid validity, or unknown node.
- The authenticated principal is derived only from the verified TLS peer certificate and a current database lookup. The organization ID is loaded from the provisioned node record; it is never accepted from the peer.

## 3. Bootstrap and issuance

1. An operator or trusted provisioning workflow creates a pending node record and a one-time, short-lived enrollment capability.
2. The node generates its private key locally and creates a CSR. The private key MUST never leave the node.
3. The node presents the enrollment capability and CSR over a protected bootstrap flow.
4. The control plane validates the capability atomically (single use, expiry, node binding), validates CSR signature and subject/public-key profile, and verifies the node remains pending.
5. A dedicated node issuer signs a short-lived client certificate. Production signing MUST use an approved KMS/HSM or external signer; an in-memory/test CA is test-only.
6. The node becomes active only after issuance is durably recorded and the certificate can be mapped to the node record.

Enrollment capabilities MUST be stored hashed, rate-limited, redacted from logs, and invalidated on successful use, expiry, or node cancellation. Do not put them in URLs.

## 4. TLS and transport requirements

- Require TLS 1.3 mutual authentication for the node control channel; reject anonymous clients.
- Authenticate at the TLS termination point. If a reverse proxy terminates TLS, the proxy-to-service hop MUST be mutually authenticated and the proxy MUST strip all client-supplied certificate identity headers before setting trusted identity metadata. Prefer end-to-end mTLS to the service.
- The gRPC handler receives a typed NodePrincipal created by authentication middleware from verified peer certificate state. Handlers MUST NOT construct it from protobuf fields or metadata.
- Prohibit client-supplied node_id as an authorization input. Existing protobuf node_id fields may be retained for compatibility/diagnostics, but if present they MUST exactly match the authenticated principal or the request is rejected.
- Disable TLS 0-RTT for state-changing control operations. Bound handshake duration, stream count, message size, idle time and concurrent node sessions.
- Never log private keys, enrollment capabilities, certificate PEM, bearer secrets, or full CSR bodies.

## 5. Authorization and lifecycle

For every new control-channel connection:
- Verify the chain against the node-only trust bundle and validate the node certificate profile.
- Resolve the URI SAN node UUID to one active node record.
- Check issuer, serial/fingerprint, certificate validity, node state and tenant binding against current authoritative state.
- Reject suspended/revoked nodes before creating the application stream.
- Bind the resulting NodePrincipal{NodeID, OrganizationID, CertificateID} to the stream context.

A certificate being cryptographically valid is not sufficient authorization: node state and tenant mapping MUST also be active. A node certificate MUST never grant user/device permissions.

## 6. Rotation, revocation and offline behavior

- Start with a 24-hour certificate lifetime as an experiment only; production TTL requires load, outage and rotation testing.
- Support overlap during rotation: activate the replacement certificate before retiring the previous certificate, with explicit bounded overlap and audit events.
- On node revocation, deny new connections immediately after authoritative state is updated, publish a durable node-revoked event, and close existing control streams.
- Device revocation events remain tenant-scoped and are consumed only by the authenticated node principal authorized for that tenant.
- A node MUST fail closed for new user sessions when its last successfully applied revocation/policy state is older than the approved freshness limit (currently a five-minute prototype signal in PR #43). It MUST NOT silently reset its cursor after a gap.
- On cursor gap or missing event history, stop admitting new sessions and require an authenticated snapshot/bootstrap recovery procedure. Do not acknowledge past a gap.
- Define behavior for control-plane outage explicitly: existing sessions may follow a bounded, reviewed grace policy, but new sessions MUST be denied once authorization state is stale. High-risk explicit revocation triggers immediate session drain.

## 7. Database and least privilege

- Store node ID, organization ID, lifecycle state, issuer ID, certificate serial/fingerprint, validity, creation/rotation/revocation timestamps and audit correlation IDs.
- Enforce unique certificate serial/fingerprint within issuer and immutable node-to-tenant binding except through an audited administrative migration.
- Keep the node-sync database role read-only for node, tenant mapping, event stream and event head. Cursor changes remain guarded by the existing SECURITY DEFINER offer/ack functions from PR #43.
- Node-facing queries MUST derive tenant scope from the authenticated NodePrincipal; no caller-controlled organization filter is authoritative.
- Use forced tenant RLS and restricted pools. Never grant node sync direct device/certificate lifecycle writes.

## 8. Required tests before exposing sync RPCs

- Valid node certificate resolves to exactly one active node and tenant.
- Device-issued, user-issued, wrong-issuer, wrong-EKU, expired, not-yet-valid, malformed-SAN and unknown-node certificates are rejected.
- Revoked/suspended node is rejected even while its certificate remains within its validity period.
- Forged protobuf node_id, organization metadata and forwarded identity headers cannot change the principal.
- Certificate rotation overlap, old-certificate retirement and duplicate/replayed enrollment capability are covered.
- Cross-tenant node cannot pull or acknowledge another tenant's events.
- Revocation during an established stream closes the stream and prevents subsequent acknowledgements.
- TLS termination/proxy trust boundary is tested if a proxy is deployed.
- Failure injection covers CA/KMS outage, database outage, event gap, stale cursor and control-plane reconnect.

## 9. Decisions still requiring explicit approval

- Production node CA custody and operator separation (KMS/HSM vendor and key ceremony).
- Whether TLS terminates in the node-control service or at a dedicated authenticated proxy.
- Certificate lifetime and rotation overlap.
- Maximum stale-state grace and whether any existing sessions may survive a control-plane outage.
- Snapshot/bootstrap authorization and audit workflow.

Until these decisions and tests are approved, this document is a design proposal only. PR #43's node-sync core MUST remain inaccessible from an unauthenticated network endpoint.
