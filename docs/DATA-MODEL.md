# NOVA Data Model v0.1

Core entities:
- users: human account.
- organizations: enterprise tenant; personal accounts may use an implicit personal organization.
- memberships: user-to-organization relationship and role.
- devices: one installation identity, platform, public-key metadata and status.
- device_credentials: certificate/token metadata, expiry and revocation; never private key material.
- plans and subscriptions: entitlements, state and billing provider references.
- regions, nodes and node_protocols: infrastructure inventory and supported adapters.
- tenant_policies: versioned routing, access, DNS and egress policy.
- usage_events: idempotent aggregate byte counters and billing dimensions; no browsing destinations.
- audit_events: actor, action, resource, timestamp and redacted metadata.
- outbox_events: reliable transactional event delivery.

Tenant isolation:
- Derive organization scope from authenticated membership.
- Enforce application authorization and PostgreSQL RLS.
- App database role must not own protected tables and must not have BYPASSRLS.
- Test cross-tenant reads and writes for each tenant-scoped table.
- Minimize sensitive billing identifiers and retention.
