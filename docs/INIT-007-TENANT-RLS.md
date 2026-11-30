# INIT-007 — PostgreSQL Tenant RLS and Runtime Roles

Status: database-role isolation and transaction-local tenant-context wiring implemented in PR #38; production role provisioning and target-environment verification remain gated.

## Runtime role groups

Migration 0006 creates four NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOBYPASSRLS runtime group roles. Migration 0008 adds the NOLOGIN function-owner guard `nova_device_lifecycle_guard`; migration 0009 adds `nova_node_sync` and the NOLOGIN function-owner `nova_node_sync_guard`. Neither guard role is a service login or may have role members:

| Role | Purpose | Boundary |
|---|---|---|
| nova_api | Tenant API | Tenant-scoped enrollment CRUD and outbox enqueue |
| nova_authn | Authentication resolver | Read-only active identity, user and membership lookup |
| nova_ca_worker | Certificate worker | Cross-tenant outbox and issuance tables only |
| nova_rate_limiter | Distributed limiter | Caller-scoped rate-limit buckets only |
| nova_device_lifecycle_guard | SECURITY DEFINER function owner | Tenant-bound device revocation only; never a login or member of a runtime login |
| nova_node_sync | Node synchronization | Read assigned node/organization event stream; cursor updates through guarded functions only |
| nova_node_sync_guard | SECURITY DEFINER function owner | Locks, offers and acknowledges only the node's assigned cursor; never a login or member of a runtime login |
| nova_authn_guard | Definer guard | NOLOGIN function owner; row-locking authorization checks only |

Production deployment must provision separate LOGIN principals, store credentials outside source control, and grant each principal membership in exactly one group. Do not make a runtime principal the owner of application tables. Do not grant SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or broad role memberships.

The migration executor needs CREATEROLE to create these group roles. It is a deployment/migration identity, not a runtime identity.

## Tenant context

Tenant policies use transaction-local settings:
- `nova.organization_id`
- `nova.user_id`

The API Store and rate limiter establish them with `set_config(..., true)` inside the same transaction that accesses tenant tables. Restricted-role integration tests exercise these paths. Missing or empty tenant context matches no tenant rows. Never use session-level SET on a pooled connection.

The settings are trusted application context, not an authentication mechanism. The API must derive them only from the verified principal and must not accept tenant/user IDs from request JSON or arbitrary headers. SQL injection prevention and parameterized queries remain mandatory.

## RLS coverage

RLS is enabled and forced for users, organizations, memberships, OIDC identities, devices, keys, enrollment challenges, issuance jobs, certificates, event counters/events, revocation cursors, policies, usage, audit, subscriptions and rate-limit buckets.

- API: organization-scoped enrollment data; authorization status is checked through a constrained SECURITY DEFINER function.
- AuthN: EXECUTE-only access to a SECURITY DEFINER resolver; the NOLOGIN guard owner performs active identity/membership checks without granting table access to runtime services. AuthN cannot directly read identity/user/membership tables.
- CA Worker: intentional cross-tenant queue/issuance access, using a separate credential.
- Rate limiter: only the exact organization/user bucket selected by transaction-local context.
- Outbox enqueue: API may insert jobs only when the referenced challenge belongs to the active tenant; API cannot read or claim jobs.
- Device revocation: API receives EXECUTE on `nova_revoke_device` only. The function owner can update device/key/certificate revocation fields, consume outstanding challenges, cancel issuance jobs and append the idempotent `device_revoked` event. The API role cannot directly update credential lifecycle rows or forge `device_revoked` events.
- Node synchronization: `nova_node_sync` can read only its active node identity, provisioned node/organization cursor, event stream and sequence head. It has no cursor UPDATE privilege; `nova_node_sync_guard` exposes guarded lock/offer/ack functions and verifies contiguous sequence ranges.

Unclassified/global tables have no grants to these runtime roles.

## Validation

`db/tests/0006_tenant_rls_smoke.sql` runs under the API, AuthN, AuthN guard, CA worker, rate limiter and cleanup roles and verifies:
- no API tenant context returns zero tenant devices;
- tenant A cannot see or insert tenant B device rows;
- AuthN can resolve active identities and memberships but is read-only;
- the limiter can write only its own tenant/user bucket;
- the cleanup role can see/delete expired buckets but cannot see live counters;
- CA worker can see cross-tenant devices as an explicit worker privilege;
- all runtime roles are NOLOGIN and have no privileged PostgreSQL attributes.

## Remaining gates

- Provision production LOGIN principals and grant each exactly one runtime group; keep credentials in the secret manager.
- Validate restricted-role integration in the target environment and audit login memberships.
- Define explicit revocation-vs-in-flight-request semantics for authenticated HTTP requests; the read-only AuthN resolver does not take row locks.
- Add production role provisioning/rotation runbook and verify role memberships in deployment.
- Review every table/query grant and add RLS tests for new tenant tables in migrations.
- Add an operational alert for missing tenant GUCs and unexpected migration-owner connections.
- Authenticated node mTLS identity, node certificate lifecycle, HTTP transport and edge-side fail-closed/session-drain enforcement are not implemented yet. The database-backed node event pull/ack core is in progress.
