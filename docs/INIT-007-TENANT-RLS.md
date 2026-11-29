# INIT-007 — PostgreSQL Tenant RLS and Runtime Roles

Status: migration and database-role isolation prototype. Runtime service wiring and production grants remain gated.

## Runtime role groups

Migration 0006 creates four NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT, NOBYPASSRLS group roles:

| Role | Purpose | Boundary |
|---|---|---|
| nova_api | Tenant API | Tenant-scoped enrollment CRUD and outbox enqueue |
| nova_authn | Authentication resolver | Read-only active identity, user and membership lookup |
| nova_ca_worker | Certificate worker | Cross-tenant outbox and issuance tables only |
| nova_rate_limiter | Distributed limiter | Caller-scoped rate-limit buckets only |

Production deployment must provision separate LOGIN principals, store credentials outside source control, and grant each principal membership in exactly one group. Do not make a runtime principal the owner of application tables. Do not grant SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or broad role memberships.

The migration executor needs CREATEROLE to create these group roles. It is a deployment/migration identity, not a runtime identity.

## Tenant context

Tenant policies use transaction-local settings:
- `nova.organization_id`
- `nova.user_id`

The application must establish them with `set_config(..., true)` inside the same transaction that accesses tenant tables. Missing or empty tenant context matches no tenant rows. Never use session-level SET on a pooled connection.

The settings are trusted application context, not an authentication mechanism. The API must derive them only from the verified principal and must not accept tenant/user IDs from request JSON or arbitrary headers. SQL injection prevention and parameterized queries remain mandatory.

## RLS coverage

RLS is enabled and forced for users, organizations, memberships, OIDC identities, devices, keys, enrollment challenges, issuance jobs, certificates, event counters/events, revocation cursors, policies, usage, audit, subscriptions and rate-limit buckets.

- API: organization-scoped data, with user self-read on users.
- AuthN: read-only active issuer/subject mappings, active users, memberships and organizations to resolve identity before the API transaction.
- CA Worker: intentional cross-tenant queue/issuance access, using a separate credential.
- Rate limiter: only the exact organization/user bucket selected by transaction-local context.
- Outbox enqueue: API may insert jobs only when the referenced challenge belongs to the active tenant; API cannot read or claim jobs.

Unclassified/global tables have no grants to these runtime roles.

## Validation

`db/tests/0006_tenant_rls_smoke.sql` runs under four actual PostgreSQL roles and verifies:
- no API tenant context returns zero tenant devices;
- tenant A cannot see or insert tenant B device rows;
- AuthN can resolve active identities and memberships but is read-only;
- the limiter can write only its own tenant/user bucket;
- CA worker can see cross-tenant devices as an explicit worker privilege;
- all runtime roles are NOLOGIN and have no privileged PostgreSQL attributes.

## Remaining gates

- Wire PostgresStore methods to set transaction-local tenant context from the verified principal. Do not enable the restricted API role in deployment until this is complete.
- Wire PostgresLimiter to set transaction-local organization/user context and use the nova_rate_limiter role.
- Validate the CA worker using only nova_ca_worker credentials.
- Add production role provisioning/rotation runbook and verify role memberships in deployment.
- Review every table/query grant and add RLS tests for new tenant tables in migrations.
- Add RLS context reset/leak tests using a reused pooled connection.
