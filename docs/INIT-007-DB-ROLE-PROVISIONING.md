# INIT-007 — Runtime Database Role Provisioning

This is a deployment runbook template, not an executable production credential file.

## Preconditions

- Apply migrations 0001-0009 with a dedicated migration identity that has the required CREATEROLE capability.
- Confirm all runtime group roles exist and have NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOINHERIT and NOBYPASSRLS. The nova_device_lifecycle_guard and nova_node_sync_guard are SECURITY DEFINER function owners, not runtime login groups.
- Never run application services using the migration owner or PostgreSQL superuser.
- Keep LOGIN credentials in the deployment secret manager. Do not commit passwords, DSNs or secret values.

## Create separate LOGIN principals

Run once per environment, replacing role names only; set passwords interactively with psql's \\password command or provision them through the secret manager.

```sql
CREATE ROLE nova_api_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;
CREATE ROLE nova_authn_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;
CREATE ROLE nova_ca_worker_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;
CREATE ROLE nova_rate_limiter_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;
CREATE ROLE nova_rate_limit_maintenance_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;
CREATE ROLE nova_node_sync_login LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS;

GRANT nova_api TO nova_api_login;
GRANT nova_authn TO nova_authn_login;
GRANT nova_ca_worker TO nova_ca_worker_login;
GRANT nova_rate_limiter TO nova_rate_limiter_login;
GRANT nova_rate_limit_maintenance TO nova_rate_limit_maintenance_login;
GRANT nova_node_sync TO nova_node_sync_login;
```

Assign each credential to exactly one service. Do not grant one login principal multiple runtime groups. Do not grant runtime principals membership in migration, owner, backup or administrative roles.

## Verification query

Run as a database administrator after provisioning:

```sql
SELECT
  member.rolname AS login_role,
  granted.rolname AS runtime_group,
  member.rolcanlogin,
  member.rolsuper,
  member.rolcreatedb,
  member.rolcreaterole,
  member.rolbypassrls,
  pg_has_role(member.oid, granted.oid, 'USAGE') AS inherits_runtime_privileges
FROM pg_auth_members membership
JOIN pg_roles member ON member.oid = membership.member
JOIN pg_roles granted ON granted.oid = membership.roleid
WHERE granted.rolname IN ('nova_api', 'nova_authn', 'nova_ca_worker', 'nova_rate_limiter', 'nova_rate_limit_maintenance', 'nova_node_sync')
ORDER BY login_role, runtime_group;
```

Expected: each login maps to exactly one runtime group; every login has all privileged attributes false; inherited runtime privileges are true. Separately verify both function-owner guards are NOLOGIN/NOSUPERUSER/NOBYPASSRLS and have no LOGIN members:

```sql
SELECT rolname, rolcanlogin, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname IN ('nova_device_lifecycle_guard', 'nova_node_sync_guard');

SELECT r.rolname AS guard_role, count(*) AS member_count
FROM pg_roles r
LEFT JOIN pg_auth_members m ON m.roleid = r.oid
WHERE r.rolname IN ('nova_device_lifecycle_guard', 'nova_node_sync_guard')
GROUP BY r.rolname;
```

Both guards must have `rolcanlogin`, `rolsuper` and `rolbypassrls` false, and each `member_count` must be zero.

## Connection pool separation

Use separate DSNs and connection pools:
- HTTP/API Store -> nova_api_login
- OIDC resolver -> nova_authn_login
- CA issuance worker -> nova_ca_worker_login
- PostgreSQL rate limiter -> nova_rate_limiter_login
- Expired-bucket cleanup -> nova_rate_limit_maintenance_login
- Node revocation sync service -> nova_node_sync_login

Do not share a pool across roles. Tenant Store and limiter operations set transaction-local nova.organization_id and nova.user_id values from a verified Principal. The CA worker intentionally has cross-tenant outbox visibility. The AuthN role can only execute the constrained active-identity resolver. The maintenance role can only see/delete expired rate-limit buckets. The lifecycle guard and node-sync guard are NOLOGIN SECURITY DEFINER function owners and must never receive LOGIN principals; nova_api receives EXECUTE on the constrained revocation function but no direct credential-status UPDATE grants. The node sync role is read-only for events and can advance cursors only through guarded database functions.

## Rollout gate

Do not switch production services until the restricted-role integration suite passes in the target environment, login-role memberships are audited, connection pools are separate, and database logs confirm application queries are not running as the migration owner.

## Rate-limit cleanup worker

Build and run the standalone worker from the Go module directory:

```sh
go build -o nova-rate-limit-cleaner ./cmd/rate-limit-cleaner
./nova-rate-limit-cleaner
```

Required secret:
- NOVA_RATE_LIMIT_MAINTENANCE_DATABASE_URL: DSN for the dedicated maintenance LOGIN principal, which must inherit only nova_rate_limit_maintenance.

Optional settings:
- NOVA_RATE_LIMIT_CLEANUP_BATCH_SIZE: default 500, range 1-10000.
- NOVA_RATE_LIMIT_CLEANUP_MAX_BATCHES: default 20, range 1-100.
- NOVA_RATE_LIMIT_CLEANUP_INTERVAL: default 5m, range 1s-24h.

The worker verifies at startup that its effective database role inherits nova_rate_limit_maintenance and is neither SUPERUSER nor BYPASSRLS. It emits JSON logs with per-run deleted_buckets counts. SIGTERM/SIGINT triggers graceful shutdown. A database error terminates the process with a non-zero exit so the supervisor can restart it.

Deploy one replica per database initially. Keep the maintenance DSN separate from API and rate-limiter DSNs. Do not set the maintenance login as table owner or grant it any other runtime group.
