# Live HTTP role-matrix test

This is a read-only acceptance harness for the isolated test Supabase project. It does not create users, write rows, or print JWTs.

## Run from Termux

From the repository root, update the branch and run:

```bash
git fetch origin
git checkout audit/node-agent-source-v1-20261216
git pull --ff-only
python3 source/gneuro-admin-v1/tests/run_http_role_matrix_local.py
```

The helper is pinned to the isolated test project `qwommrrrgtxfkduzhwde.supabase.co`. It prompts for the publishable/anon API key, then for the email and password of the Viewer, Admin, and Owner test accounts. Password entry is hidden. It obtains short-lived access tokens in memory, passes them to the read-only matrix process, and does not write them to files or print them. The helper rejects secret/service-role keys and accepts only a modern `sb_publishable_...` key or a legacy JWT API key whose decoded role is `anon`.

Use only the three accounts created in the isolated test project:
- Viewer: `gagarinveles@gmail.com`
- Admin: `profi16a@gmail.com`
- Owner: `gagarinveles@yandex.ru`

Do not paste passwords, access tokens, or secret keys into chat, GitHub issues, shell history, or source files. Do not use production credentials.

## Known remediations in the isolated test project

### Column-level SELECT grants

The first live run exposed a PostgreSQL column-level privilege that a table-level privilege check did not detect. The `authenticated` role had no table-level SELECT on `public.nodes`, but did have SELECT on `id`, `name`, `enabled`, `created_at`, and `last_seen_at`. PostgREST therefore accepted direct SELECT and returned an empty array (the table had no rows); this was not an authorization denial.

In the isolated test project only, those five column-level SELECT grants were revoked from `authenticated`. Follow-up checks confirmed both table-level SELECT and SELECT on each of the five columns are false. A temporary SECURITY INVOKER diagnostic RPC used to confirm the effective PostgREST database role was removed after diagnosis. No production project was changed.

### Password-only authentication

The product authentication policy is email + password only. MFA, TOTP enrollment/challenges, AAL2 checks, and recent-MFA gates are not part of the application.

In the isolated test project, all calls to `gneuro_private.require_recent_mfa()` were removed from privileged RPCs and the guard function was dropped. Command confirmation policies were renamed from `admin_mfa` / `owner_mfa` to `admin_confirm` / `owner_confirm`: the user must still explicitly review and confirm a dangerous command, but no second factor is requested. Role checks, ownership checks, RLS, audit logging, command fingerprints, expiry, and allowlists remain active.

This is a deliberate security trade-off: password compromise can now authorize actions allowed to that account's role. Use unique strong passwords, limit Admin accounts, and retain role separation and audit monitoring. No production Supabase project has been changed.

When investigating direct-table failures, check `has_column_privilege` / `information_schema.column_privileges` in addition to `has_table_privilege`. The HTTP matrix remains strict: empty HTTP 200 responses do not count as denial.

## What the matrix verifies

- Each token resolves to its expected role through `get_my_role`.
- All three roles can call the viewer-readable `get_nodes` and `get_recent_commands` RPCs.
- Direct SELECT on `nodes`, `commands`, and `agent_messages` is denied.
- Viewer is denied `get_audit_events`; Admin is allowed.
- Viewer and Admin are denied `get_access_agents`; Owner is allowed.
- Authorization denial must be HTTP 401 or 403. HTTP 400/404 fail the test because they can indicate malformed or missing API objects.

The script is read-only. It does not test command execution or write paths. A complete pass is required before this blocker can be marked closed.


### Audit RPC authorization correction (isolated test project)

The read-only HTTP matrix found that `get_audit_events` returned HTTP 200 with an empty set for Viewer. The previous SQL-language function filtered rows with `WHERE gneuro_private.has_role('admin')`; a non-admin therefore received an empty result rather than an authorization error. In the isolated test project only, the RPC was changed to PL/pgSQL and now checks `auth.uid()` and the minimum `admin` role before querying. Unauthorized calls raise SQLSTATE `42501`, which PostgREST maps to HTTP 403. The successful Admin path retains the 90-day cap and 500-row maximum. The matrix must be rerun to verify the live HTTP behavior; the SQL definition alone is not proof of end-to-end success.


### Standard HTTP status for authorization denials

PostgREST maps PostgreSQL SQLSTATE `42501` (`insufficient_privilege`) to HTTP 403 for authenticated requests and HTTP 401 for unauthenticated requests. A plain PL/pgSQL `RAISE EXCEPTION 'forbidden'` defaults to `P0001`, which PostgREST maps to HTTP 400. This caused the next matrix failure after the audit RPC correction: some role guards raised the default exception code.

In the isolated test project, all public RPC guards using the authorization messages `owner_required`, `admin_required`, `insufficient_role`, `agent_channel_access_required`, `not_authenticated`, and `forbidden` were normalized to `USING ERRCODE = '42501'`. Business/input validation errors retain their own default behavior. This is a batch correction, not a change to the matrix's expected statuses. Production was not modified.


## Follow-up database security audit (isolated test project, 2026-12-17)

The read-only catalog review found and remediated leftover MFA/AAL metadata. Password-only authentication remains the product policy; dangerous-command confirmation is still an explicit application action, with role checks and fingerprint validation.

Applied only to test project `qwommrrrgtxfkduzhwde`:

- Removed the obsolete `mfa_required: false` response field from `get_my_role()`.
- Removed AAL/auth-time reads and writes from `confirm_command()`.
- Removed `aal` and `auth_time` from `command_confirmations`, plus the AAL constraint.
- Removed `confirmation_aal` and `confirmation_auth_time` from `commands`.
- Removed authentication-assurance metadata from command-confirmation audit payloads; command, fingerprint, actor and outcome audit trail remains.
- Revoked direct EXECUTE from `PUBLIC`, `anon`, and `authenticated` on the private agent-message trigger helper. The trigger remains installed.
- Hardened default privileges for objects created by `postgres` in exposed schema `public`: future tables, sequences and functions no longer receive automatic grants to `anon`, `authenticated`, or `service_role`. Existing explicit grants are unchanged. Supabase-managed `supabase_admin` defaults were not modified.

Verification after the changes:

- 16/16 public tables have RLS enabled.
- No MFA/AAL/auth-time/TOTP references remain in application database function definitions or public table columns.
- No public-schema function is executable by `anon`.
- The trigger helper no longer grants EXECUTE to public client roles.
- Existing user-facing SECURITY DEFINER RPCs remain executable by `authenticated`; their bodies contain role, access-agent, node-agent, or per-user node-binding checks. These are deliberate API entry points, not a blanket grant to arbitrary functions. Supabase Advisor still reports 30 generic SECURITY DEFINER warnings because it does not prove the internal authorization logic. Each RPC must remain covered by role/agent-specific tests and code review.
- Four tables (`access_agents`, `agent_messages`, `command_confirmations`, `commands`) intentionally have RLS enabled with no direct policies and no direct `authenticated` SELECT grants; access is mediated through guarded RPCs. Do not add broad policies just to silence the INFO lint.
- Supabase Advisor also reports leaked-password protection disabled. This is separate from MFA and remains an open Auth hardening item; it was not changed during this database-only pass.

The SQL applied is recorded in `mfa-cleanup-and-default-privileges.sql`. This is a test-project remediation record, not authorization to apply it to production. CI run #102 passed on branch head `26f16f8da298ddf12b70f67ab293059f75e969d2` (46 Node Agent tests, 26 Admin Panel/HTTP/static-handler tests, JavaScript syntax, Python compilation, shell syntax and both installer regression suites). Re-run the live HTTP role matrix after pulling the branch because the `get_my_role()` response shape changed.


## Follow-up RPC / Edge Function review (2026-12-17, isolated test project)

Additional live catalog review:

- All 16 public tables have RLS enabled; no table grants SELECT/INSERT/UPDATE/DELETE to `anon`. `authenticated` has SELECT on 11 tables only; direct INSERT/UPDATE/DELETE grants are absent across all 16. Mutations are mediated by RPCs.
- All 37 SECURITY DEFINER functions have empty `search_path` and are owned by `postgres`. No public-schema function grants EXECUTE to `anon`. The 30 public SECURITY DEFINER endpoints exposed to `authenticated` have body-level role/owner/access-agent/node-agent or caller/command binding checks. Five remaining functions are not SECURITY DEFINER; 42 total functions were catalogued across `public` and `gneuro_private`.
- Private helpers `has_role` and `is_node_agent` are EXECUTE-granted to authenticated because RLS policies invoke them. Other private helpers are not directly executable by authenticated/anon. The private schema itself has no USAGE for anon and is not in the exposed API schema list.
- No application function definitions or public table columns contain MFA/AAL/TOTP/auth_time enforcement or metadata.
- Table checks validate telemetry percentages (0–100), battery temperature (-40–120°C), nonnegative uptime, service status/name/PID; RPCs bind incoming metrics/status to the node whose `agent_user_id=auth.uid()`, enforce payload allowlists and rate limits. Service status reports also require the service key to be owner-allowlisted.
- No public views were found in this project schema.
- The four RLS-without-policy tables remain intentionally service/RPC-only; direct client grants are absent. Do not add blanket policies.

### Active isolated OIDC POC Edge Function
The test project has one active function `gpneuro-oidc-poc` (version 24) with `verify_jwt=false`. Its source serves public discovery/JWKS and has a test-only mint endpoint:
- Mint requires a server-side secret of at least 32 characters and constant-time comparison; accepts only company IDs A/B; minted ES256 tokens expire in 120 seconds.
- CORS is wildcard; there is no durable rate limit on mint requests.
- This function and its A/B identities/table are strictly a test POC. Do not reuse the signing key, issuer, wildcard CORS, or mint endpoint in production. Before production, remove the POC endpoint/function or replace it with a real identity provider, origin restrictions, durable rate limiting and key rotation.
- The function was inspected, not disabled; it remains active for the existing isolated tests.

### Open hardening items
- Supabase Auth leaked-password protection remains disabled; separate from MFA, enable through Auth configuration before production.
- Supabase-managed `supabase_admin` default ACLs in `public` still show default grants to client roles. The project's application DDL is currently owned by `postgres`, whose `public` default privileges were tightened. Do not alter Supabase-managed role defaults without confirming platform impact; ensure future app migrations run under the hardened owner and recheck ACLs after migrations.
- Firecrawl connected-app credits were exhausted during the changelog refresh; no current changelog confirmation was available in this pass.
