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
