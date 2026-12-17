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

### MFA scope

The initial role resolver made every Admin/Owner role check depend on an AAL2 JWT. That unnecessarily blocked ordinary read-only operations such as `get_nodes` and `get_recent_commands`. In the isolated test project only, `gneuro_private.current_role()` now resolves the active database role based on the authenticated user and role expiry, without requiring MFA.

MFA remains enforced explicitly by `gneuro_private.require_recent_mfa()` on critical operations, including role changes, access-agent changes, node registration/disablement, release approval, and command confirmation. This keeps read-only role checks simple without removing the second-factor gate from privileged actions. The matrix does not verify MFA or write paths.

When investigating direct-table failures, check `has_column_privilege` / `information_schema.column_privileges` in addition to `has_table_privilege`. The HTTP matrix remains strict: empty HTTP 200 responses do not count as denial.

## What the matrix verifies

- Each token resolves to its expected role through `get_my_role`.
- All three roles can call the viewer-readable `get_nodes` and `get_recent_commands` RPCs.
- Direct SELECT on `nodes`, `commands`, and `agent_messages` is denied.
- Viewer is denied `get_audit_events`; Admin is allowed.
- Viewer and Admin are denied `get_access_agents`; Owner is allowed.
- Authorization denial must be HTTP 401 or 403. HTTP 400/404 fail the test because they can indicate malformed or missing API objects.

The script is read-only. It does not test command execution, MFA elevation, or write paths. A complete pass is required before this blocker can be marked closed.
