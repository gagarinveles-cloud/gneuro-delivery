# GP-neuro Server Admin Panel v1.1

Static browser panel for the GP-neuro Android/Termux node administration MVP.

## Included functionality

- Supabase Auth email + password sign-in, followed by mandatory TOTP enrollment/challenge for OWNER and ADMIN roles; privileged UI fails closed if MFA cannot be completed.
- Roles: owner, admin, viewer; UI gating is secondary to database authorization.
- Node inventory through the role-checked get_nodes() RPC.
- Command catalog, queue and history through database RPCs.
- Read-only logs_tail request and output display.
- Current node state and historical CPU/RAM/disk charts for 1h, 24h and 7d.
- Supabase Realtime refresh from node_live, services and command_events.
- Role requests, access-agent visibility, append-only audit view and agent message channel.

## Security and operational limits

- Only a Supabase publishable key or legacy anon JWT is accepted. Never put service_role or sb_secret keys in the browser or on the tablet.
- Database RLS and SECURITY DEFINER RPC checks are authoritative; client-side role checks are not a security boundary.
- Current Production command catalog enables only logs_tail. Service lifecycle and deployment commands remain disabled.
- The panel does not create Auth users or assign the first Owner role. OWNER/ADMIN users must complete TOTP enrollment and use a fresh AAL2 session for privileged operations.
- The package does not change the existing API, tmux session, Termux:Boot launcher, firewall, VPN or network exposure.
- Static files alone do not make a local-only API reachable from the Internet. Remote access must be provided by a separately reviewed HTTPS reverse proxy or other approved access layer.

## Database state (checked 2026-12-11)

The Production project has migrations 000–022 and password-only authentication migration 10000. During the authenticated browser audit, three defects were identified and fixed in Production and TEST:

1. `get_nodes()` was missing. The role-checked RPC is now installed.
2. `get_node_metrics()` used a 1,440-row limit that truncated a seven-day view to roughly 24 hours at a one-minute cadence. The function now samples evenly across the requested window, capped at 1,440 points. Its existing default arguments are preserved.
3. `get_access_agents()` returned `auth.users.email` as varchar where its declared table result requires text. The function now explicitly casts the email to text.

The password-only migration also left a table constraint that accepted only `aal2`, while the updated confirmation RPC records the actual assurance level. A follow-up migration now permits both `aal1` and `aal2`; it does not fabricate MFA assurance.

The Admin Panel was reloaded and verified through an authenticated browser session:
- Nodes: RPC loads; no node is registered yet.
- Telemetry: RPC loads; no node is registered yet.
- Roles and access: owner role and access-agent list load without errors.
- Command catalog: all five catalog entries load; only `logs_tail` is enabled.
- Logs: interface loads; requesting logs requires a registered node.

## First Owner bootstrap

There is no public self-service first-Owner RPC by design. Follow ../database-review/OWNER-BOOTSTRAP.md:
- disable public Auth registration;
- create exactly one confirmed Auth user;
- sign in using email + password;
- run ../database-review/BOOTSTRAP-FIRST-OWNER-PASSWORD-ONLY.sql only if the Owner role has not already been bootstrapped.

The production Owner role is already present and was verified in the Admin Panel. Do not rerun the bootstrap script. Existing TOTP factors are not deleted automatically.

## Install on the existing Termux server

From the extracted admin-panel directory:

```bash
bash install.sh
```

This is a dry-run. If the plan is correct:

```bash
bash install.sh --apply
python3 probe_server.py
```

The probe checks /health and /admin-v1/. If /admin-v1/ returns 404, do not apply static_handler_patch.py blindly; inspect the actual server handler and preserve a rollback copy first.

## Build and verification

- GitHub Actions workflow: GP-neuro hardening checks.
- CI checks JavaScript syntax, static database-access contract tests, probe/installer syntax, Node Agent compile and 40 unit tests.
- Browser audit was read-only; no node registration, command submission, role mutation or agent message was performed.
- An authenticated node-agent round-trip remains pending until the separate Android agent identity is confirmed and the node is registered.


## MFA hardening (2026-12-11)

- OWNER and ADMIN users are required by the panel to complete Supabase TOTP enrollment or challenge before privileged views become available.
- The panel verifies the resulting session assurance level is AAL2 and fails closed on errors.
- The database central role predicate returns `owner`/`admin` only for AAL2 sessions. `get_my_role()` exposes only the caller's own role plus `mfa_required` so the UI can start the TOTP flow without granting privileged data access.
- Database `gneuro_private.require_recent_mfa()` now requires AAL2 plus a TOTP `amr` timestamp no older than 5 minutes (and no more than 30 seconds in the future).
- `confirm_command()` enforces the recent-MFA helper for `admin_mfa` and `owner_mfa` confirmation policies.
- The migration was applied to TEST first and then Production. Existing TOTP factor for the Owner was unverified at audit time; it must be completed through the panel before owner/admin mutations or command confirmations can succeed.
- Production command catalog remains read-only: only `logs_tail` is enabled. No node registration, service lifecycle or deployment command was run.
