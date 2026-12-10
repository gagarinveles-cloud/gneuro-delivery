# GP-neuro Server Admin Panel v1.1

Static browser panel for the GP-neuro Android/Termux node administration MVP.

## Included functionality

- Supabase Auth email + password sign-in only (no TOTP challenge or enrollment in this panel).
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
- The panel does not create Auth users or assign the first Owner role.
- The package does not change the existing API, tmux session, Termux:Boot launcher, firewall, VPN or network exposure.
- Static files alone do not make a local-only API reachable from the Internet. Remote access must be provided by a separately reviewed HTTPS reverse proxy or other approved access layer.

## Database prerequisites

Production currently has migrations 000–022. Candidate migrations are in ../database-review and have NOT been applied to Production:
1. 20261210003000_add_get_nodes_rpc.sql — required because authenticated has no direct SELECT privilege on public.nodes.
2. 20261210003100_sample_node_metrics_for_7d.sql — required for a real seven-day chart rather than the previous 1,440-row/24-hour truncation.
3. 20261210010000_password_only_auth.sql — removes AAL2/recent-MFA gates while retaining authentication, role checks, RLS, command fingerprints/expiry, and audit.

The numeric migration versions require applying feature migrations 030/031 before password-only migration 10000. Test all three against the exact target schema before Production. The UI will not fully work against the current Production schema until get_nodes() is installed.

## First Owner bootstrap

There is no public self-service first-Owner RPC by design. Follow ../database-review/OWNER-BOOTSTRAP.md:
- disable public Auth registration;
- create exactly one confirmed Auth user;
- sign in using email + password;
- after applying the password-only database migration, run ../database-review/BOOTSTRAP-FIRST-OWNER-PASSWORD-ONLY.sql once in the Production SQL Editor;
- sign out and back in.

The password-only bootstrap script is guarded and has NOT been executed. Existing TOTP factors are not deleted automatically.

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
- This is not a browser E2E test or an authenticated node round-trip.
