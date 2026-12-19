# Browser Auth E2E — Admin Panel v1

## Scope and status

This checklist defines the live-browser acceptance required before promoting Admin Panel v1.
The automated `test_browser_auth_contract.py` checks source-level auth invariants only. It is
**not** a substitute for live Supabase/browser E2E.

Target project for any live acceptance: isolated test project
`qwommrrrgtxfkduzhwde` (`https://qwommrrrgtxfkduzhwde.supabase.co`).
Never run this checklist against production without explicit authorization.
Do not place credentials, access tokens, publishable keys, or recovery codes in test logs
or repository files.

## Execution readiness — checked 2026-12-17

The test identity prerequisites are now present, but live acceptance remains blocked:

- The isolated test project currently has three Auth users with confirmed email addresses and role assignments: one each for `viewer`, `admin`, and `owner`. This was verified by a read-only database query on 2026-12-17. Passwords were not retrieved or tested.
- No confirmed URL for a deployed Admin Panel connected to the isolated test project is recorded.
- The Admin Panel source in this repository is a review candidate, not a deployed build.
- The static handler patch is not integrated into the live Android server.
- A prior node report recorded the API server bound to `127.0.0.1:8000`; that loopback address is not a remotely reachable browser URL, and its current status has not been re-verified.
- Prior handoff records the intended static directory as `~/gneuro/server/static/admin-v1` and proxy file as `~/gneuro/server/admin_proxy.py`. The current files and deployment state have not been inspected directly because no SSH/ADB/Termux access is available to this automation session.

Do not substitute an unrelated application/server URL. Do not expose a public port, change the existing bind address, create a tunnel, or point the candidate at production as a workaround. The next technical step is to verify the existing tablet deployment and static handler locally, preserving rollback; only then can a safe test URL/access method be selected.

The three existing test identities should be used for role acceptance. Credentials must be entered only into the live browser session; never commit them, paste passwords or JWTs into chat, or include them in logs.

Until a reachable test panel and live browser session exist, mark live browser and Android WebView checks **BLOCKED / NOT RUN**, not passed.

## Tablet deployment inspection — 2026-12-17 (fresh Termux output)

The user supplied read-only diagnostics from the Teclast M50:

- `GET http://127.0.0.1:8000/health` returned healthy for `gneuro-android-node`.
- `GET /admin-v1/` returned HTTP 200 and HTML. The static directory exists at `~/gneuro/server/static/admin-v1`.
- The live `main.py` imports `static_handler_patch`, calls `static_handler_patch.monkeypatch(GNeuroHandler, .../static/admin-v1)`, and binds `HTTPServer` to `127.0.0.1:8000`. Thus a static-handler module is wired into the live API entry point; this supersedes the earlier assumption that no handler was integrated.
- `HEAD /admin-v1/` returned HTTP 501. The actual tablet copy of `static_handler_patch.py` has not yet been inspected, so its implementation cannot be assumed to match the reviewed repository candidate (which implements GET and HEAD).
- The live tablet `app.js` is approximately 52 KB and contains the production Supabase URL `ngqrbtmlqjoffnvgstcq`. This is not safe for test acceptance.
- The reviewed repository candidate `source/gneuro-admin-v1/static/admin-v1/app.js` is approximately 37.5 KB and defaults the setup URL to the isolated test project `qwommrrrgtxfkduzhwde`; its source does not contain the production project URL. The live tablet bundle therefore differs from the current reviewed candidate.
- `~/gneuro/server/admin_proxy.py` exists and defines a separate loopback HTTP server on port 8765 protected by the `GNEURO_GATE` path prefix. Its process state was not established: Android's `ps -A -o PID,ARGS` invocation failed due unsupported format syntax, and the socket listing was blocked by Android permissions.
- Historical handoff records a temporary Cloudflare Quick Tunnel at `https://diary-serial-crown-phil.trycloudflare.com`, launched in tmux session `gneuro-cloudflared` and targeting `http://127.0.0.1:8000` (not port 8765). The URL was temporary and may have expired; no current reachability has been verified. No protected `GNEURO_GATE` value/path is available in the recorded history.
- The Firecrawl hosted browser inspection was not run because the connected account had no credits. No browser login or external reachability test is claimed.

### Immediate safety decision

Do not authenticate through the currently installed tablet bundle while it points to production. Do not expose a new tunnel, change bind addresses, or alter production. The next local check must compare the tablet's actual handler and Git worktree with the reviewed candidate, then perform a backup-preserving static asset replacement with the test-project candidate only after confirming the local source and rollback path. The current `main.py` already serves `/admin-v1/`; do not reinstall or modify its handler merely to make GET work.

## Live-browser acceptance

1. Open the Admin Panel in a clean browser profile; verify the project setup screen appears.
2. Enter the isolated test project URL and its public publishable/anon key; verify the setup accepts it and never asks for service-role credentials.
3. Enter a deliberately incorrect password; verify sign-in is rejected, the login screen remains visible, and no privileged view/data is rendered.
4. Sign in as a valid viewer; verify the authenticated email and viewer role render. Confirm admin-only screens are denied/hidden and protected RPCs return authorization denial.
5. Sign out; verify Supabase sign-out succeeds and the app returns to login. Reload and verify no authenticated application screen appears.
6. Sign in as admin; verify role badge, admin audit access, and denial of owner-only operations. Do not execute commands or change node state during auth acceptance.
7. Sign out, then sign in as owner; verify owner role and owner-only controls are displayed. Do not register/disable nodes or submit commands.
8. Reload while signed in; verify session restoration, user identity retrieval, and role refresh occur without re-entering the password.
9. In browser DevTools, inspect Network and Storage: requests target only the configured test Supabase project; no service_role/secret key, password, or token is printed to console; auth session is stored only by Supabase client in browser storage.
10. Repeat on Android tablet WebView/browser after desktop acceptance; note browser version, URL, test role, observed result, and sanitized error only.

## Pass criteria

- Password-only email auth works; no MFA/TOTP/AAL2 challenge or enrollment appears.
- Invalid credentials do not enter the app.
- A session is restored only when Supabase returns a valid session and user.
- Role is fetched from `get_my_role`; UI role gates are not treated as server-side authorization.
- Sign-out returns to login and clears app-held session/role state.
- Viewer/admin/owner privileges remain enforced by server RPC/RLS, not only UI controls.
- No production project, node, command queue, or live service is modified.

## Current limitation

The repository has contract-level automated checks and a separate read-only HTTP role matrix.
Live browser acceptance still requires a reachable test panel and an authenticated browser session.
The current automation environment has not authenticated to Supabase in a real browser.
