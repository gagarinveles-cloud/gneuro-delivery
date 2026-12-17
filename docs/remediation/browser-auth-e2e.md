# Browser Auth E2E — Admin Panel v1

## Scope and status

This checklist defines the live-browser acceptance required before promoting Admin Panel v1.
The automated `test_browser_auth_contract.py` checks source-level auth invariants only. It is
**not** a substitute for live Supabase/browser E2E.

Target project for any live acceptance: isolated test project
`qwommrrrgtxfkduzhwde` (`https://qwommrrrgtxfkduzhwde.supabase.co`).
Never run this checklist against production without explicit authorization.
Use pre-created test users for viewer, admin, and owner. Do not place credentials,
access tokens, publishable keys, or recovery codes in test logs or repository files.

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
Live browser acceptance still requires a human-operated browser session with isolated test accounts;
the current automation environment has not authenticated to Supabase in a real browser.
