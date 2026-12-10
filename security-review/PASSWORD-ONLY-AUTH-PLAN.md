# Password-only authentication — implementation and rollout

Status: implementation in dedicated review branch; test migration applied to the separate TEST Supabase project only. Production is unchanged.

## Implemented in branch security/password-only-auth-review-2026-12-10

- Admin Panel now signs in with Supabase email + password and enters the app after validating the user session.
- Removed the TOTP enrollment/challenge screen, MFA event handlers, AAL checks, MFA badge, and misleading MFA copy.
- Retained publishable/anon-key-only client setup; no service_role or secret key was introduced.
- Added migration 20261210010000_password_only_auth.sql:
  - owner/admin role resolution works for authenticated AAL1 sessions;
  - legacy require_recent_mfa() helper now checks authenticated identity only;
  - reviewed RPC call sites retain their own role checks;
  - confirm_command retains identity, row lock, command state/expiry, fingerprint, enabled catalog entry, minimum role, owner/admin confirmation policy, short execution lease, event and audit records;
  - confirmation records store the actual JWT assurance level and auth_time, not fabricated MFA metadata;
  - get_command_confirmation retains authentication, state/expiry and role checks.
- Added BOOTSTRAP-FIRST-OWNER-PASSWORD-ONLY.sql: still manual and guarded by exactly-one-active-user, confirmed email, no existing Owner and no existing role; no TOTP precondition.
- Updated Admin Panel and bootstrap documentation.
- Updated static contract tests to assert the password-only behavior.

## Test project validation

Applied migration 20261210010000_password_only_auth to TEST project qwommrrrgtxfkduzhwde only.

Observed:
- Test schema contains the expected function signatures and confirmation columns.
- With a simulated authenticated JWT for the existing TEST Owner and aal='aal1', auth.uid() resolved and gneuro_private.current_role() returned owner.
- A password-only AAL1 call to owner_set_role passed the role and authentication gates and reached the function's expected input validation error (invalid_role_assignment). No data was changed by this test.
- No RLS policy expression in public referenced AAL.
- Post-migration scan found no AAL2 check in the reviewed functions; remaining references to require_recent_mfa() call the helper whose new body only verifies auth.uid().
- Supabase Security Advisor reports the existing four default-deny RLS tables and 29 authenticated SECURITY DEFINER RPC warnings; these are pre-existing categories and require their own review. The advisor does not constitute a penetration test.

Not yet verified:
- Full authenticated browser E2E with an actual password-only login.
- All admin/viewer negative permission tests using separate real sessions.
- Full command round-trip through a live node agent.
- SQL rollback on TEST.
- CI workflow for this branch.

## Required before Production

1. Run GitHub Actions and fix all test failures.
2. Run the full role matrix on TEST with separate owner/admin/viewer accounts and AAL1 sessions.
3. Exercise command confirmation against controlled TEST command fixtures; verify wrong fingerprint, wrong role, expiry, replay and disabled catalog entry are denied.
4. Verify unauthenticated/anon access remains denied and agent identity paths remain separate.
5. Apply feature migrations 030/031 and password-only migration 10000 in correct order on a clean test schema, if those features are required.
6. Review Supabase Auth project-level MFA enforcement settings. This branch removes application-level TOTP requirements; do not assume project-level settings changed.
7. Only after tests pass, export/backup Production schema and data and prepare a reviewed rollback plan.
8. Apply the Production migration and deploy the matching static panel as a coordinated rollout. Do not deploy the password-only frontend against the old MFA-enforcing Production schema.

## Security consequence

This intentionally removes TOTP as an authentication requirement. A compromised password can grant the account's assigned privileges. Retain strong unique passwords, disable public signups, protect email/password-reset access, keep role separation and audit logs, and avoid exposing the panel directly to the public Internet.
