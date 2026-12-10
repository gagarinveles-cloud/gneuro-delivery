# Password-only authentication change — review plan

Status: design/review only. No Production SQL, Auth settings, user factors, roles, or sessions have been changed.

Target behavior:
- Email + password is the only interactive login factor.
- Existing TOTP factors are not automatically deleted. They become unused by this application; removal is a separate account-maintenance decision.
- Authorization remains server-side: authenticated user identity, active role, RLS, node-agent identity checks, command allowlists, command fingerprints, confirmation workflow, expiry/leases, and append-only audit log remain enforced.
- No UI-only bypass is acceptable.

## Required coordinated changes

### Browser panel
- Remove the MFA screen and all calls to `auth.mfa.*` / assurance-level gating.
- On successful password sign-in or restored session, load the authenticated user and role.
- Remove AAL/MFA status badges and copy that promises MFA.
- Preserve the existing public-key-only client configuration; never add service_role/secret keys.
- Handle session refresh and logout as before.

### Database
- Remove AAL2 gating from privileged-role resolution so owner/admin sessions authenticated by password (AAL1) can resolve their assigned role.
- Replace `gneuro_private.require_recent_mfa()` semantics with an authenticated-session requirement only, or remove each call after auditing every caller. Never make this helper a general authorization bypass.
- Rewrite `public.confirm_command`: retain auth.uid(), command state/expiry, fingerprint equality, catalog lookup, minimum-role check, owner/admin policy check, transaction locking, confirmation record, event and audit write. Record AAL1/current auth timestamp truthfully; do not write fake MFA metadata.
- Rewrite `public.get_command_confirmation` to retain identity, status, expiry, role and policy checks without recent-MFA requirement.
- Review every function that calls `require_recent_mfa()`, every direct AAL check, RLS predicate, and role helper. Classify each gate as authentication, role authorization, or MFA-only before changing it.
- Keep SECURITY DEFINER functions pinned to an empty search_path, preserve EXECUTE grants, and do not widen anon access.

### First Owner bootstrap
- Replace the one-time bootstrap precondition requiring a verified TOTP factor with confirmed email + exactly-one-active-user + no existing Owner + no existing role.
- Keep the bootstrap manual and one-time. Do not create a self-service Owner escalation path.

## Mandatory pre-production tests
1. Password-only AAL1 owner: role resolves; allowed reads work.
2. Password-only AAL1 admin: admin reads/operations work; owner-only operations fail.
3. Viewer: viewer reads work; admin/owner operations fail.
4. Unauthenticated/anon: no app RPC or protected data access.
5. Wrong user, expired role, disabled node, invalid agent identity: still denied.
6. Command confirmation: correct fingerprint + required role succeeds; wrong fingerprint, wrong role, expired command, replay, and unauthorized command fail.
7. Audit rows are written for successful and failed sensitive actions as designed; audit log remains append-only.
8. No service_role/secret key in static bundle or browser storage.
9. Existing TOTP factors are neither silently deleted nor required for login.
10. Run Supabase security advisors and inspect grants/policies after migration.

## Rollout
- Implement in a dedicated branch and review SQL definitions against the live Production schema.
- Validate on the separate test Supabase project first, including owner/admin/viewer sessions.
- Only after test acceptance, take a Production backup/export and obtain explicit confirmation for the Production migration and Auth configuration change.
- Deploy the matching static panel only after the database migration is ready. Do not deploy a password-only frontend against an MFA-enforcing database.

## Known risk
Removing TOTP materially increases account-takeover risk. A compromised password can grant the account's assigned privileges. Keep strong unique passwords, disable public signups, protect password-reset email, and retain least-privilege roles and full audit trails.
