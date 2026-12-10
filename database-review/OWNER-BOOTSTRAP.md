# First Owner bootstrap — Production (password-only)

This is a one-time manual bootstrap. The Owner role is not created by signing up and there is no public self-service path for granting the first Owner role.

## Required order

1. Disable public Auth signups before exposing the panel.
2. Create exactly one Auth user with email confirmation handled by the administrator (Auto Confirm).
3. Deploy the password-only Admin Panel to a private/restricted URL. Enter the Production project URL and publishable key. Never use a secret or service_role key.
4. Sign in with that user's email and password. Until bootstrap, the panel will show "нет роли".
5. After reviewing and applying the password-only database migration, run BOOTSTRAP-FIRST-OWNER-PASSWORD-ONLY.sql once in the Production SQL Editor. It aborts unless exactly one active Auth user exists, the email is confirmed, no Owner exists, and the user has no pre-existing role.
6. Sign out and sign in again. The user should resolve to Owner at AAL1.
7. Apply the remaining required, reviewed feature migrations (get_nodes and 7-day metrics) only after confirming their base schema and order.

## Security and safety

- Password-only authentication is an intentional reduction in account security. A stolen password can grant the account's assigned privileges.
- Use a unique strong password, disable public signups, protect the email account and password-reset channel, and retain least-privilege roles and audit logging.
- TOTP factors already enrolled in Supabase are not automatically deleted. This application does not challenge or require them. Removing existing factors is a separate, optional account-maintenance action.
- Do not share passwords, recovery codes, publishable-key/secret-key confusion, or service_role keys in chat.
- The bootstrap script does not create an Auth user, enable signups, or modify node/agent records.
- The bootstrap script is manual and one-time. Do not run it if more than one active Auth user exists; stop and make an explicit user-ID/email-based bootstrap plan instead.
