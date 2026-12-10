# First Owner bootstrap — Production

This is a one-time manual bootstrap because the application deliberately has no public self-service path for granting the first Owner role. The Owner role is not created by signing up.

## Required order

1. In Supabase Auth, create exactly one user with email confirmation handled by the administrator (Auto Confirm). Disable public signups before exposing the panel.
2. Deploy the Admin Panel to a private/restricted URL. Enter the Production project URL and its publishable key. Never use a secret or service_role key.
3. Sign in as that user and complete TOTP enrollment. The panel supports enrollment before a role exists; it will show “нет роли” until bootstrap.
4. Run BOOTSTRAP-FIRST-OWNER.sql once in the Production SQL Editor. The script aborts unless there is exactly one active Auth user, its email is confirmed, a verified TOTP factor exists, no Owner exists, and the user has no pre-existing role.
5. Sign out and sign in again. The session must be AAL2 and the user should resolve to Owner.
6. Only after the candidate database migrations have been reviewed and tested should they be applied in this order:
   - 20261210002410_require_aal2_for_privileged_roles.sql
   - 20261210003000_add_get_nodes_rpc.sql
   - 20261210003100_sample_node_metrics_for_7d.sql

## Safety

- The SQL file is a template for a controlled, one-time operation. It has NOT been executed.
- Do not run it if more than one active Auth user exists; stop and make an explicit user-ID/email-based bootstrap plan instead.
- Do not share passwords, TOTP seeds, recovery codes, or service_role keys in chat.
- The script does not create an Auth user, enroll MFA, enable signups, or modify any node/agent records.
- The candidate migrations above are also unapplied. They must be validated before production rollout.
