# Live HTTP role-matrix test

This is a read-only acceptance harness for the isolated test Supabase project. It does not create users, write rows, or print JWTs.

Run from a trusted local shell after securely obtaining current access tokens for the three test users. Do not paste tokens into chat, GitHub issues, shell history, or source files.

Required environment variables:
- SUPABASE_URL
- SUPABASE_PUBLISHABLE_KEY
- JWT_VIEWER
- JWT_ADMIN
- JWT_OWNER

Example (values are placeholders; use a private shell and do not commit them):

```bash
export SUPABASE_URL='https://<test-project-ref>.supabase.co'
export SUPABASE_PUBLISHABLE_KEY='<publishable-key>'
read -rsp 'Viewer access token: ' JWT_VIEWER; echo; export JWT_VIEWER
read -rsp 'Admin access token: ' JWT_ADMIN; echo; export JWT_ADMIN
read -rsp 'Owner access token: ' JWT_OWNER; echo; export JWT_OWNER
python3 source/gneuro-admin-v1/tests/http_role_matrix.py
unset JWT_VIEWER JWT_ADMIN JWT_OWNER SUPABASE_PUBLISHABLE_KEY
```

The script is hard-pinned to the isolated test project `qwommrrrgtxfkduzhwde.supabase.co`; production and other Supabase project URLs are rejected. It verifies get_my_role, viewer-readable node/command RPCs, denial of direct SELECT on restricted tables, viewer denial/admin access to audit RPC, and owner-only access-agent RPC. Authorization denials must be HTTP 401 or 403. HTTP 400/404 are deliberately rejected: those can indicate a missing or unexposed table/RPC and must not be mistaken for successful authorization enforcement.

The script does not test command execution, MFA elevation, or write paths. It is read-only.

Only use tokens from the test project qwommrrrgtxfkduzhwde. Do not use production tokens.
