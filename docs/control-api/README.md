# GP-neuro Go Control API — v0.1 skeleton

This is a non-deployed, Draft implementation skeleton for the planned Go trust boundary.

## Current behavior
- `/healthz`: process health.
- `/readyz`: database reachability.
- `/v1/me`: authenticated principal summary.
- Supabase Auth JWT verification via the project's asymmetric JWKS endpoint; only ES256 and RS256 are accepted. Legacy HS256 is intentionally rejected rather than trusting a shared signing secret.
- JWT issuer, audience, expiration, Postgres role claim, subject UUID and session_id are validated. Human session ID is checked against `auth.sessions` through a private resolver; signed-out/deleted sessions are rejected for protected API requests.
- Machine bearer credentials use `gpn_` + 32 random bytes encoded base64url; only SHA-256 token hash is passed to the identity resolver.
- Machine credential resolver returns credential kind and explicit scopes. API rejects empty scopes or a credential kind that does not match its principal type (agent/node/service).
- Human and machine principals are resolved through narrow private DB functions. These functions are now present in the Test identity foundation migration.
- Database startup checks exact runtime role `gpneuro_api_login`, requires membership in `gpneuro_api`, rejects superuser/BYPASSRLS and service_role/postgres membership, and rejects Auth/Storage schema access.
- Transaction helper uses `set_config(..., true)` so tenant/principal/project/request context and validated machine scopes are transaction-local. Scopes are JSON-encoded from the resolver result; request payloads cannot choose them.

## Required environment
- `HTTP_ADDR` (default 127.0.0.1:8088)
- `DATABASE_URL` (private DB connection string; must connect as gpneuro_api_login; require TLS)
- `EXPECTED_DB_ROLE=gpneuro_api_login`
- `SUPABASE_JWKS_URL=https://<project-ref>.supabase.co/auth/v1/.well-known/jwks.json`
- `SUPABASE_JWT_ISSUER=https://<project-ref>.supabase.co/auth/v1`

Use the isolated Test project only while developing. Never configure a Production URL or Production credentials in this candidate.

## Not implemented yet
- Secure login-password provisioning for `gpneuro_api_login`.
- Project authorization endpoint and task/memory/command APIs.
- Agent credential issuance/rotation endpoints.
- Rate limiting, quotas, observability and deployment.
- Live Supabase Auth, pooler, RLS or Android acceptance.

This skeleton must not be deployed. It is intentionally not wired to legacy public tables and will fail closed until the runtime login credential is provisioned and live acceptance passes.
