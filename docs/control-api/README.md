# GP-neuro Go Control API — v0.1 skeleton

This is a non-deployed, Draft implementation skeleton for the planned Go trust boundary.

## Current behavior
- `/healthz`: process health.
- `/readyz`: database reachability.
- `/v1/me`: authenticated principal summary.
- Supabase Auth JWT verification via the project's asymmetric JWKS endpoint; only ES256 and RS256 are accepted. Legacy HS256 is intentionally rejected rather than trusting a shared signing secret.
- JWT issuer, audience, expiration, Postgres role claim, subject UUID and session_id are validated. Human session ID is passed to the private resolver so it can check the corresponding Auth session and reject stale/deleted sessions.
- Machine bearer credentials use `gpn_` + 32 random bytes encoded base64url; only SHA-256 token hash is passed to the identity resolver.
- Human and machine principals are resolved through narrow private DB functions. Those functions do not exist yet, so auth fails closed until the target schema migration adds them.
- Database startup checks exact runtime role `gpneuro_api_login`, requires membership in `gpneuro_api`, rejects superuser/BYPASSRLS and service_role/postgres membership, and rejects Auth/Storage schema access.
- Transaction helper uses `set_config(..., true)` so tenant/principal/project/request context is transaction-local.

## Required environment
- `HTTP_ADDR` (default 127.0.0.1:8088)
- `DATABASE_URL` (private DB connection string; must connect as gpneuro_api_login; require TLS)
- `EXPECTED_DB_ROLE=gpneuro_api_login`
- `SUPABASE_JWKS_URL=https://<project-ref>.supabase.co/auth/v1/.well-known/jwks.json`
- `SUPABASE_JWT_ISSUER=https://<project-ref>.supabase.co/auth/v1`

Use the isolated Test project only while developing. Never configure a Production URL or Production credentials in this candidate.

## Not implemented yet
- Target DB schema and resolver functions.
- Project authorization endpoint and task/memory/command APIs.
- Agent credential issuance/rotation endpoints.
- Rate limiting, quotas, observability and deployment.
- Live Supabase Auth, pooler, RLS or Android acceptance.

This skeleton must not be deployed. It is intentionally not wired to legacy public tables and will fail closed until the v1.2 database contract is implemented.
