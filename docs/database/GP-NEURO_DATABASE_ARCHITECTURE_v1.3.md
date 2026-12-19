# GP-neuro Database Architecture v1.2

**Status:** Draft architecture and migration contract. Additive core/identity/agents/tasks/memory/models/ops/audit foundations have been applied to Test only. Runtime integration and legacy cutover remain. Production remains read-only.
**Reviewed:** 2026-12-19.
**Test project:** qwommrrrgtxfkduzhwde.
**Production project:** ngqrbtmlqjoffnvgstcq (read-only).

## 1. Test implementation status

- Applied Test migration versions: `20261219125944` identity foundation; `20261219130103` credential scopes; `20261219130313` identity FK indexes/default-deny; `20261219130911` agents/tasks; `20261219131124` task scope enforcement; `20261219131843` memory; `20261219131940` memory FK indexes; `20261219132529` models/budget; `20261219132621` model FK indexes; `20261219133207` ops/command lifecycle; `20261219133528` centralized audit ledger; `20261219134522` identity/credential/Persona management; `20261219134531` node credential scope enforcement; `20261219134955` Go identity resolver contract; `20261219135235` session-bound human resolver enforcement; `20261219140033` principal-derived audit actor type; `20261219140546` transaction-bound audit actor; `20261219140552` knowledge FTS/ACL; `20261219140747` private-collection and retrieval-scope hardening; `20261219140913` knowledge FK indexes.
- Test now has 9 private schemas: `core`, `identity`, `agents`, `tasks`, `memory`, `models`, `ops`, `audit`, `knowledge`: 58 tables total, all with RLS enabled and FORCE RLS; 68 explicit policies.
- Test data: 1 company tenant, 3 human principals, 3 Auth account mappings, 3 role bindings and 3 legacy source mappings. No projects, agents, node principals, machine credentials, knowledge documents or commands were seeded. All synthetic acceptance fixtures were rolled back.
- Memory schema: 6 tables for curated items, immutable versions, grants, raw events, reviews and context snapshots. ACL is checked in the database before memory/version rows or snapshot references are exposed. Confidential/restricted memory requires explicit grants except the item creator or private-scope owner. System-scope memory requires explicit grants for other principals. No embeddings or pgvector installed.
- Knowledge schema: 10 tables for collections, sources/source versions, documents/immutable versions/chunks, explicit document grants, idempotent ingestion jobs and retrieval runs/hits. Russian, English and simple-language PostgreSQL FTS uses stored `tsvector` and GIN indexing. Search applies document ACL before returning chunk content, records query hashes (not raw queries), result ranks and citation provenance. Private collections are creator/admin-only; confidential and restricted documents require explicit grants under the defined sensitivity rules. Runtime has SELECT-only table access; writes occur through narrow SECURITY DEFINER functions. No embeddings or pgvector installed.
- Knowledge write scope is capability-gated: tenant-wide `knowledge:write` does not grant writes into private collections. Project-scoped retrieval records the project in provenance. Source/document versions, chunks and retrieval ledgers are immutable; ingestion and retrieval tests passed with rollback-only fixtures.
- Knowledge Go API contract is implemented in Draft PR #9: authenticated search, collection creation, document ingestion, document grant and grant revocation. No runtime database login credential is provisioned, so live API/database integration has not yet been accepted.
- Models schema: 10 tables for providers/catalog/profiles, deterministic routing, budget policies/accounts/reservations, model calls and usage ledger. Catalog is intentionally empty pending verified provider/model IDs and prices. Budget policy seeded at **USD 15 monthly hard limit / USD 5 protected reserve / USD 10 spendable**.
- Budget reservations are transactionally serialized, idempotent and expiry-swept. Settlement records actual cost; a reservation/cap overrun freezes further calls until owner review. Routing and usage ledgers are append-only.
- Ops schema: 12 tables for nodes, live telemetry, metrics, service allowlists/status, command catalog/queue/confirmations/events, releases, offline outbox receipts and sync cursors. Only `logs_tail` is seeded/enabled; there are no registered nodes, no service allowlist entries and no commands. Mutating commands remain unavailable.
- New `ops.confirm_command` rejects self-approval, binds approval to a fingerprint and catalog version, and enforces admin/owner approver policy. Node execution requires a node principal, claim token, lease and monotonic fencing token. Disabling a node or changing a command catalog version cancels queued commands and interrupts running commands. Offline outbox receipts are idempotent; sync cursors cannot move backwards.
- Audit schema: one append-only `audit.audit_events` ledger. Triggers capture task, memory, model call, routing, command event and command confirmation sources without copying prompts or raw command payloads. Runtime has SELECT only; writes use narrow functions/triggers. UPDATE/DELETE blockers are installed; runtime has no TRUNCATE privilege. Audit ledger is currently empty because all acceptance fixtures were rolled back.
- Legacy public tables remain intact (16 tables); existing `user_roles` rows remain unchanged and are checksum-mapped to new role bindings. No legacy public caller was cut over. The legacy `public.confirm_command` still has a self-confirmation gap; do not enable mutating commands through the legacy path.
- Runtime roles `gpneuro_api` and `gpneuro_api_login` exist in Test. Both remain NOLOGIN; no password was provisioned and no application connection can use them yet.
- Identity management APIs now create machine principals; issue/revoke scoped bearer credentials; resolve hashed machine credentials; link confirmed human Auth accounts; resolve human principals only through a live Auth session; grant/revoke human roles with last-owner protection; and grant/revoke capability allow/deny rules. The sessionless human resolver is not executable by the API runtime.
- Machine bearer format is `gpn_` + 43 base64url characters (32 random bytes). Only SHA-256 token hashes are stored. Go hashes bearer tokens in memory and passes bytea to the private DB resolver. Agent/service credentials are accepted only while their Agent Instance is active; node credentials are accepted only while the registered node is enabled.
- Persona lifecycle APIs create a Persona, immutable draft versions, owner approval, and separate Agent Instances pinned to an approved version. Local and Cloud remain separate principals and credentials. Paused/revoked instances fail credential resolution; revocation also revokes credentials and principal.
- Node RPCs require explicit credential scopes: `ops:command:execute` for claim/heartbeat/finish; `ops:node:telemetry` for telemetry/service status; `ops:node:outbox` for receipts/cursors. Node identity alone is insufficient.
- Go API private resolver contract is implemented in Test. Human resolution verifies the Supabase Auth session row, session expiry, active user and mapped human principal. Agent resolution accepts a SHA-256 hash and returns principal type/status, credential kind and scopes. Supabase Test and Production public JWKS endpoints were inspected; both currently advertise ES256 signing keys. Go API config is hard-pinned to Test project ref `qwommrrrgtxfkduzhwde`.
- No machine principals, Agent Instances, nodes, credentials or Auth settings were provisioned by these migrations. All lifecycle tests use rollback-only fixtures.
- Rollback-only acceptance tests passed under `gpneuro_api_login`: identity owner/viewer visibility; assigned-agent task isolation; cross-tenant denial; Persona pin access; task lease fencing; event actor/sequence integrity; conversation membership/sender derivation; task scope denial; memory ACL/grant/revoke/regrant/snapshot filtering; model budget cap/idempotency/expiry/settlement/overrun; command no-self-approval, fingerprint, catalog invalidation, lease/fencing, node disable interruption, telemetry, service allowlist, offline receipt idempotency and cursor monotonicity; audit actor derivation, source triggers, RLS and immutability.
- Go Control API skeleton is in Draft PR #9. Database migrations/tests are in Draft PR #10. Neither PR is merged or deployed. Production remains read-only.

## 2. Product and trust boundaries

- One company tenant initially; projects are subordinate to that tenant. Do not implement SaaS billing/multi-customer complexity until a second real tenant exists.
- Human users authenticate with Supabase Auth email/password. Product authorization is mapped to a separate principal and scoped role bindings.
- Gravity, Android Node Agent, Qwen Local and Qwen Cloud each have separate principals and revocable credentials.
- Persona is shared configuration/versioned behavior, not an identity or security boundary.
- Go API is the only application trust boundary. Browser, Android app, node and LLM clients never receive database owner, postgres, service_role or direct DB credentials.
- Local and Cloud may share approved tasks and memory only through explicit grants. They never share credentials or private state by default.
- Supabase Data API is a legacy compatibility facade during transition. New schemas are private/unexposed.

## 3. Target schemas

| Schema | Purpose |
|---|---|
| core | tenants, projects |
| identity | principals, Auth account mapping, role bindings, credentials, capability grants |
| agents | personas, immutable persona versions, agent instances |
| tasks | tasks, steps, leases/fencing, events, artifacts, conversations, participants, messages |
| memory | raw events, curated items/versions, grants, context snapshots |
| models | provider/model catalog, profiles, budgets, reservations, model calls, usage ledger |
| ops | nodes, telemetry, service allowlist, command catalog, commands, confirmations, events |
| audit | append-only security and operational audit |
| knowledge | ACL-scoped collections, source/document versions, chunks, ingestion, multilingual FTS and retrieval provenance |
| gneuro_private | non-exposed RLS helpers and narrow SECURITY DEFINER functions |

Business CRM remains deferred. The knowledge corpus is implemented with Russian/English full-text search and database-enforced ACL. Embeddings and pgvector remain deferred until a representative Russian/English embedding benchmark is completed; do not install vector before that benchmark.

## 4. Global relational rules

- UUID PKs; timestamptz UTC; explicit CHECK/UNIQUE/FK constraints.
- Tenant-owned tables include tenant_id. Project-owned tables include project_id and composite FK (tenant_id, project_id) -> core.projects(tenant_id,id).
- Principal references use composite tenant FK (tenant_id, principal_id) -> identity.principals(tenant_id,id).
- No polymorphic scope_id without a real FK. Memory scope uses explicit project_id and owner_principal_id with CHECK constraints and separate partial unique indexes.
- Active role uniqueness uses revoked_at IS NULL; never use expires_at > now() in an index predicate.
- Role owner bindings cannot expire. Expiry is evaluated at request time.
- User email uses text + lower(email) unique index; citext is not installed and is unnecessary.
- Idempotency keys are mandatory for command execution and scoped by tenant/resource.
- No caller-supplied actor_id, principal_id, tenant_id, sender_label or role is trusted.

## 5. Core entities and required fields

### core
- tenants(id, tenant_key, display_name, status, is_system, created_at, updated_at); tenant_key unique.
- projects(id, tenant_id, project_key, name, description, status, created_at, updated_at); unique (tenant_id,id), (tenant_id,project_key).

### identity
- principals(id, tenant_id, principal_key, principal_type, display_name, status, created_at, updated_at); principal_type human|agent|service|node; unique tenant/key and tenant/id.
- user_accounts(id, tenant_id, principal_id, auth_user_id, email, created_at); auth_user_id unique FK auth.users; unique tenant/principal; lower(email) unique.
- role_bindings(id, tenant_id, principal_id, project_id nullable, role_key, granted_by_principal_id, granted_at, expires_at, revoked_at); role owner|admin|viewer; project_id NULL = tenant scope; owner expires_at must be NULL; partial unique indexes for tenant and project scope where revoked_at IS NULL.
- credentials(id, tenant_id, principal_id, credential_kind, token_prefix, token_hash bytea, scopes text[], issued_at, expires_at, revoked_at, last_used_at, created_by_principal_id); only hash is stored; raw token shown once.
- capability_grants(id, tenant_id, principal_id, project_id nullable, capability_key, effect allow|deny, conditions jsonb, granted_by_principal_id, expires_at, revoked_at, created_at); deny overrides allow.

### agents
- personas(id, tenant_id, persona_key, name, description, status, created_at); unique tenant/key.
- persona_versions(id, tenant_id, persona_id, version, prompt_ref, config jsonb, checksum, approval_state, approved_by_principal_id, approved_at, created_at); unique persona/version; approved versions immutable.
- agent_instances(id, tenant_id, principal_id unique, project_id nullable, persona_version_id, runtime_kind, model_profile_id nullable, status, created_at, last_seen_at); Local and Cloud have distinct principals and pinned persona versions.

### tasks
- tasks(id, tenant_id, project_id, created_by_principal_id, assigned_principal_id nullable, title, description, status, priority, input jsonb, output jsonb, idempotency_key, due_at, created_at, updated_at); unique idempotency scope tenant/project/creator/key.
- task_steps(id, tenant_id, project_id, task_id, ordinal, step_key, status, assigned_principal_id, input/output jsonb, started_at, finished_at); unique task/ordinal.
- task_leases(task_id PK, tenant_id, project_id, lease_owner_principal_id, fencing_token bigint, lease_expires_at, acquired_at); each new acquisition increments fencing_token.
- task_events(id, tenant_id, project_id, task_id, sequence, actor_principal_id, event_type, payload jsonb, correlation_id, occurred_at); unique task/sequence, append-only.
- task_artifacts(id, tenant_id, project_id, task_id, created_by_principal_id, artifact_type, object_key, content_type, size_bytes, sha256, metadata jsonb, created_at); bytes in private Storage bucket.
- conversations(id, tenant_id, project_id, task_id nullable, conversation_key, created_by_principal_id, status, created_at).
- conversation_members(tenant_id, conversation_id, principal_id, member_role, joined_at, left_at); membership is the message ACL.
- conversation_messages(id, tenant_id, project_id, conversation_id, sender_principal_id, recipient_principal_id nullable, message_type, body, metadata jsonb, reply_to, correlation_id, created_at); append-only.

### memory
- memory_events(id, tenant_id, project_id nullable, actor_principal_id nullable, event_type, source_type, source_id, payload jsonb, occurred_at, recorded_at); append-only.
- memory_items(id, tenant_id, project_id nullable, owner_principal_id nullable, scope_type tenant|project|principal, item_key, sensitivity, confidence, review_state, current_version_id, created_at, updated_at); separate partial unique indexes per scope.
- memory_item_versions(id, tenant_id, memory_item_id, version, content, content_format, source_refs jsonb, created_by_principal_id, created_at); immutable.
- memory_grants(id, tenant_id, memory_item_id, principal_id, permission read|propose|update, granted_by_principal_id, expires_at, revoked_at, created_at); no self-grant.
- context_snapshots(id, tenant_id, project_id nullable, principal_id, task_id nullable, snapshot jsonb, memory_version_refs jsonb, policy_version, created_at); immutable.

### models
- model_catalog(id, provider_key, model_key, capabilities jsonb, context_window, input_price_per_million, output_price_per_million, enabled, updated_at); unique provider/model.
- model_profiles(id, tenant_id, profile_key, model_catalog_id, parameters jsonb, max_output_tokens, enabled); unique tenant/profile.
- budget_accounts(id, tenant_id, period_start, period_end, currency, standard_limit, reserve_limit, standard_reserved, standard_spent, reserve_reserved, reserve_spent, created_at, updated_at); standard default USD 10/month, reserve USD 5/month.
- budget_reservations(id, tenant_id, budget_account_id, task_id nullable, principal_id, bucket standard|reserve, amount, status, approved_by_principal_id, expires_at, created_at); reserve requires distinct owner approval.
- model_calls(id, tenant_id, project_id nullable, task_id nullable, principal_id, provider_key, model_key, routing_policy_version, input_tokens, output_tokens, estimated_cost, actual_cost, latency_ms, outcome, correlation_id, created_at).
- usage_ledger(id, tenant_id, reservation_id, model_call_id, bucket, amount, currency, recorded_at); append-only; unique model_call_id.

### ops
- nodes(id, tenant_id, project_id nullable, principal_id unique, node_key, name, platform, status, enabled, last_seen_at, created_at, updated_at); node principal is distinct from human user.
- command_catalog(command_key, version, description, risk_level, min_role, confirmation_policy, max_runtime_seconds, argument_schema jsonb, enabled, updated_at); composite PK command_key/version.
- commands(id, tenant_id, project_id nullable, node_id, task_id nullable, command_key, catalog_version, args jsonb, fingerprint bytea, idempotency_key, requested_by_principal_id, approved_by_principal_id, status, claim_token_hash, fencing_token, lease_expires_at, max_runtime_at, attempt, result jsonb, error_code, created_at, started_at, finished_at); requester and approver differ for confirm-required commands.
- command_confirmations(id, tenant_id, command_id unique, confirmed_by_principal_id, fingerprint, catalog_version, confirmation_method, confirmed_at, expires_at).
- command_events(id, tenant_id, command_id, node_id, sequence, actor_principal_id, event_type, payload jsonb, occurred_at); append-only.
- node_live(node_id PK, tenant_id, observed_at, received_at, health_state, metrics jsonb).
- node_metrics(id, tenant_id, node_id, sampled_at, received_at, metrics jsonb).
- node_services(id, tenant_id, node_id, service_key, status, pid, reported_at, received_at); unique node/service.
- node_service_allowlist(tenant_id, node_id, service_key, enabled, created_by_principal_id, created_at); PK node/service.

### audit
- audit_events(id, tenant_id, project_id nullable, actor_principal_id nullable, actor_type, action, resource_type, resource_id, outcome, correlation_id, task_id nullable, model_call_id nullable, metadata jsonb, occurred_at); append-only, no secrets.

## 6. RLS and database access

- Runtime role is a dedicated backend DB login with NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS, NOINHERIT. Password is provisioned out-of-band and never committed.
- Runtime is not owner and not a member of service_role. No browser/tablet/LLM receives the credential.
- Go API validates Supabase JWT or agent token, resolves principal/tenant/project from server records, then starts a DB transaction and sets transaction-local app.tenant_id, app.principal_id, app.project_id and app.request_id. Never trust these from request JSON; never use session-level settings with pooled connections.
- Missing/invalid context returns deny. RLS enabled and FORCE RLS on every tenant-owned table.
- Private helper functions live in gneuro_private with fixed empty search_path, explicit qualified names, narrow EXECUTE grants, strict argument validation. Any SECURITY DEFINER helper is owned by a controlled non-runtime owner and explicitly checks tenant/principal.
- RLS is defense-in-depth; Go API applies same authorization before business operations.
- No direct table grants to anon/authenticated on target schemas. Keep new schemas unexposed from Data API.
- Every UPDATE policy needs USING and WITH CHECK. No role-only broad policies.
- Runtime role on append-only ledgers gets INSERT/SELECT only, no UPDATE/DELETE/TRUNCATE/REFERENCES/TRIGGER.

### RLS policy principles
- Owner: all permitted tenant/project operations; cannot remove last owner.
- Admin: assigned project management; no owner grant unless delegated.
- Viewer: read-only permitted project scope.
- Gravity: only explicitly granted orchestration capabilities.
- Android Node: own node telemetry/status and own command lifecycle only.
- Qwen Local/Cloud: only assigned tasks and explicit memory/conversation grants.
- Agent capabilities are separate from Persona and from human roles.
- Conversation visibility requires active membership.
- Memory retrieval filters ACL before model exposure.
- Node A cannot report telemetry or finish commands for Node B.
- Requester cannot self-confirm; two-person approval is enforced for risk class requiring it.

## 7. Budget and routing

- Standard monthly spend cap USD 10. Separate USD 5 owner-controlled reserve; total ceiling USD 15 unless owner explicitly changes it.
- Reserve reservation requires owner approval and distinct approver.
- Reserve and standard usage are separately tracked in append-only usage_ledger.
- Budget reservation occurs atomically before provider call. If no reservation, no call.
- Initial routing deterministic; record provider/model/profile/prompt version, principal, task, input/output tokens, estimated/actual cost, latency and outcome.

## 8. Current Test/Production baseline

- Both PostgreSQL 17.12.0.002, eu-west-1, active healthy.
- Test public base tables: 16; Production: 16. Test-only gpneuro_oidc_probe and Production-only project_journal.
- Test now has private `core` and `identity` schemas from the identity foundation migration; Production has neither target schema.
- Test user_roles 3 rows, agent_messages 6, audit_log 9; Production user_roles 1, agent_messages 1, audit_log 0, project_journal 4.
- Both command catalogs have 5 rows but different checksums/configuration. Both commands tables are empty.
- Test command catalog enables only logs_tail; service_start/service_stop/service_restart/update_and_restart_api are disabled. Keep disabled.
- Test has active OIDC POC Edge Function verify_jwt=false, wildcard CORS and secret-gated token mint. Do not promote.
- Test gpneuro_api_poc is NOLOGIN, NOINHERIT, NOBYPASSRLS, no role memberships, and has privileges only on gpneuro_poc.tenant_probe. It is not a live runtime role and has no access to actual application tables.
- Separate target roles `gpneuro_api` and `gpneuro_api_login` now exist in Test as NOLOGIN roles; the login role inherits the API group. It has no password and cannot accept connections yet.
- Test identity foundation backfilled 3 Auth users, 3 role bindings and 3 source mappings. No credentials or projects were seeded. The two applied migration versions are `20261219125944` and `20261219130103`.
- Test RLS assertions passed under the actual `gpneuro_api_login` role via temporary membership inside a rolled-back test transaction: owner visibility, viewer self-only identity, cross-tenant denial, project ownership, credential table denial and session resolver. Synthetic test rows and temporary membership were rolled back.
- Test citext is not installed; use text + lower(email).
- Test gneuro_private schema USAGE is granted to authenticated for two RLS helpers only; no anon execute. Keep helpers narrow.
- Supabase-managed supabase_admin default ACLs in public are broad. Application migrations must be owned/run by hardened postgres role with its explicit restrictive default privileges; do not create application objects as supabase_admin.

## 9. Legacy preservation snapshot

Test:
- user_roles 3; agent_messages 6; audit_log 9; command_catalog 5.
- nodes, node_live, metrics, services, allowlist, commands, confirmations, command_events, releases, access_agents, role_requests all 0.

Production:
- user_roles 1; agent_messages 1; project_journal 4; command_catalog 5.
- same listed operational tables empty.

Checksums and exact repeatable query are saved in Supabase Test notebook:
https://supabase.com/dashboard/project/qwommrrrgtxfkduzhwde/explorer/notebook/659dcabd-e5ca-4a94-afbd-5fd0e348b614

## 10. Migration gates

1. Finalize executable SQL and dependency order.
2. Validate SQL on disposable PostgreSQL 17 or isolated Supabase branch. Supabase branch can incur cost; obtain cost confirmation first.
3. Provision real backend login role securely and prove no BYPASSRLS, no service_role membership, no Auth/Storage access.
4. Apply to Test only; preserve legacy public schema.
5. Backfill Auth user mappings, roles, agent messages, audit events, node/command telemetry. Production journal four entries must be preserved separately.
6. Verify counts, FK orphans, canonical checksums, IDs and provenance.
7. Implement Go API repository and test real transaction-pooler behavior.
8. Run negative tests for cross-tenant/project, Local/Cloud memory, unassigned tasks, leases/fencing, outbox idempotency, node isolation, revoked credentials, no self-approval, budget cap, audit immutability and secret exposure.
9. Live browser + Android WebView acceptance must be performed with a Test-only bundle. Current tablet bundle was previously verified as Production-targeted; do not use it.
10. Keep Production read-only until separate approved migration and rollback plan.

## 11. Explicitly deferred

- pgvector, embeddings and RAG until benchmark and ACL design.
- CRM/business tables until core platform is stable.
- Teams and external customer tenants until a second tenant exists.
- Start/stop/restart/deploy command execution until independent approval, cancellation, timeout, fencing, signed update and tablet acceptance pass.

## 12. Safety

This PR is documentation only. No schema, auth, credentials, policies, Edge Functions, APKs or Production data are changed. Do not merge automatically.
