# GP-neuro platform roadmap — aligned baseline

**Status date:** 2026-12-17  
**Purpose:** Keep delivery aligned with the agreed GP-neuro architecture and prevent component hardening from replacing the platform roadmap.

## Product architecture

- **GP-neuro** — company platform/core and shared technical foundation.
- **Galbert** — self-learning neural-network layer.
- **Gravity** — administration panel and controlled operations interface.
- **Supabase** — durable application data, identity, authorization, event journal and Realtime.
- **Android/Termux node** — execution/telemetry node; not the source of truth for company memory or access policy.
- **GitHub** — versioned source, review and delivery history.

The first delivery scope is one company/tenant. Tenant isolation remains explicit in the data model; projects are scoped inside the company tenant. Global Memory is a separate system-level scope.

## Non-negotiable constraints

1. Email/password authentication only. No MFA, TOTP, AAL2 or recent-MFA gates.
2. Never place Supabase service-role/secret credentials in browser, Android client or repository.
3. Enforce authorization in PostgreSQL RLS and protected RPCs; UI role gates are not security boundaries.
4. Keep append-only audit/event history for privileged operations and agent messages.
5. Dangerous commands require explicit confirmation, role authorization, expiry and fingerprint binding.
6. Keep test and production Supabase projects isolated. No production schema, settings, node or deployment changes without explicit approval.
7. Do not mark an item complete without evidence from tests or a live acceptance check. Clearly distinguish implemented, tested and deployed.

## Delivery sequence

### Phase 0 — Baseline and security remediation
**Status: substantially implemented; acceptance incomplete.**

- [x] Inspect Node Agent and Admin Panel source and RPC contracts.
- [x] Remove obsolete MFA/AAL2 requirements from the isolated test project.
- [x] Harden RLS, grants, SECURITY DEFINER search paths and RPC authorization.
- [x] Verify read-only HTTP role matrix for viewer/admin/owner.
- [x] Pass Node Agent/Admin Panel CI run #104.
- [ ] Resolve remaining security-advisor findings by risk classification; do not add broad policies just to silence generic warnings.
- [ ] Enable leaked-password protection before any production rollout.
- [ ] Resolve the isolated OIDC POC before production; do not reuse its mint endpoint, keys or wildcard CORS.

### Phase 1 — Browser and device acceptance
**Status: in progress.**

- [x] Add source-level password-auth contract tests and a live acceptance checklist.
- [x] Fix the test assertion that confused an intentional service-role warning with an embedded credential.
- [x] Pass CI run #105 on the updated PR #6 head.
- [ ] Run real browser acceptance against the isolated test project: invalid login, viewer/admin/owner access, session restore, sign-out, storage/network inspection.
- [ ] Run the same acceptance on the Teclast M50 Android browser/WebView.
- [ ] Verify the Admin Panel static handler on the actual node; current patch is not yet integrated into the live Android server.
- [ ] Record browser/device versions, sanitized evidence and pass/fail results.

### Phase 2 — Node Agent operational reliability
**Status: partially implemented; command surface intentionally restricted.**

- [x] Implement the read-only logs_tail command path and fail-closed allowlist.
- [x] Keep service start/stop/restart and update commands disabled.
- [ ] Enforce configured command timeouts, including cancellation/cleanup semantics.
- [ ] Add trusted service health probes and wire report_service_status() into the agent loop.
- [ ] Improve structured error reporting, retry boundaries, backoff and health state.
- [ ] Test restart/recovery, network loss, expired credentials and malformed RPC responses.
- [ ] Design and verify a signed update chain before enabling update commands.

### Phase 3 — Agent identity and AI Council
**Status: architectural work remains.**

- [ ] Define canonical agent registry and identity binding: human users, service agents, node agents and external LLM agents are distinct principals.
- [ ] Define permission grants per agent, project and operation; no shared owner identity or impersonation.
- [ ] Complete gpneuro-council communication contract: message, task, result, status, handoff, reply/correlation IDs, sender identity and idempotency.
- [ ] Establish orchestrator ownership, delegation, retries, failure handling and audit trail.
- [ ] Connect supported agents (including Claude/ChatGPT/Teamly where authorized) through explicit credentials and least-privilege access.
- [ ] Verify that displayed sender labels are not treated as proof of identity.

### Phase 4 — Memory, journal and Realtime
**Status: foundation exists; system behavior incomplete.**

- [x] Establish project journal foundation and record delivery decisions.
- [ ] Finalize layered memory: general → detailed → maximally detailed, with source, scope, timestamp and provenance.
- [ ] Persist prompts, policies, project context and agent working state server-side.
- [ ] Apply tenant/project scoping consistently to every memory, event, task and message.
- [ ] Finalize Global Memory as a separate system scope with explicit access rules.
- [ ] Define retention, versioning, correction and conflict-resolution rules.
- [ ] Enable and test Realtime subscriptions for journal, council messages, tasks, node status and command lifecycle.
- [ ] Verify reconnect, missed-event recovery and ordering/idempotency.

### Phase 5 — Gravity administration and controlled operations
**Status: initial panel exists; not production-ready.**

- [ ] Complete role-aware views and management of users, agents, nodes and projects.
- [ ] Make every privileged operation traceable in append-only audit history.
- [ ] Add safe command lifecycle UI: request → approval → execution → result.
- [ ] Add observability for node health, service health, telemetry and agent activity.
- [ ] Verify backup/restore and operational recovery procedures.
- [ ] Complete security and usability acceptance before production authorization.

### Phase 6 — Galbert and platform integration
**Status: not started as an integrated production capability.**

- [ ] Define Galbert service boundaries, model/runtime interface and resource budgets.
- [ ] Define learning-data provenance, feedback approval and evaluation datasets.
- [ ] Add offline evaluation, regression checks and rollback for model/prompt changes.
- [ ] Integrate Galbert with scoped memory and Council only through authorized APIs.
- [ ] Validate that self-learning cannot alter security policy, roles or privileged operations autonomously.

### Phase 7 — Production readiness and release
**Status: blocked by acceptance and outstanding controls.**

- [ ] Complete all prior phase gates and independent security review.
- [ ] Verify secrets handling, leaked-password protection, backups, monitoring and incident response.
- [ ] Remove or replace test-only OIDC POC.
- [ ] Verify signed updates and rollback.
- [ ] Review PRs and merge only after required checks pass.
- [ ] Obtain explicit user approval for each production schema/configuration/deployment action.
- [ ] Deploy in a controlled window and verify health/rollback.

## Current blockers and next action

1. PR #6 CI #105 is green after correcting the test's false assumption about the UI's intentional warning text.
2. Live browser and Android WebView acceptance still require a real isolated test-account session; no live auth acceptance is claimed.
3. Node Agent operational gaps and AI Council/Memory/Realtime work remain open.
4. Production remains untouched and unauthorized.

**Next execution order:** complete isolated browser acceptance → Android/WebView acceptance → Node Agent reliability → Council identity/protocol → Memory/Realtime → Gravity completion → Galbert integration → production readiness.
