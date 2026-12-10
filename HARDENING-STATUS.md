# GP-neuro hardening status

**Branch:** `hardening/node-agent-v1.1-2026-12-10`  
**Repository:** `gagarinveles-cloud/gneuro-delivery`  
**Latest CI-tested source commit:** `3e184f12400e83ff25596453805a2fb9f3a9c279`  
**As of:** 2026-12-10  
**Deployment status:** NOT DEPLOYED. Tablet, production Supabase, and `main` were not modified.

## CI verification

GitHub Actions run **48529137770** completed successfully on commit `1bc9e14f3c548a170e6e1a9aa16c12e075b59d5d`.

- Python 3.13 compileall: passed.
- Node Agent unit tests: **40 passed, 0 failed**.
- Admin Panel JavaScript syntax check (Node 22): passed.
- Admin Panel probe Python syntax checks: passed.
- Deployment ZIP built and uploaded by CI; downloaded and independently verified: **22 ZIP entries, CRC-32 PASS, no corrupt entries**.
- Deployment ZIP SHA-256: `e04671c6cb075b9bc2527fe2bbd7232144c3cdec5150091d3224dffc520809ee` (27,229 bytes).
- Archive contains 19 files plus directory entries; README, SECURITY, installer, example config and unit tests are present. Secret-pattern hits are confined to synthetic redaction test fixtures and documentation; no real credential was found.

Workflow run: https://github.com/gagarinveles-cloud/gneuro-delivery/actions/runs/48528349301

The workflow has now been extended to build and upload a clean Node Agent deployment archive as a GitHub Actions artifact. The artifact from the new run must be downloaded and CRC-checked before distribution. The original corrupt archive remains unsuitable for deployment.

## Source archive verification

| Archive | SHA-256 | Result |
|---|---|---|
| `gneuro-node-agent-v1.zip` | `d4f2c6f2ddefeb12285d5a65bd8e07bb61d38a3cf11aa1ff88e529f8c6f82c32` | 21 of 22 entries readable; `gneuro-node-agent/README.md` fails CRC-32 |
| `gneuro-admin-v1-deploy.zip` | `ecea968ec000bf9dee13dc931c32bb6bcc873a33a964dfdcf7378e21b8e42116` | All 9 entries pass CRC-32 |

Node Agent source was extracted from all readable archive entries. The corrupted top-level Node Agent README was excluded. Admin Panel source was extracted from all six files in the archive.

## Extracted source layout

- `node-agent/`: 19 files, including Python modules, installer, security notes and tests.
- `admin-panel/`: 6 files, including static HTML/JS/CSS, installer and probes.
- Original ZIP files are retained unchanged for provenance; do not deploy the original Node Agent ZIP.

## Changes committed to this branch

### Node Agent

- Config accepts only a Supabase `sb_publishable_` key or a legacy JWT whose decoded claim is exactly `role=anon`. Secret keys and service-role JWTs are rejected.
- Config loader rejects symlink config files and any config mode granting group/other access; mode 0600 is required.
- Installer sets the config directory to 0700 and config file to 0600 when creating it.
- Supabase `sb_secret_` values are redacted.
- Poll interval default changed to 3 seconds.
- Historical metrics RPC wrapper added using the `report_metrics(p_payload jsonb)` contract. Metrics snapshots are sent no more often than once per 60 seconds; expected database rate-limit response is treated as a deferred snapshot, not a node heartbeat failure. Node-live telemetry remains in the regular heartbeat.
- Log tail output capped at 48 KiB, below the database's 64 KiB JSON result limit.
- Raw exception tracebacks removed from agent logs; only sanitized exception class is logged.
- `once` returns nonzero if heartbeat or command polling fails.
- Removed unused device-side TOTP elevation helper and removed TOTP secret from the example config. MFA belongs in the owner/admin panel, not the tablet agent.
- Installer adds a separate Termux:Boot launcher named `start-gneuro-agent`; it leaves any existing file with that name untouched and does not edit the existing API boot script.

### Admin Panel

- Setup accepts only a Supabase publishable key or a legacy anon JWT; service-role and secret keys are rejected.
- TOTP QR SVG is rendered as an encoded image data URL instead of injecting raw SVG markup into the DOM.
- Dangerous-command confirmation dialog displays command arguments as well as target, policy and fingerprint.

## Database contracts and deliberately deferred features

The checked-in migration defines:
- `report_node_telemetry(p_payload jsonb)`
- `report_metrics(p_payload jsonb)`, accepting only CPU, memory, disk, battery, temperature and charging fields, with a 50-second rate limit
- `report_service_status(p_services jsonb)`

The Node Agent calls the first two. Service inventory/status reporting is **deferred from this deployment candidate** until local service discovery and its explicit allowlist are implemented and tested. Do not enable service lifecycle commands.

The current command allowlist is read-only `logs_tail`; lifecycle/deployment commands remain disabled. A command lease heartbeat is not required for this restricted command set, but must be implemented before enabling any command that can run longer than the 60-second lease.

## Remaining blockers before tablet deployment

1. Download the artifact from the latest successful workflow run, verify ZIP CRC and inspect its contents.
2. Review and test Admin Panel RPC calls against the exact deployed migration/version. Static checks are not a live integration test.
3. Owner MFA bootstrap and node registration remain prerequisites. No Auth user, role, access-agent or node was created by this hardening work.
4. Perform a final installer dry-run and rollback review before any tablet change.

## Safety boundary

No changes were made to `main`, production Supabase schema/RLS, tablet Termux files, the running API, its tmux session, existing boot launcher, or device configuration. No secrets were added to the repository.


## Supabase and Admin Panel contract review (2026-12-10)

Read-only inspection of the live Production project `ngqrbtmlqjoffnvgstcq` confirmed migrations `000–022` are applied. The Test project `qwommrrrgtxfkduzhwde` is behind at migrations `001–020`; it must not be treated as schema-equivalent to Production. No SQL, migration, Auth, role, or node changes were made.

Verified function signatures and implementation contracts against PostgreSQL catalog definitions:
- Agent: `claim_next_command(p_node uuid)`, `finish_command(p_command_id uuid, p_claim_token uuid, p_status text, p_result jsonb, p_error_code text)`, `report_node_telemetry(p_payload jsonb)`, `report_metrics(p_payload jsonb)`, `report_service_status(p_services jsonb)`.
- Panel: `get_my_role()`, `owner_register_node(p_agent_user_id uuid,p_name text)`, `owner_set_node_enabled(p_node uuid,p_enabled boolean)`, `submit_command(p_node uuid,p_command text,p_args jsonb,p_idempotency_key uuid DEFAULT NULL)`, `cancel_command(p_command_id uuid)`, `get_command_confirmation(p_command_id uuid)`, `confirm_command(p_command_id uuid,p_expected_fingerprint text)`, `get_command_status(p_command_id uuid)`, `get_command_output(p_command_id uuid)`, `get_node_status(p_node uuid)`, `revoke_role(p_user uuid)`, `get_access_agents()`, `decide_role_request(p_id uuid,p_approve boolean)`, `get_audit_events(p_since timestamptz DEFAULT ...,p_limit integer DEFAULT 200)`, `get_agent_messages(p_thread_key text,p_after timestamptz DEFAULT NULL,p_limit integer DEFAULT 100)`, and `post_agent_message(...,p_reply_to DEFAULT NULL,p_metadata DEFAULT '{}')`.
- All listed application RPCs have execute revoked from `anon`; authenticated execution is granted. The private maintenance RPC `purge_old_metrics` is not executable by authenticated.
- `get_command_confirmation` returns the `args`, `node_id`, `fingerprint` and `confirmation_policy` fields consumed by the UI.
- `get_command_output` is intentionally admin-only; command and log views now enforce admin role client-side as well as relying on DB authorization.
- Production `command_catalog` has only `logs_tail` enabled. All service lifecycle and deployment commands are disabled.
- `services(node_id,name)` has the unique constraint required by `report_service_status` upsert.

## Admin Panel fixes after contract review

- Command and log pages now call `needRole('admin')` before rendering privileged controls.
- Disabled catalog commands remain visible for transparency but are disabled in the selector, preventing a misleading submit attempt.
- Log polling window increased from 50 seconds to 70 seconds, exceeding the current 60-second `logs_tail` maximum runtime.

GitHub Actions run **48530198936** passed on commit `e273cbbc0f9539ecba78c57a5c37668276add5a0`, including Node Agent compile/unit tests, Bash syntax checks, Admin Panel JS syntax, Python probe syntax, and artifact creation.

## Latest deployment artifact

- Workflow run: https://github.com/gagarinveles-cloud/gneuro-delivery/actions/runs/48530198936
- Downloaded inner deployment archive: `gneuro-node-agent-v1.1.zip`
- Size: 27,229 bytes; 22 entries; 19 files; CRC-32: PASS.
- SHA-256 of the actual inner ZIP: `55ddd631bd0b307fccc6ef194a2573739be814a23a11c1d8ec058588e84506bd`.
- GitHub Actions artifact wrapper digest: `sha256:51148429025194ad65a9ba7aa3a7bdf349914c092c3309190f8a0cb76a99355c`. The downloaded artifact wrapper contains the inner deployment ZIP; distribute the inner ZIP, not the wrapper.

## Remaining integration/deployment blockers

Production currently has **0 Auth users, 0 user_roles, 0 nodes, and 0 access_agents**. Therefore authenticated end-to-end RPC testing and agent-to-node telemetry/command round-trip cannot be performed without the Owner MFA bootstrap and a separately created confirmed agent identity. Do not create these identities automatically.

The Test project is not current with Production (missing migrations 021 and 022) and already contains one user role; do not use it as a drop-in integration target without a deliberate, separately reviewed synchronization plan.

No deployment has been performed. Tablet and production remain unchanged.


## Additional security review — privileged-role MFA (2026-12-10)

A read-only review of Production RPC definitions, RLS policies and table grants found a policy gap:

- The database helper `gneuro_private.current_role()` returned an active `owner` or `admin` role even when the session JWT was only `aal1`.
- Several privileged read paths rely on that role helper (including audit, command status/output, node telemetry and role-related RLS). Some sensitive mutations separately require recent MFA, but that does not protect every privileged read.
- The Admin Panel also previously opened the application when `getAuthenticatorAssuranceLevel()` returned an error. This was a fail-open UI path.

Changes made on this hardening branch only:

- Admin Panel now fails closed if the MFA assurance check errors or returns missing/unrecognized levels. It does not enter the application and asks the user to reload and retry.
- Added candidate SQL patch `database-review/20261210002410_require_aal2_for_privileged_roles.sql`. It changes the central role helper so `admin` and `owner` are effective only at `aal2`; `viewer` and the separate access-agent path remain unchanged.
- The SQL is a review candidate only. It has NOT been applied to Production or Test. Do not apply until validated with distinct viewer, admin and owner sessions.
- Sensitive operations continue to use the existing recent-MFA check (five-minute window).

Supabase MFA documentation confirms that `aal2` represents an additional verified factor and that the most recent authentication method is the first entry in the JWT `amr` array. The existing recent-MFA parser's use of `amr[0]` is consistent with that documented ordering. Changelog review found no relevant breaking change for this SQL/JWT logic.

Production remained read-only during this review. No Auth users, roles, nodes, agents, migrations, policies or device settings were changed.

**Verification still pending:** run the branch CI after these new commits, then review the resulting UI build and the candidate SQL separately. Static inspection is not a substitute for authenticated integration tests.


## Verification after MFA hardening

- Branch commit tested: `c0a9f5eb6c190e9c16539cac1c0098f2b3fa7d8a`.
- GitHub Actions run **48531511431**: both `node-agent` and `admin-panel` jobs completed successfully.
- Node Agent: compile, **40 unit tests**, installer syntax checks and deployment archive build passed.
- Admin Panel: JavaScript syntax, probe Python syntax and installer syntax checks passed.
- Artifact wrapper ID: `16398054626`; wrapper SHA-256: `238c0d4efb963cb5d79c57202abafbbc230eb9ee6024bb7e784c0d08f0f574f7`.
- Extracted deployment ZIP: 27,229 bytes, 22 entries / 19 files, CRC-32 PASS; SHA-256: `30936c8e03d4fec6e800c61662f28a41342604c1ec00250326f2fc63f3a4440d`.
- The archive contains Node Agent sources only. No tablet installation was performed.
- The candidate database migration remains unapplied and has not been integration-tested against a live authenticated session. Production and Test databases remain unchanged.


## Follow-up RPC/RLS review (2026-12-10)

Additional read-only review of Production SECURITY DEFINER RPCs, private helper functions, table grants and RLS policies:

- All reviewed public SECURITY DEFINER RPCs have `search_path = ''`, except the DDL event-trigger function, which is pinned to `pg_catalog`.
- `anon` has no EXECUTE on reviewed application RPCs. The RLS event-trigger function and private helpers are not executable by anon/authenticated directly, except the narrowly granted role/agent predicates used by policies and RPCs.
- Sensitive table reads (audit log, metrics, live node data, service data, command events, roles, releases) are gated by RLS role predicates or node-agent identity checks. No anon SELECT grants were found on public tables.
- Command lifecycle RPCs `claim_next_command`, `heartbeat_command` and `finish_command` validate the registered node identity; heartbeat/finish also require the active command claim token and lease.
- Telemetry RPCs resolve the node from `auth.uid()`, enforce payload allowlists/size/rate limits, and do not accept a client-supplied node ID.
- Owner role changes, node registration/enablement, access-agent management, release approval and service allowlist changes require the existing recent-MFA guard.
- `cancel_command` allows a user to cancel only their own not-yet-started command; an owner can also cancel others. This is a bounded cancellation path, not an execution path.
- `get_agent_messages` allows owner or separately registered access-agent identities. The access-agent path is intentionally distinct from owner/admin roles and was not changed in this review.

The main confirmed authorization gap remains the central role helper allowing owner/admin role predicates at AAL1. The candidate migration now explicitly schema-qualifies the enum type and has not been applied. This is a static review; live authenticated role/RLS tests are still required before production rollout. No additional high-confidence bypass was established in the paths listed above, but this is not a full penetration test or exhaustive formal audit.

Latest static CI after the candidate SQL qualification:
- GitHub Actions run **48534762095** completed successfully.
- Both `admin-panel` and `node-agent` jobs passed.
- No production database or tablet changes were made.


## Admin Panel direct-read contract correction (2026-12-10)

A live read-only grant/RLS inspection found that the nodes table has a SELECT policy but **no SELECT privilege for authenticated**. The UI's previous direct nodes queries therefore could not work. The commands and agent_messages tables intentionally have neither direct SELECT grants nor policies; their data must be read through scoped RPCs.

Changes on this hardening branch only:
- Admin Panel node inventory lookups now call get_nodes() instead of querying public.nodes directly.
- Added candidate migration database-review/20261210003000_add_get_nodes_rpc.sql. The RPC returns only node inventory fields, requires gneuro_private.has_role('viewer'), pins an empty search path, revokes PUBLIC/anon execution and grants authenticated execution.
- Overview and command history now use get_recent_commands; the overview message count uses get_agent_messages. Removed direct reads of commands and agent_messages.
- Added static Admin Panel contract tests and wired them into CI to prevent regression to direct reads on restricted tables.

**Important:** the new get_nodes() migration is a candidate and has NOT been applied to Production or Test. The updated UI requires that migration before node inventory views can work. No database or tablet changes were made.

CI run 48535932197 exposed a defect in the newly added test matcher (not an application-code failure); the matcher was corrected in commit fd5e731a617096e1f0a54312822a042a4b0e37e1. A fresh CI run is required to validate the correction.


## Realtime and historical telemetry completion (2026-12-10)

Additional Admin Panel functionality added on the hardening branch:
- Supabase Realtime subscriptions now listen to the Production publication's verified tables: node_live, services and command_events. Overview and telemetry views refresh with a short debounce; the channel is removed on logout.
- Telemetry view now offers 1h, 24h and 7d ranges, current CPU/RAM/disk/battery/temperature/connection state, service status and historical CPU/RAM/disk sparklines.
- The setup screen now defaults to the Production project URL rather than the stale Test project URL.
- Added candidate migration database-review/20261210003100_sample_node_metrics_for_7d.sql. It samples evenly across the requested period with a maximum of 1,440 returned points, so a seven-day view is not silently limited to the latest 24 hours.

The Production Realtime publication was read-only inspected and contains command_events, node_live and services. The existing get_node_metrics RPC was inspected; its prior 1,440-row limit would truncate a 7-day window at the agent's 60-second sampling cadence. Both candidate migrations remain unapplied.

Latest CI run **48536516502** completed successfully on commit 98f19c8df68930efa90ac9fb73235fa981d9561f:
- Admin Panel JavaScript syntax check: passed.
- Admin Panel static contract tests: passed.
- Admin Panel probe and installer syntax checks: passed.
- Node Agent compile, 40 unit tests, installer syntax checks and deployment archive build: passed.

This is still static/contract validation. Browser tests against an authenticated session and live node round-trip remain blocked by the required Owner MFA bootstrap and separately provisioned agent identity. Production and tablet remain unchanged.


## Final package and bootstrap preparation (2026-12-10)

Latest GitHub Actions run **48537315316** on commit 3e184f12400e83ff25596453805a2fb9f3a9c279 completed successfully:
- Admin Panel JavaScript syntax, static DB-access contract tests, probe Python syntax, installer shell syntax and deployment ZIP build/upload: passed.
- Node Agent compile, 40 unit tests, installer shell syntax and deployment ZIP build/upload: passed.

Downloaded and independently verified the actual inner deployment archives (not the outer GitHub artifact wrappers):
- Admin Panel: 24,803 bytes, 10 ZIP entries / 7 files, CRC-32 PASS, SHA-256 23852de1516907520312787b0d34492bf23bcdd1207e7611240ad485850a6d71.
- Node Agent: 27,229 bytes, 22 ZIP entries / 19 files, CRC-32 PASS, SHA-256 ef4a5e0b327a81d36e10de8235373ab9072a1de9e2ab9ef56c45704b372347d0.
- Admin Panel archive contains only deployable files and README; CI-only tests are excluded.
- Independent local verification: Node Agent 40/40 tests passed; both installers completed dry-run without modifying the target; Admin Panel JavaScript and Python probe scripts passed syntax checks.

First Owner bootstrap is now prepared but remains manual and unapplied:
- Added database-review/BOOTSTRAP-FIRST-OWNER.sql and database-review/OWNER-BOOTSTRAP.md.
- The script aborts unless exactly one active Auth user exists, the email is confirmed, a verified TOTP factor exists, no Owner exists, and the user has no pre-existing role.
- Production auth schema was read-only inspected to confirm the Auth user and MFA factor columns/enums used by the guard.
- No Auth user, role, access agent or node was created.

Latest read-only Production state remains: auth.users=0, user_roles=0, nodes=0, access_agents=0. Production migrations remain 000–022. Test remains behind at 001–020 and was not changed.

## Security Advisor status

- Supabase security check reports no critical findings.
- The linter still reports 29 warning-level SECURITY DEFINER functions executable by authenticated. These are intentional application RPC entry points with per-function authorization checks, pinned search_path and anon execution revoked; the warning is not suppressed or claimed as resolved.
- Four RLS-enabled tables have no policies and no authenticated/anon SELECT grants: access_agents, agent_messages, command_confirmations and commands. This is intentional default-deny access; the panel uses narrowly scoped RPCs where needed.
- The reviewed code paths did not reveal another high-confidence authorization bypass, but this remains a static review, not a penetration test or exhaustive formal audit.

## Remaining hard blockers

1. Owner must create the first confirmed Supabase Auth user with public registration disabled, then sign in and complete TOTP enrollment. Do not send credentials, TOTP seeds or recovery codes in chat.
2. The three candidate migrations (AAL2 role gate, get_nodes RPC, 7-day metrics sampling) still require controlled authenticated validation before Production application.
3. Admin Panel must be installed on a confirmed static-serving host. Its installer only copies files locally; it does not expose the API to the Internet. Remote access needs a separately reviewed HTTPS access layer.
4. Only after Owner bootstrap, migration validation and a registered dedicated tablet-agent identity can the node be registered and a live agent-to-database round-trip tested.

No changes were made to main, Production/Test database schema, the tablet, the running API, Termux files or network exposure.
