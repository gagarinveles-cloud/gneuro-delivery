# Admin Panel v1 — source audit and RPC alignment

Date: 2026-12-16  
Scope: extracted deployment bundle from `gneuro-admin-v1-deploy.zip`, reviewed against the test Supabase project `qwommrrrgtxfkduzhwde`.

## Findings

### 1. UI read paths contradicted the database access model

The browser client directly selected from `nodes`, `commands`, `agent_messages`, and `audit_log`. The test database deliberately grants no direct SELECT on `nodes`, `commands`, or `agent_messages` to `authenticated`; their policies/functions expect guarded RPC access. The UI therefore failed to populate node lists, command history and telemetry selectors. Some overview errors were silently converted into empty arrays, which could be mistaken for real zero counts.

Existing guarded RPCs were available:
- `get_nodes()`: requires viewer role; hides `agent_user_id` from non-owners.
- `get_recent_commands(p_node DEFAULT NULL, p_limit DEFAULT 50)`: requires viewer role and caps the result size.
- `get_node_status(p_node)`: requires viewer role.
- `get_audit_events(p_since,p_limit)`: requires admin role.

### 2. Confirmation prompt omitted command arguments

The server-side `get_command_confirmation` returns the exact `args` and checks role, catalog enablement, expiry and recent MFA. The UI confirmation prompt previously showed only command, node, policy and a fingerprint prefix. This did not let the operator verify the actual service/arguments before approval.

### 3. UI role/MFA flow was unnecessarily broad

The UI started TOTP enrollment for users with no factor, including viewers, even though database policy requires recent MFA for privileged operations, not ordinary viewer access. The UI now resolves the current role before deciding whether to require TOTP enrollment/challenge. Server-side MFA checks remain authoritative.

### 4. Agent identity display was ambiguous

`sender_id` is set server-side from `auth.uid()`, but `sender_label` is client-controlled. The UI now labels it as a display-only, unverified value and shows the authenticated sender UUID prefix.

### 5. TOTP QR rendering

Raw SVG returned for the TOTP QR was previously inserted into the DOM with `innerHTML`. It is now loaded as an image data URL instead of being parsed as inline markup.

## Changes in this branch

- Extracted the admin deployment bundle into `source/gneuro-admin-v1/` so source is reviewable and testable.
- Replaced direct reads of protected node/command/message/audit tables with the existing role-checked RPCs; overview no longer fabricates a message count from a denied query.
- Added admin UI gates for command submission and log retrieval. These are UX controls only; database authorization remains the security boundary.
- Filtered disabled commands and disabled nodes from selectors and added pre-submit checks.
- Added the exact command arguments to the confirmation prompt.
- Restricted forced TOTP enrollment/challenge UI to admin/owner roles.
- Rendered TOTP SVG through an image element.
- Made agent sender identity presentation explicit.
- Added seven static security contract tests and CI checks for JavaScript syntax.

## CI verification

Workflow run: https://github.com/gagarinveles-cloud/gneuro-delivery/actions/runs/49870699578

- Node Agent unit tests: 44 passed.
- Admin Panel security contract tests: 7 passed.
- JavaScript syntax check: passed.
- Python compile check: passed.
- Shell syntax check: passed.
- Node Agent installer dry-run/rollback regression: passed.

## Remaining acceptance gates

- Browser end-to-end testing against real test-project JWTs for viewer/admin/owner.
- Live confirmation workflow with AAL2 and fingerprint mismatch/expiry negative tests.
- Browser session expiry/refresh, sign-out and revoked-session behavior.
- Android WebView/Chrome rendering and actual deployment-path test.
- Verify current supported Supabase JS version and update only after compatibility tests.
- Harden deployment installer path/backup collision handling before using it on the tablet.
- The original `gneuro-admin-v1-deploy.zip` remains unchanged; the extracted/modified source is a review candidate, not a deployable replacement archive.

## Safety and roadmap

No tablet deployment, no production Supabase changes, and no service commands executed. Test-project RPC changes remain isolated to `qwommrrrgtxfkduzhwde`.

Roadmap reconciliation: Stage 6 Security has progressed but is not closed; Stage 7 Acceptance Testing remains open. This branch is a DRAFT candidate and must not be merged/deployed until the remaining live integration and Android acceptance gates pass. Claude's broader review items (signed update chain, admin panel end-to-end authorization, Realtime and agent identity boundaries) remain tracked as open work.


## Дополнительная находка: encoded service_role key validation

Исходная проверка искала буквальную строку `service_role` внутри API key. Для обычного legacy Supabase JWT роль находится в base64url payload, поэтому реальный service_role JWT не содержал эту строку в открытом виде и мог пройти проверку Node Agent и UI. Дополнительно selftest ошибочно помечал любой корректный legacy anon JWT как секрет и завершался с ошибкой.

Исправлено в source candidate:
- Node Agent принимает только `sb_publishable_...` либо JWT с декодированным claim `role=anon`; отклоняет `sb_secret_...`, service_role JWT и неизвестные форматы.
- Admin Panel применяет аналогичную проверку до сохранения ключа.
- Selftest больше не трактует валидный anon JWT как утечку секрета.
- Добавлены тесты реального JWT-формата с base64url payload для ролей `anon` и `service_role`.

CI на commit `8a000080d31dbc2dbde66a9516c2d0807c0b5e1f`: 48 Node Agent tests и 8 Admin Panel tests passed; JS syntax, Python compile, shell syntax и оба installer regression tests passed.


### Static HTTP handler hardening

The optional static handler patch was further hardened: HEAD is routed as HEAD without transmitting a response body; security headers include a restrictive CSP (script from self + pinned jsDelivr; API connections only to Supabase project hosts), nosniff, no-referrer and frame denial. Added regression tests for GET/HEAD, POST rejection, encoded path traversal, symlink escape and extension allowlisting. The patch remains a proposal and has not been applied to the live Android server.


## Follow-up hardening (2026-12-16)

- Fixed Supabase API key validation in both clients: inspect decoded JWT role claim; accept only publishable keys or legacy anon JWTs, reject secret/service_role and unknown formats.
- Hardened both installers and Node Agent restore path: dry-run default, symlink checks, unique staging/backup identifiers, rollback-safe directory swaps, and backup validation. Regression tests exercise actual restore.
- Hardened optional static handler with correct HEAD behavior, CSP/security headers and Supabase-only connect-src; tests cover traversal, symlink escape, methods and file extensions. Not applied to the live Android server.
- Added read-only HTTP role matrix harness for real viewer/admin/owner sessions. It is prepared but not executed because live test access JWTs are not available in the workspace; tokens must remain local.

Latest branch head: `e9d134b963b13395fd1d42bd4e970bd77187db51`.
Latest CI: https://github.com/gagarinveles-cloud/gneuro-delivery/actions/runs/49879766590 — 48 Node Agent tests, 14 Admin Panel/static handler tests, syntax/compile/shell checks and both installer regression suites passed.

Remaining: live HTTP role-matrix run, browser E2E, Android/Termux/WebView acceptance, service status integration, handler deadlines, signed update chain, and final Claude/roadmap reconciliation. PR #5 remains DRAFT.
