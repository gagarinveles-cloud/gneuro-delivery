# G-NEURO Admin Panel v1 — review candidate

This source tree was extracted from the delivered deployment archive and modified for review. It is **not deployed** and is not yet a replacement ZIP.

## Contents
- `static/admin-v1/` — browser UI.
- `install.sh` — static asset installer; dry-run by default, `--apply` required to write.
- `probe_server.py` — read-only local endpoint probe.
- `static_handler_patch.py` — optional stdlib static-file handler patch; not automatically applied.
- `tests/` — UI contract and static-handler security regression tests.

## Safety
- UI accepts only Supabase publishable keys or legacy JWT keys with decoded `role=anon`.
- Never use `service_role` or `sb_secret_...` in the browser.
- All privileged actions must be authorised by database RPCs; UI role gates are not the security boundary.
- Static handler allows only GET/HEAD, denies path traversal and symlink escape, uses an extension allowlist and emits CSP/security headers.
- The static handler patch must only be integrated after confirming the actual server bind address, request handler and deployment path. Do not patch the live server by assumption.

## Current acceptance status
Static tests and CI are necessary but not sufficient. Live browser/Auth/MFA flows and Android WebView acceptance are still required. Do not merge or deploy this candidate until those gates are passed.
