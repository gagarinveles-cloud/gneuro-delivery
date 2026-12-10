# GP-neuro hardening status

**Branch:** `hardening/node-agent-v1.1-2026-12-10`  
**Repository:** `gagarinveles-cloud/gneuro-delivery`  
**As of:** 2026-12-10  
**Deployment status:** NOT DEPLOYED. Tablet, production Supabase, and `main` were not modified.

## Source archive verification

| Archive | SHA-256 | Result |
|---|---|---|
| `gneuro-node-agent-v1.zip` | `d4f2c6f2ddefeb12285d5a65bd8e07bb61d38a3cf11aa1ff88e529f8c6f82c32` | 21 of 22 entries readable; `gneuro-node-agent/README.md` fails CRC-32 |
| `gneuro-admin-v1-deploy.zip` | `ecea968ec000bf9dee13dc931c32bb6bcc873a33a964dfdcf7378e21b8e42116` | All 9 entries pass CRC-32 |

Node Agent source was extracted from all readable archive entries. The corrupted top-level Node Agent README was intentionally excluded. Admin Panel source was extracted from all six files in the archive.

## Extracted source layout

- `node-agent/`: 19 files, including Python modules, installer, security notes and tests.
- `admin-panel/`: 6 files, including static HTML/JS/CSS, installer and probes.
- Original ZIP files are retained unchanged for provenance; the Node Agent ZIP must not be used for deployment while its README CRC defect remains.

## Changes committed to this branch

### Node Agent

- Config accepts only a Supabase `sb_publishable_` key or a legacy JWT whose decoded claim is exactly `role=anon`. Secret keys and service-role JWTs are rejected.
- Config loader rejects symlink config files and any config mode granting group/other access; mode 0600 is required.
- Installer sets the config directory to 0700 and config file to 0600 when creating it.
- Supabase `sb_secret_` values are redacted.
- Poll interval default changed from 10 to 3 seconds.
- Historical metrics RPC wrapper added using the verified `report_metrics(p_payload jsonb)` contract. Metrics snapshots are sent no more often than once per 60 seconds; the expected database rate-limit response is treated as a deferred snapshot, not a node heartbeat failure. Node-live telemetry remains in the regular heartbeat.
- Log tail output capped at 48 KiB, below the database's 64 KiB JSON result limit.
- Raw exception tracebacks removed from agent logs; only sanitized exception class is logged.
- `once` returns nonzero if heartbeat or command polling fails.
- Removed unused device-side TOTP elevation helper and removed TOTP secret from the example config. MFA belongs in the owner/admin panel, not the tablet agent.
- Installer adds a separate Termux:Boot launcher named `start-gneuro-agent`; it leaves any existing file with that name untouched and does not edit the existing API boot script.

### Admin Panel

- Setup accepts only a Supabase publishable key or a legacy anon JWT; service-role and secret keys are rejected.
- TOTP QR SVG is rendered as an encoded image data URL instead of injecting raw SVG markup into the DOM.
- Dangerous-command confirmation dialog now displays command arguments as well as target, policy and fingerprint.

### CI

A branch-scoped GitHub Actions workflow was added for Python compilation/unit tests, Admin Panel JavaScript syntax, and probe script syntax. No workflow run has yet been returned by GitHub; therefore CI is **not yet verified**.

## Verified database contracts used

The checked-in migration defines:
- `report_node_telemetry(p_payload jsonb)`
- `report_metrics(p_payload jsonb)`, accepting only CPU, memory, disk, battery, temperature and charging fields, with a 50-second rate limit
- `report_service_status(p_services jsonb)`

The Node Agent now calls the first two. Service-status reporting is still not implemented because the local service discovery/status model and its allowlist have not been implemented and verified. Do not enable service lifecycle commands.

## Remaining blockers before tablet deployment

1. Run the full Python unit suite and JavaScript syntax checks successfully on the current branch. A CI workflow exists, but no successful run is confirmed yet.
2. Review and test Admin Panel RPC calls against the exact deployed migration/version. Static code review is not a live integration test.
3. Implement and test service inventory/status reporting against the node's explicit local service allowlist, or document that this is deferred from v1.
4. Implement command lease heartbeat if any future allowlisted command can run longer than the 60-second lease. Current allowlist is read-only `logs_tail`; lifecycle/deployment commands remain disabled.
5. Repair/rebuild the Node Agent ZIP from the verified extracted source before distributing a ZIP package. Do not ship the original archive.
6. Owner MFA bootstrap and node registration remain prerequisites. No Auth user, role, access-agent or node was created by this hardening work.

## Safety boundary

No changes were made to `main`, production Supabase schema/RLS, tablet Termux files, the running API, its tmux session, existing boot launcher, or device configuration. No secrets were added to the repository.
