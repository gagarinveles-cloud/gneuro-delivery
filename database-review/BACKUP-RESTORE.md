# GP-neuro Production Supabase backup and restore runbook

## Purpose

The repository includes `.github/workflows/supabase-encrypted-backup.yml`.
It creates a logical PostgreSQL dump weekly (Sunday 03:15 UTC) or on manual
workflow dispatch, encrypts the archive with GPG AES-256, and uploads only the
encrypted archive plus SHA-256 checksum as a private GitHub Actions artifact.

## Required GitHub Actions secrets

In the private repository, open **Settings → Secrets and variables → Actions**
and add:

1. `SUPABASE_DB_URL` — the Production PostgreSQL connection URI from the
   Supabase Dashboard **Connect** dialog. Use the direct connection or the
   session pooler URI supported by the project network. This is a database
   credential, not an API key. Never commit it or paste it into chat.
2. `BACKUP_PASSPHRASE` — a unique randomly generated passphrase of at least
   24 characters. Store it in an independent password manager. Losing it makes
   the encrypted backups unrecoverable.

Do not use the Supabase `service_role` or `sb_secret` key as a database URL.
Use a dedicated database credential with the minimum permissions required for
`supabase db dump`, if the platform permits it.

## Run and verify

1. Add both Actions secrets.
2. Open **Actions → Supabase encrypted logical backup → Run workflow**.
3. Confirm the job succeeds and the artifact contains:
   - `database-backup.tar.gz.gpg`
   - `database-backup.tar.gz.gpg.sha256`
4. Download the artifact and verify the checksum before attempting decryption.
5. Keep the passphrase separate from the artifact.

Artifacts are retained for 30 days by this workflow. This is a short-term
off-site copy, not a long-term archival policy. Download important backups to
an independent encrypted storage location on a regular schedule.

## Restore drill

Never test restoration against Production.

1. Provision an isolated disposable PostgreSQL/Supabase test environment.
2. Verify the encrypted artifact checksum.
3. Decrypt with the stored passphrase and extract the archive.
4. Restore roles, schema, then data using the matching PostgreSQL/Supabase
   tooling. Use the Supabase backup/restore guide for version-specific steps.
5. Verify key table row counts, Auth users, roles, RLS policies, functions,
   triggers, extensions and representative application queries.
6. Record the restore duration and any manual configuration required.

The logical database dump does **not** include Supabase Storage object bytes,
Edge Function secrets, external provider credentials, DNS, or other platform
configuration. Back these up separately if the project starts using them.

## Current status

The workflow is committed but cannot run successfully until the two GitHub
Actions secrets are configured. No database password or backup passphrase was
available to the assistant, and none was requested in chat. No backup or
restore has yet been performed.
