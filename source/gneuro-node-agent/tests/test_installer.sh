#!/usr/bin/env bash
set -euo pipefail
set -x
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME/.config/gneuro-agent" "$HOME/.local/share/gneuro-agent/gneuro"
printf '{"supabase_url":"https://example.supabase.co"}\n' > "$HOME/.config/gneuro-agent/config.json"
chmod 644 "$HOME/.config/gneuro-agent/config.json"
printf 'old-version\n' > "$HOME/.local/share/gneuro-agent/old.txt"\nprintf '# old agent\n' > "$HOME/.local/share/gneuro-agent/agent.py"

# Dry-run must not mutate permissions or create state changes.
bash "$ROOT/install.sh" > "$TMP/dry-run.log"
test "$(stat -c '%a' "$HOME/.config/gneuro-agent/config.json")" = "644"
test -f "$HOME/.local/share/gneuro-agent/old.txt"
test ! -e "$HOME/.local/state/gneuro-agent"

# Apply creates a unique backup and replaces the old installation atomically.
bash "$ROOT/install.sh" --apply > "$TMP/apply.log"
test "$(stat -c '%a' "$HOME/.config/gneuro-agent/config.json")" = "600"
test -x "$HOME/.local/share/gneuro-agent/run.sh"
test "$(stat -c '%a' "$HOME/.local/state/gneuro-agent")" = "700"
test ! -e "$HOME/.local/share/gneuro-agent/old.txt"
BACKUP="$(find "$HOME/.local/share/gneuro-agent-backups" -mindepth 1 -maxdepth 1 -type d -name 'agent-*' | head -n 1)"
test -n "$BACKUP"
test -f "$BACKUP/old.txt"
BACKUP_ID="${BACKUP##*/agent-}"

# Restore must bring back previous contents without deleting the backup.
printf 'new-version\n' > "$HOME/.local/share/gneuro-agent/new.txt"
bash "$ROOT/uninstall.sh" --apply --restore "$BACKUP_ID" > "$TMP/restore.log"
test -f "$HOME/.local/share/gneuro-agent/old.txt"
test ! -e "$HOME/.local/share/gneuro-agent/new.txt"
test -f "$BACKUP/old.txt"

# Rollback identifiers reject traversal and symlink backup targets.
if bash "$ROOT/uninstall.sh" --restore '../outside' > /dev/null 2>&1; then
  echo "unsafe rollback stamp was accepted" >&2
  exit 1
fi
STAMP="20261216T173000Z"
mkdir -p "$HOME/.local/share/gneuro-agent-backups" "$TMP/outside"
ln -s "$TMP/outside" "$HOME/.local/share/gneuro-agent-backups/agent-$STAMP"
if bash "$ROOT/uninstall.sh" --restore "$STAMP" > /dev/null 2>&1; then
  echo "symlink backup target was accepted" >&2
  exit 1
fi

# Installer must reject a symlink install target and never touch its destination.
rm -rf "$HOME/.local/share/gneuro-agent"
printf 'outside-safe\n' > "$TMP/outside/keep.txt"
ln -s "$TMP/outside" "$HOME/.local/share/gneuro-agent"
if bash "$ROOT/install.sh" --apply > /dev/null 2>&1; then
  echo "installer accepted symlink install target" >&2
  exit 1
fi
test -f "$TMP/outside/keep.txt"
test -L "$HOME/.local/share/gneuro-agent"

echo "installer regression checks: OK"
