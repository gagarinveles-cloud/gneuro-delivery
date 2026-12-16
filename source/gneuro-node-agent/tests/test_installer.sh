#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME/.config/gneuro-agent"
printf '{"supabase_url":"https://example.supabase.co"}\n' > "$HOME/.config/gneuro-agent/config.json"
chmod 644 "$HOME/.config/gneuro-agent/config.json"

# Dry-run must not mutate permissions or create install/state directories.
bash "$ROOT/install.sh" > "$TMP/dry-run.log"
test "$(stat -c '%a' "$HOME/.config/gneuro-agent/config.json")" = "644"
test ! -e "$HOME/.local/share/gneuro-agent"
test ! -e "$HOME/.local/state/gneuro-agent"

# Apply may tighten the existing config permissions and install only under the temp HOME.
bash "$ROOT/install.sh" --apply > "$TMP/apply.log"
test "$(stat -c '%a' "$HOME/.config/gneuro-agent/config.json")" = "600"
test -x "$HOME/.local/share/gneuro-agent/run.sh"
test "$(stat -c '%a' "$HOME/.local/state/gneuro-agent")" = "700"

# Rollback identifiers reject traversal and symlink backup targets.
if bash "$ROOT/uninstall.sh" --restore '../outside' > /dev/null 2>&1; then
  echo "unsafe rollback stamp was accepted" >&2
  exit 1
fi
STAMP="20261216T173000Z"
mkdir -p "$HOME/.local/share/gneuro-agent-backups"
mkdir -p "$TMP/outside"
ln -s "$TMP/outside" "$HOME/.local/share/gneuro-agent-backups/agent-$STAMP"
if bash "$ROOT/uninstall.sh" --restore "$STAMP" > /dev/null 2>&1; then
  echo "symlink backup target was accepted" >&2
  exit 1
fi
echo "installer regression checks: OK"
