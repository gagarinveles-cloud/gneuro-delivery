#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME"

# Bundle scan must reject Supabase secret keys; dry-run must not create deployment directories.
grep -q 'sb_secret_' "$ROOT/install.sh"
bash "$ROOT/install.sh" >"$TMP/dry.log"
test ! -e "$HOME/gneuro/server/static/admin-v1"

# Apply over an existing directory must preserve a unique backup and install files.
mkdir -p "$HOME/gneuro/server/static/admin-v1"
printf 'old-version\n' >"$HOME/gneuro/server/static/admin-v1/old.txt"
bash "$ROOT/install.sh" --apply >"$TMP/apply.log"
test -f "$HOME/gneuro/server/static/admin-v1/index.html"
test ! -e "$HOME/gneuro/server/static/admin-v1/old.txt"
BACKUP="$(find "$HOME/gneuro/server/static/.backups" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
test -n "$BACKUP"
test -f "$BACKUP/old.txt"

# Refuse a symlink target; do not write outside the deployment root.
rm -rf "$HOME/gneuro"
mkdir -p "$HOME/gneuro/server/static" "$TMP/outside"
ln -s "$TMP/outside" "$HOME/gneuro/server/static/admin-v1"
if bash "$ROOT/install.sh" --apply >"$TMP/symlink.log" 2>&1; then
  echo "installer accepted symlink target" >&2
  exit 1
fi
test -L "$HOME/gneuro/server/static/admin-v1"
test -z "$(find "$TMP/outside" -mindepth 1 -print -quit)"

echo "admin installer regression checks: OK"
