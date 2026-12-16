#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Termux Node Agent — удаление и откат.
# По умолчанию DRY-RUN.
set -euo pipefail

PREFIX_DIR="${HOME}/.local/share/gneuro-agent"
STATE_DIR="${HOME}/.local/state/gneuro-agent"
BACKUP_ROOT="${HOME}/.local/share/gneuro-agent-backups"
APPLY=0
RESTORE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --restore) RESTORE="$2"; shift 2 ;;
    --help|-h) echo "Использование: $0 [--apply] [--restore STAMP]"; exit 0 ;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }

if [ -n "$RESTORE" ]; then
  if [[ ! "$RESTORE" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
    say "ОШИБКА: неверный формат идентификатора бэкапа" >&2
    exit 2
  fi
  TARGET="${BACKUP_ROOT}/agent-${RESTORE}"
  say "Откат к: ${TARGET}"
  [ ! -L "$TARGET" ] && [ -d "$TARGET" ] || { say "ОШИБКА: бэкап отсутствует или является symlink" >&2; exit 1; }
  if [ "$APPLY" -eq 0 ]; then
    say "DRY-RUN. Применить: $0 --apply --restore ${RESTORE}"
    exit 0
  fi
  rm -rf "${PREFIX_DIR}.rollback.$$"
  [ -d "$PREFIX_DIR" ] && mv "$PREFIX_DIR" "${PREFIX_DIR}.rollback.$$"
  cp -a "$TARGET" "$PREFIX_DIR"
  rm -rf "${PREFIX_DIR}.rollback.$$"
  say "Откат выполнен. Запустите agent.py selftest."
  exit 0
fi

say "Будет удалено:"
say "  ${PREFIX_DIR}"
say "  ${STATE_DIR}  (сессия/refresh-token)"
say "СОХРАНЯЕТСЯ: ~/.config/gneuro-agent/config.json и все бэкапы"
say ""

if [ "$APPLY" -eq 0 ]; then
  say "DRY-RUN. Применить: $0 --apply"
  exit 0
fi

if command -v tmux >/dev/null 2>&1; then
  tmux kill-session -t gneuro-node 2>/dev/null || true
fi

rm -rf "$PREFIX_DIR"
rm -rf "$STATE_DIR"
say "Удалено. Конфиг и бэкапы оставлены намеренно — удалите вручную если нужно."
