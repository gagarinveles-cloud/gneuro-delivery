#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Termux Node Agent — удаление и безопасный откат.
# По умолчанию DRY-RUN.
set -euo pipefail
umask 077

PREFIX_PARENT="${HOME}/.local/share"
PREFIX_DIR="${PREFIX_PARENT}/gneuro-agent"
STATE_PARENT="${HOME}/.local/state"
STATE_DIR="${STATE_PARENT}/gneuro-agent"
BACKUP_ROOT="${PREFIX_PARENT}/gneuro-agent-backups"
APPLY=0
RESTORE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --restore)
      [ $# -ge 2 ] || { echo "ОШИБКА: после --restore нужен ID бэкапа" >&2; exit 2; }
      RESTORE="$2"; shift 2 ;;
    --help|-h)
      echo "Использование: $0 [--apply] [--restore BACKUP_ID]"
      exit 0 ;;
    *) echo "Неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { say "ОШИБКА: $*" >&2; exit 1; }
check_no_symlinks() {
  for path in "$@"; do
    [ ! -L "$path" ] || die "символическая ссылка запрещена: $path"
  done
}

check_no_symlinks "${HOME}/.local" "$PREFIX_PARENT" "$PREFIX_DIR" "$STATE_PARENT" "$STATE_DIR" "$BACKUP_ROOT"
[ ! -e "$PREFIX_DIR" ] || [ -d "$PREFIX_DIR" ] || die "каталог установки имеет неверный тип"

if [ -n "$RESTORE" ]; then
  if [[ ! "$RESTORE" =~ ^[0-9]{8}T[0-9]{6}Z(-[A-Za-z0-9]+)?$ ]]; then
    die "неверный формат ID бэкапа"
  fi
  TARGET="${BACKUP_ROOT}/agent-${RESTORE}"
  check_no_symlinks "$TARGET"
  [ -d "$TARGET" ] && [ -f "$TARGET/agent.py" ] && [ -d "$TARGET/gneuro" ] || die "бэкап отсутствует или неполон"
  say "Откат к: ${TARGET}"
  if [ "$APPLY" -eq 0 ]; then
    say "DRY-RUN. Применить: $0 --apply --restore ${RESTORE}"
    exit 0
  fi

  if command -v tmux >/dev/null 2>&1; then
    tmux kill-session -t gneuro-node 2>/dev/null || true
  fi
  mkdir -p "$PREFIX_PARENT"
  STAGING="$(mktemp -d "${PREFIX_PARENT}/.gneuro-agent-restore.XXXXXX")"
  OLD=""
  OLD_MOVED=0
  cleanup() {
    rc=$?
    [ -z "$STAGING" ] || [ ! -d "$STAGING" ] || rm -rf -- "$STAGING"
    if [ "$OLD_MOVED" -eq 1 ] && [ ! -e "$PREFIX_DIR" ] && [ -d "$OLD" ]; then
      mv -- "$OLD" "$PREFIX_DIR" || say "ВНИМАНИЕ: не удалось вернуть предыдущую версию: $OLD"
    fi
    exit "$rc"
  }
  trap cleanup EXIT
  cp -a "${TARGET}/." "$STAGING/"
  if [ -d "$PREFIX_DIR" ]; then
    OLD="${PREFIX_PARENT}/.gneuro-agent-before-restore.$(basename "$STAGING")"
    mv -- "$PREFIX_DIR" "$OLD"
    OLD_MOVED=1
  fi
  mv -- "$STAGING" "$PREFIX_DIR"
  STAGING=""
  if [ "$OLD_MOVED" -eq 1 ]; then
    rm -rf -- "$OLD"
    OLD_MOVED=0
  fi
  trap - EXIT
  say "Откат выполнен. Бэкап сохранён. Запустите agent.py selftest."
  exit 0
fi

say "Будет удалено:"
say "  ${PREFIX_DIR}"
say "  ${STATE_DIR} (сессия/refresh-token)"
say "СОХРАНЯЕТСЯ: ~/.config/gneuro-agent/config.json и все бэкапы"
if [ "$APPLY" -eq 0 ]; then
  say "DRY-RUN. Применить: $0 --apply"
  exit 0
fi

if command -v tmux >/dev/null 2>&1; then
  tmux kill-session -t gneuro-node 2>/dev/null || true
fi
[ ! -L "$PREFIX_DIR" ] || die "каталог установки стал symlink"
[ ! -L "$STATE_DIR" ] || die "каталог состояния стал symlink"
[ ! -e "$PREFIX_DIR" ] || [ -d "$PREFIX_DIR" ] || die "небезопасный путь установки"
[ ! -e "$STATE_DIR" ] || [ -d "$STATE_DIR" ] || die "небезопасный путь состояния"
rm -rf -- "$PREFIX_DIR"
rm -rf -- "$STATE_DIR"
say "Удалено. Конфиг и резервные копии сохранены."
