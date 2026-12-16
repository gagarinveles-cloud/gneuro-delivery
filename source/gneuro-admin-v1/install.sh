#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Admin v1 — статический деплой.
# По умолчанию DRY-RUN. Применение: ./install.sh --apply
# Не меняет main.py, /health, tmux или boot.
set -euo pipefail
umask 077

SRC="$(cd "$(dirname "$0")" && pwd)/static/admin-v1"
TARGET_PARENT="${HOME}/gneuro/server/static"
TARGET="${TARGET_PARENT}/admin-v1"
BACKUP_ROOT="${TARGET_PARENT}/.backups"
APPLY=0

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --help|-h) echo "Использование: $0 [--apply]"; exit 0 ;;
    *) echo "Неизвестный аргумент: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { say "ОШИБКА: $*" >&2; exit 1; }

say "Источник : ${SRC}"
say "Цель     : ${TARGET}"
say "Бэкап    : ${BACKUP_ROOT}"

[ -f "${SRC}/index.html" ] || die "нет ${SRC}/index.html"

say ""
say "Файлы для установки:"
ls -l "$SRC" | tail -n +2 | awk '{printf "  %-16s %8s байт\n", $9, $5}'

say ""
say "Проверка секретов в bundle:"
if grep -rqE 'sb_secret_[A-Za-z0-9_-]{16,}|sbp_[A-Za-z0-9]{16,}|eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJ' "$SRC"; then
  die "найден похожий на секрет токен"
fi
say "  OK: секретоподобные токены не обнаружены"

if [ "$APPLY" -eq 0 ]; then
  say ""
  say "DRY-RUN. Ничего не изменено. Для установки: $0 --apply"
  exit 0
fi

# Не работаем через заранее подставленные симлинки в целевом пути.
for path in "${HOME}/gneuro" "${HOME}/gneuro/server" "$TARGET_PARENT" "$BACKUP_ROOT" "$TARGET"; do
  [ ! -L "$path" ] || die "символическая ссылка в целевом пути: $path"
done

mkdir -p "$TARGET_PARENT" "$BACKUP_ROOT"
for path in "${HOME}/gneuro" "${HOME}/gneuro/server" "$TARGET_PARENT" "$BACKUP_ROOT" "$TARGET"; do
  [ ! -L "$path" ] || die "обнаружена символическая ссылка: $path"
done
[ ! -e "$TARGET" ] || [ -d "$TARGET" ] || die "цель существует, но не является каталогом: $TARGET"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR=""
STAGING=""
OLD=""
OLD_MOVED=0

cleanup() {
  rc=$?
  if [ -n "$STAGING" ] && [ -d "$STAGING" ]; then
    rm -rf -- "$STAGING"
  fi
  if [ "$OLD_MOVED" -eq 1 ] && [ ! -e "$TARGET" ] && [ -d "$OLD" ]; then
    mv -- "$OLD" "$TARGET" || say "ВНИМАНИЕ: автоматический возврат старой версии не удался: $OLD"
  fi
  exit "$rc"
}
trap cleanup EXIT

if [ -d "$TARGET" ]; then
  BACKUP_DIR="$(mktemp -d "${BACKUP_ROOT}/admin-v1-${STAMP}.XXXXXX")"
  cp -a "${TARGET}/." "$BACKUP_DIR/"
  say "Бэкап: $BACKUP_DIR"
fi

# Уникальный staging-каталог исключает коллизии одинаковых секундных timestamp.
STAGING="$(mktemp -d "${TARGET_PARENT}/.admin-v1-staging.XXXXXX")"
cp -a "${SRC}/." "$STAGING/"

if [ -d "$TARGET" ]; then
  OLD="${TARGET_PARENT}/.admin-v1-old.$(basename "$STAGING")"
  mv -- "$TARGET" "$OLD"
  OLD_MOVED=1
fi

mv -- "$STAGING" "$TARGET"
STAGING=""
if [ "$OLD_MOVED" -eq 1 ]; then
  rm -rf -- "$OLD"
  OLD_MOVED=0
fi

trap - EXIT
say ""
say "Установлено в ${TARGET}"
say ""
say "Проверка (сервер УЖЕ должен работать):"
say "  python3 probe_server.py"
say ""
say "Если /admin-v1/ даёт 404 — сервер не умеет статику."
say "Тогда нужен static_handler_patch.py (НЕ применяется автоматически)."
if [ -n "$BACKUP_DIR" ]; then
  say ""
  say "Резервная копия сохранена: $BACKUP_DIR"
  say "Откат: сначала переименуйте текущий admin-v1, затем скопируйте содержимое бэкапа обратно."
fi
