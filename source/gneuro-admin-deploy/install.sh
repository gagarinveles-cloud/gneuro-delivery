#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Admin v1 — статический деплой.
# По умолчанию DRY-RUN. Применение: ./install.sh --apply
# НЕ трогает main.py, /health, tmux, boot. Только копирует файлы.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)/static/admin-v1"
TARGET="${HOME}/gneuro/server/static/admin-v1"
BACKUP_ROOT="${HOME}/gneuro/server/static/.backups"
APPLY=0

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --help|-h) echo "Использование: $0 [--apply]"; exit 0 ;;
    *) echo "Неизвестный аргумент: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }

say "Источник : ${SRC}"
say "Цель     : ${TARGET}"
say "Бэкап    : ${BACKUP_ROOT}"

[ -f "${SRC}/index.html" ] || { say "ОШИБКА: нет ${SRC}/index.html" >&2; exit 1; }

say ""
say "Файлы для установки:"
ls -l "$SRC" | tail -n +2 | awk '{printf "  %-16s %8s байт\n", $9, $5}'

say ""
say "Проверка секретов в bundle:"
if grep -rqE 'sbp_[A-Za-z0-9]{16,}|eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.eyJ' "$SRC"; then
  say "  FAIL: найден похожий на секрет токен" >&2
  exit 1
fi
say "  OK: токенов и ключей нет (проверены sbp_ и JWT-шаблоны)"

if [ "$APPLY" -eq 0 ]; then
  say ""
  say "DRY-RUN. Ничего не изменено. Для установки: $0 --apply"
  exit 0
fi

mkdir -p "$BACKUP_ROOT"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

if [ -d "$TARGET" ]; then
  cp -a "$TARGET" "${BACKUP_ROOT}/admin-v1-${STAMP}"
  say "Бэкап: ${BACKUP_ROOT}/admin-v1-${STAMP}"
fi

# Атомарная установка: staging → swap
STAGING="${TARGET}.staging.${STAMP}"
rm -rf "$STAGING"
mkdir -p "$STAGING"
cp -a "${SRC}/." "$STAGING/"

if [ -d "$TARGET" ]; then
  mv "$TARGET" "${TARGET}.old.${STAMP}"
fi
mv "$STAGING" "$TARGET"
rm -rf "${TARGET}.old.${STAMP}"

say ""
say "Установлено в ${TARGET}"
say ""
say "Проверка (сервер УЖЕ должен работать):"
say "  python3 probe_server.py"
say ""
say "Если /admin-v1/ даёт 404 — сервер не умеет статику."
say "Тогда нужен static_handler_patch.py (НЕ применялся автоматически)."
say ""
say "Откат: rm -rf ${TARGET} && cp -a ${BACKUP_ROOT}/admin-v1-${STAMP} ${TARGET}"
