#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Termux Node Agent — безопасная установка.
# По умолчанию DRY-RUN. Применение: ./install.sh --apply
set -euo pipefail
umask 077

PREFIX_PARENT="${HOME}/.local/share"
PREFIX_DIR="${PREFIX_PARENT}/gneuro-agent"
STATE_PARENT="${HOME}/.local/state"
STATE_DIR="${STATE_PARENT}/gneuro-agent"
BACKUP_ROOT="${PREFIX_PARENT}/gneuro-agent-backups"
CONFIG_PARENT="${HOME}/.config"
CONFIG_DIR="${CONFIG_PARENT}/gneuro-agent"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
APPLY=0

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --help|-h)
      echo "Использование: $0 [--apply]"
      echo "  без флагов — dry-run, ничего не меняет"
      exit 0 ;;
    *) echo "Неизвестный аргумент: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { say "ОШИБКА: $*" >&2; exit 1; }

check_no_symlinks() {
  for path in "$@"; do
    [ ! -L "$path" ] || die "символическая ссылка запрещена: $path"
  done
}

say "[1/5] Проверка среды"
say "  python3: $(command -v python3 || echo НЕ НАЙДЕН)"
say "  версия : $(python3 --version 2>&1 || echo —)"
say "  исходники: ${SRC_DIR}"
command -v python3 >/dev/null 2>&1 || die "python3 не найден; установите pkg install python"
[ -f "${SRC_DIR}/agent.py" ] || die "agent.py не найден"
[ -d "${SRC_DIR}/gneuro" ] || die "пакет gneuro не найден"
[ -f "${SRC_DIR}/config.example.json" ] || die "config.example.json не найден"

say "[2/5] Проверка путей"
check_no_symlinks "${HOME}/.local" "$PREFIX_PARENT" "$PREFIX_DIR" "$STATE_PARENT" "$STATE_DIR" "$BACKUP_ROOT" "$CONFIG_PARENT" "$CONFIG_DIR" "$CONFIG_FILE"
[ ! -e "$PREFIX_DIR" ] || [ -d "$PREFIX_DIR" ] || die "каталог установки существует и не является каталогом"
[ ! -e "$CONFIG_FILE" ] || [ -f "$CONFIG_FILE" ] || die "путь конфига существует и не является обычным файлом"

say "[3/5] Проверка синтаксиса и тестов"
for f in "${SRC_DIR}/agent.py" "${SRC_DIR}"/gneuro/*.py; do
  python3 -c "import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8').read())" "$f" \
    || die "ошибка синтаксиса: $f"
done
if [ -d "${SRC_DIR}/tests" ]; then
  ( cd "$SRC_DIR" && python3 -m unittest discover -s tests -q )
fi

say "[4/5] Конфигурация"
if [ -f "$CONFIG_FILE" ]; then
  say "  существующий конфиг не перезаписывается"
  PERMS="$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || echo '?')"
  if [ "$PERMS" != "600" ]; then
    if [ "$APPLY" -eq 1 ]; then
      chmod 600 "$CONFIG_FILE" || die "не удалось установить chmod 600 для config.json"
      [ "$(stat -c '%a' "$CONFIG_FILE" 2>/dev/null || echo '?')" = "600" ] || die "config.json должен иметь права 600"
      say "  права конфига исправлены на 600"
    else
      say "  DRY-RUN: при --apply права будут исправлены на 600 (сейчас $PERMS)"
    fi
  else
    say "  права конфига: 600"
  fi
else
  say "  конфиг отсутствует — при --apply будет создан из config.example.json"
fi

say "  код   : ${PREFIX_DIR}"
say "  state : ${STATE_DIR} (700)"
say "  backup: ${BACKUP_ROOT}"

if [ "$APPLY" -eq 0 ]; then
  say "DRY-RUN. Ничего не изменено. Для установки: $0 --apply"
  exit 0
fi

say "[5/5] Установка"
mkdir -p "$PREFIX_PARENT" "$STATE_PARENT" "$CONFIG_PARENT" "$CONFIG_DIR" "$BACKUP_ROOT"
check_no_symlinks "${HOME}/.local" "$PREFIX_PARENT" "$PREFIX_DIR" "$STATE_PARENT" "$STATE_DIR" "$BACKUP_ROOT" "$CONFIG_PARENT" "$CONFIG_DIR" "$CONFIG_FILE"
[ ! -e "$PREFIX_DIR" ] || [ -d "$PREFIX_DIR" ] || die "небезопасная цель установки"
[ ! -e "$CONFIG_FILE" ] || [ -f "$CONFIG_FILE" ] || die "небезопасная цель конфига"

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"
[ "$(stat -c '%a' "$STATE_DIR" 2>/dev/null || echo '?')" = "700" ] || die "state directory должен иметь права 700"

if [ ! -f "$CONFIG_FILE" ]; then
  cp "$SRC_DIR/config.example.json" "$CONFIG_FILE"
  chmod 600 "$CONFIG_FILE"
  say "  создан config.json — заполните значения локально; не коммитьте его"
fi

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
  if [ "$OLD_MOVED" -eq 1 ] && [ ! -e "$PREFIX_DIR" ] && [ -d "$OLD" ]; then
    mv -- "$OLD" "$PREFIX_DIR" || say "ВНИМАНИЕ: автоматический возврат старой версии не удался: $OLD"
  fi
  exit "$rc"
}
trap cleanup EXIT

if [ -d "$PREFIX_DIR" ]; then
  BACKUP_DIR="$(mktemp -d "${BACKUP_ROOT}/agent-${STAMP}.XXXXXX")"
  cp -a "${PREFIX_DIR}/." "$BACKUP_DIR/"
  say "  backup: $BACKUP_DIR"
fi

STAGING="$(mktemp -d "${PREFIX_PARENT}/.gneuro-agent-staging.XXXXXX")"
cp -a "$SRC_DIR/agent.py" "$STAGING/"
cp -a "$SRC_DIR/gneuro" "$STAGING/"
[ ! -d "$SRC_DIR/tests" ] || cp -a "$SRC_DIR/tests" "$STAGING/"
[ ! -f "$SRC_DIR/README.md" ] || cp -a "$SRC_DIR/README.md" "$STAGING/"
[ ! -f "$SRC_DIR/SECURITY.md" ] || cp -a "$SRC_DIR/SECURITY.md" "$STAGING/"

cat > "$STAGING/run.sh" <<'LAUNCH'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 agent.py run --config "${HOME}/.config/gneuro-agent/config.json" "$@"
LAUNCH
chmod 700 "$STAGING/run.sh"

if [ -d "$PREFIX_DIR" ]; then
  OLD="${PREFIX_PARENT}/.gneuro-agent-old.$(basename "$STAGING")"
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
say "Установлено в ${PREFIX_DIR}"
say "Конфиг: ${CONFIG_FILE} (секреты только локально)"
say "Проверка:"
say "  python3 ${PREFIX_DIR}/agent.py selftest --config ${CONFIG_FILE}"
say "  python3 ${PREFIX_DIR}/agent.py once --config ${CONFIG_FILE}"
say "Фоновый запуск:"
say "  tmux new -s gneuro-node -d '${PREFIX_DIR}/run.sh'"
if [ -n "$BACKUP_DIR" ]; then
  say "Резервная копия: $BACKUP_DIR"
  say "Откат: используйте uninstall.sh --restore STAMP только для резервной копии с форматом timestamp."
fi
