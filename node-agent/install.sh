#!/data/data/com.termux/files/usr/bin/bash
# G-NEURO Termux Node Agent — установка.
# По умолчанию DRY-RUN: ничего не меняет, только показывает план.
# Применение:  ./install.sh --apply
set -euo pipefail

PREFIX_DIR="${HOME}/.local/share/gneuro-agent"
STATE_DIR="${HOME}/.local/state/gneuro-agent"
BACKUP_ROOT="${HOME}/.local/share/gneuro-agent-backups"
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
step() { printf '\n[%s] %s\n' "$1" "$2"; }

step 1 "Проверка среды"
say "  python3: $(command -v python3 || echo НЕ НАЙДЕН)"
say "  версия : $(python3 --version 2>&1 || echo —)"
say "  исходники: ${SRC_DIR}"
say "  !!! Если python3 отсутствует: pkg install python"

if [ ! -f "${SRC_DIR}/agent.py" ]; then
  say "ОШИБКА: agent.py не найден рядом с install.sh" >&2
  exit 1
fi

step 2 "Целевые пути"
say "  код   : ${PREFIX_DIR}"
say "  state : ${STATE_DIR}  (chmod 700)"
say "  backup: ${BACKUP_ROOT}"

step 3 "Синтаксис"
for f in "${SRC_DIR}/agent.py" "${SRC_DIR}"/gneuro/*.py; do
  python3 -c "import ast,sys; ast.parse(open(sys.argv[1],encoding='utf-8').read())" "$f" \
    && say "  ok  $(basename "$f")" \
    || { say "  FAIL $f" >&2; exit 1; }
done

step 4 "Тесты (если есть)"
if [ -d "${SRC_DIR}/tests" ]; then
  ( cd "$SRC_DIR" && python3 -m unittest discover -s tests -q 2>&1 | tail -3 ) || {
    say "ОШИБКА: тесты не прошли — установка остановлена" >&2
    exit 1
  }
else
  say "  тестов нет, пропущено"
fi

step 5 "Конфиг"
if [ -f "${HOME}/.config/gneuro-agent/config.json" ]; then
  say "  найден существующий конфиг — НЕ ПЕРЕЗАПИСЫВАЕТСЯ"
  PERMS=$(stat -c '%a' "${HOME}/.config/gneuro-agent/config.json" 2>/dev/null || echo '?')
  say "  права: ${PERMS} (ожидается 600)"
  if [ "$PERMS" != "600" ]; then
    say "  ВНИМАНИЕ: chmod 600 ~/.config/gneuro-agent/config.json"
  fi
else
  say "  конфига нет — будет создан из config.example.json"
  say "  затем впишите anon key, email, password, node_id вручную"
fi

if [ "$APPLY" -eq 0 ]; then
  say ""
  say "DRY-RUN. Ничего не изменено. Для установки: $0 --apply"
  exit 0
fi

step 6 "Установка"
mkdir -p "${BACKUP_ROOT}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

if [ -d "$PREFIX_DIR" ]; then
  BACKUP="${BACKUP_ROOT}/agent-${STAMP}"
  cp -a "$PREFIX_DIR" "$BACKUP"
  say "  backup: ${BACKUP}"
fi

STAGING="${PREFIX_DIR}.staging.${STAMP}"
rm -rf "$STAGING"
mkdir -p "$STAGING"
cp -a "${SRC_DIR}/agent.py" "$STAGING/"
cp -a "${SRC_DIR}/gneuro" "$STAGING/"
[ -d "${SRC_DIR}/tests" ] && cp -a "${SRC_DIR}/tests" "$STAGING/"
[ -f "${SRC_DIR}/README.md" ] && cp -a "${SRC_DIR}/README.md" "$STAGING/"
[ -f "${SRC_DIR}/SECURITY.md" ] && cp -a "${SRC_DIR}/SECURITY.md" "$STAGING/"

# Резервная копия текущей версии перед заменой, затем атомарная подмена.
if [ -d "$PREFIX_DIR" ]; then
  mv "$PREFIX_DIR" "${PREFIX_DIR}.old.${STAMP}"
fi
mv "$STAGING" "$PREFIX_DIR"
rm -rf "${PREFIX_DIR}.old.${STAMP}"

mkdir -p "${STATE_DIR}"
chmod 700 "${STATE_DIR}"

mkdir -p "${HOME}/.config/gneuro-agent"
chmod 700 "${HOME}/.config/gneuro-agent"
if [ ! -f "${HOME}/.config/gneuro-agent/config.json" ]; then
  cp "${SRC_DIR}/config.example.json" "${HOME}/.config/gneuro-agent/config.json"
  chmod 600 "${HOME}/.config/gneuro-agent/config.json"
  say "  создан конфиг — ВПИШИТЕ ЗНАЧЕНИЯ И НЕ КОММИТЬТЕ"
fi

cat > "${PREFIX_DIR}/run.sh" <<'LAUNCH'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 agent.py run --config "${HOME}/.config/gneuro-agent/config.json" "$@"
LAUNCH
chmod +x "${PREFIX_DIR}/run.sh"


# Отдельный Termux:Boot launcher. Существующий файл не перезаписываем.
BOOT_DIR="${HOME}/.termux/boot"
BOOT_FILE="${BOOT_DIR}/start-gneuro-agent"
mkdir -p "${BOOT_DIR}"
if [ ! -e "${BOOT_FILE}" ]; then
  cat > "${BOOT_FILE}" <<'BOOT'
#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
termux-wake-lock
if ! tmux has-session -t gneuro-node 2>/dev/null; then
  tmux new-session -d -s gneuro-node "$HOME/.local/share/gneuro-agent/run.sh"
fi
BOOT
  chmod 700 "${BOOT_FILE}"
  say "  создан отдельный Termux:Boot launcher: ${BOOT_FILE}"
else
  say "  существующий ${BOOT_FILE} сохранён без изменений"
fi

say ""
say "Установлено в ${PREFIX_DIR}"
say "Следующие шаги (требуют вашего участия):"
say "  1. nano ~/.config/gneuro-agent/config.json  — вписать anon key, email, password, node_id"
say "  2. python3 ~/.local/share/gneuro-agent/agent.py selftest \\"
say "       --config ~/.config/gneuro-agent/config.json"
say "  3. python3 ~/.local/share/gneuro-agent/agent.py once \\"
say "       --config ~/.config/gneuro-agent/config.json"
say "  4. В фоне:  tmux new -s gneuro-node -d '~/.local/share/gneuro-agent/run.sh'"
say ""
say "Откат: ./uninstall.sh --restore ${STAMP}"
