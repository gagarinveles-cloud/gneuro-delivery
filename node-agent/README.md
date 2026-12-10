# GP-neuro Node Agent (Termux)

Статус: исходники для hardening-ветки. Не считать готовым к production-развёртыванию до прохождения всех проверок из `../HARDENING-STATUS.md`.

## Что делает текущая версия

- Авторизуется в Supabase Auth отдельным пользователем узла.
- Отправляет `node_live` телеметрию с интервалом по умолчанию 3 секунды.
- Отправляет исторический снимок в `metrics` не чаще одного раза в 60 секунд.
- Получает команды через `claim_next_command`.
- Выполняет только `logs_tail` из локального allowlist.
- Скрывает секреты в логах.
- Использует backoff при сетевых ошибках.

## Намеренно выключено

`service_start`, `service_stop`, `service_restart` возвращают `not_implemented_in_v1`.  
`update_and_restart_api` запрещена политикой. Не включать их до отдельной реализации, тестирования и согласования.

Статусы сервисов пока не отправляются: требуется отдельная реализация локального обнаружения и проверки allowlist из узла.

## Установка

1. Распаковать проверенный пакет в Termux.
2. Выполнить `bash install.sh` для dry-run.
3. Только после проверки плана выполнить `bash install.sh --apply`.
4. Заполнить `~/.config/gneuro-agent/config.json` локально. Не передавать пароль или ключи в чат и не коммитить конфиг.
5. Проверить права: конфиг `0600`, каталог конфигурации `0700`.
6. Выполнить:
   ```bash
   python3 ~/.local/share/gneuro-agent/agent.py selftest --config ~/.config/gneuro-agent/config.json
   python3 ~/.local/share/gneuro-agent/agent.py once --config ~/.config/gneuro-agent/config.json
   ```
7. Постоянный запуск выполняется отдельной tmux-сессией `gneuro-node`; Termux:Boot launcher создаётся отдельно и не должен заменять существующий launcher API.

## Требования к ключу

Разрешён только Supabase publishable key (`sb_publishable_...`) либо legacy JWT с claim `role=anon`. Secret key и JWT с ролью `service_role` запрещены.

## Безопасность

- Не использовать `service_role` / `sb_secret_` на планшете.
- Не включать shell-команды, `shell=True` или произвольное исполнение аргументов.
- Не использовать TOTP-секрет владельца на планшете.
- Не запускать установку на рабочем планшете до прохождения тестов и подтверждения владельца.
