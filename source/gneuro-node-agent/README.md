# G-NEURO Node Agent v1

Агент для Android/Termux. Работает как исходящий HTTPS-клиент тестового Supabase и получает команды через RPC. Входящие порты не открывает.

## Текущие возможности

| Возможность | Статус |
|---|---|
| Получение следующей команды | Реализовано через `claim_next_command` |
| `logs_tail` | Реализовано: чтение настроенного лог-файла |
| `service_start`, `service_stop`, `service_restart` | Запрещены в v1: `not_implemented_in_v1` |
| `update_and_restart_api` | Запрещена политикой |
| Телеметрия узла | Отправляется через RPC |
| Отчёт о статусах сервисов | RPC-клиент есть; вызов из основного цикла пока не подключён |

Агент не выполняет произвольные shell-команды и не использует `service_role`.

## RPC-контракты

- `claim_next_command(p_node uuid)`
- `finish_command(p_command_id uuid, p_claim_token uuid, p_status text, p_result jsonb, p_error_code text)`
- `report_node_telemetry(p_payload jsonb)`
- `report_service_status(p_services jsonb)`

Агент должен авторизоваться отдельным Supabase Auth-пользователем, связанным с записью узла. Одного anon key недостаточно.

## Конфигурация

Файл: `~/.config/gneuro-agent/config.json`

Обязательные поля: `supabase_url`, `anon_key`, `email`, `password`, `node_id`.

Требования:
- только HTTPS URL вида `https://<project-ref>.supabase.co`;
- только Supabase publishable key или legacy anon JWT с `role=anon`; secret / `service_role` key запрещён;
- права файла строго 0600, владелец — текущий пользователь;
- файл должен быть обычным файлом, не symlink;
- Авторизация агента выполняется по email и паролю; MFA не используется.

## Установка

По умолчанию установщик работает в режиме dry-run:

```bash
bash install.sh
bash install.sh --apply
```

Перед применением проверьте пути и резервную копию. После установки настройте конфиг и выполните:

```bash
python3 ~/.local/share/gneuro-agent/agent.py selftest --config ~/.config/gneuro-agent/config.json
python3 ~/.local/share/gneuro-agent/agent.py once --config ~/.config/gneuro-agent/config.json
```

Постоянный запуск и автозапуск на планшете не включать до завершения приёмочных тестов.

## Тесты

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
bash -n install.sh uninstall.sh
```

Локальные unit-тесты используют mock для сетевых вызовов. Они не подтверждают реальную авторизацию, RLS, RPC-права или поведение на Android.

## Откат

`uninstall.sh` по умолчанию показывает план. Применение требует `--apply`. Идентификатор резервной копии проверяется по формату UTC timestamp.
