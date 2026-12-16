# G-NEURO Termux Node Agent v1

Агент для Android-планшета (Termux). Работает **только исходящим HTTPS** к тестовому Supabase.
Не открывает портов, нޑPސԐՑ֐ؑ `service_role`, нޑސӐАՑ `~/gneuro/server`.

## Что делает

| Команда | Статус |
|---|---|
| `logs_tail` | ✅ реализована (чтениޑŐҐޑQРфайла в `log_root`) |
| `service_start` / `service_stop` / `service_restart` | ⛔ fail-closed: `not_implemented_in_v1` |
| `update_and_restart_api` | ⛔ запрещена политикой: `command_forbidden_by_policy` |

Telemetry (CPU/RAM/disk/battery) отправляется каждый цикл.

## Контракты RPC —PҐՑՐݑ˂с `pg_get_functiondef`

Это важно: имена аргументов нޑÐӐАԑːҐБ̮ Проверено в базе 08.12.2026.

```sql
-- claim_next_command(p_node uuid) RETURNS jsonb
--   null = команд нޑт; объект = {command_id, command, args, claim_token,
--                             attempt, lease_expires_at, max_runtime_at, release}

-- finish_command(p_command_id uuid, p_claim_token uuid, p_status text,
--                p_result jsonb, p_error_code text) RETURNS void
--   p_status только 'done'|'failed'; p_result ≤ 64 КБ, обязан быть object

-- report_node_telemetry(p_payload jsonb) RETURNS void
--   поля: cpu_percent, mem_percent, disk_percent, battery_percent,
--        battery_temp_c, charging, uptime_seconds, reported_at

-- report_service_status(p_services jsonb) RETURNS void
--   ⚠ аргумент именно p_services (НЕ p_payload), значениޑ¢ܐАPPؐҠобъектов
--   каждый: {name, status, pid?}; status ∈ running|stopped|failed|unknown
--   name обязан быть в node_service_allowlist для этого узла
```

Авторизация: всޑǐՑˑՠфункции вызываются от **Auth-пользователя узла**.
`claim_next_command` проверяет `nodes.agent_user_id = auth.uid()`¢Аݐސݐؾܐݑːيключ нޑߐސԐސِԑё¬ нужна реальнаяPՑQPؑϮ

## Установка

Отдельнаяuth-identity для планшета **создаётся вами**, нޑАӐՐݑސܮ

### Шаг 1. Создать пользователя (владелец, в браузере)

Dashboard →uthentication →sers →ª*Add user** →mail + Password →
**обязательно «Auto Confirmser»** (и޽аче `owner_register_node` откажет
`confirmed_node_agent_user_required`).

### Шаг 2. Зарегистрировать узел

Войти владельцем с MFA (aal2,ߐސԑҐՑ֐ԐՐݐؾтсвежеޑ¼ 5 мин), затем:

```sql
select public.owner_register_node('<AUTH_USER_UUID>', 'Teclast M50');
-- →UID узла, его вписываем в config.json как node_id
```

ТребованияđÐݐڑƐؐغ identity узла нޑԐސې֐ݐРиметь строки в `user_roles`
и активной записи в `access_agents`.

### Шаг 3. Установить

```bash
# распаковать и зайти в каталог
bash install.sh            # dry-run: только показывает план
bash install.sh --apply    # установка
nano ~/.config/gneuro-agent/config.json   # вписать свои значения
chmod 600 ~/.config/gneuro-agent/config.json
```

### Шаг 4. Проверить

```bash
python3 ~/.local/share/gneuro-agent/agent.py selftest \
  --config ~/.config/gneuro-agent/config.json
python3 ~/.local/share/gneuro-agent/agent.py once \
  --config ~/.config/gneuro-agent/config.json
```

`once`Ԑސې֐Րݠв логޑߐސڐАאБ̠`telemetry ok`. Если `node_not_registered`¢
`node_id` нޑPސҐߐАԐАՑ с записью в `nodes` для этой identity.

### Шаг 5. Постоянный запуск

```bash
tmux new -s gneuro-node -d '~/.local/share/gneuro-agent/run.sh'
tmux attach -t gneuro-node   # посмотреть лог, Ctrl-B D¢ґːّ؊```

AutostartǐՑՐנTermux:Bootª*нޑݐБQАؐҐАՑQϠавтоматически** —͑ޠваше решениޑ.
Если захотите,ԐސѐАґ̑ՠсвой скрипт в `~/.termux/boot/` сами.

## Откат

```bash
bash uninstall.sh                              # dry-run,ߐސڐА֐Ց что удалится
bash uninstall.sh --apply                      # удалить код и state
bash uninstall.sh --apply --restore 20261208T190000Z
```

Конфиг и бэкапыߑؠудалени޸ **сохраняются**.

## Безопасность

- Только `anon` ключ + пароль пользователя узла. Никакого `service_role`.
- `no shell=True`, фиксированные argv, только `logs_tail` из белог޾ списка.
- Проверка путей: лог обязан лежать внутри `log_root`.
- Redaction всޑхPՐڑՑސҠперед записью в лог и в `result`.
- Сессия и refresh-token: `0600`, state-каталог `0700`, ротация при обновлени޸.

Подробнеޑ¢ SECURITY.md`.

## Тесты

```bash
python3 -m unittest discover -s tests -v
```

36 тестов: конфиг, redaction, allowlist, path traversal, oversized output,
TOTP (RFC-векторы), API-контракты (имена аргументов), retry на 401,
права файла сессии,֐ؐҐސ٠HTTP-сервер.
