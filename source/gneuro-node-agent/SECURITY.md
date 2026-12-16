# Безопасность G-NEURO Node Agent v1

## Модель угроз

Планшет и агент считаются потенциально скомпрометируемыми. Права узла должны ограничиваться одной node identity и серверными RPC-проверками. Защита БД не должна зависеть от доверия к коду агента.

## Реализованные ограничения

- Исходящие HTTPS-запросы к Supabase; входящие сетевые порты агент не открывает.
- Ключ проекта валидируется по формату: допускается только `sb_publishable_...` либо legacy JWT с декодированным claim `role=anon`. Secret / `service_role` JWT и неизвестные форматы отклоняются. Простая проверка подстроки недостаточна для JWT, поскольку claims закодированы base64url.
- Конфиг принимается только как обычный файл текущего пользователя с правами без group/world-доступа; открытие выполняется без следования по symlink.
- Непустой `totp_secret` в конфигурации отклоняется. MFA владельца должна выполняться на отдельном доверенном устройстве.
- Сессионный файл проверяется по типу, владельцу и правам; токены валидируются по схеме.
- Сессия записывается атомарно во временный файл с правами 0600, затем заменяет целевой файл.
- Исполнитель разрешает только `logs_tail`; сервисные команды в v1 не реализованы, обновление агента запрещено.
- Путь к лог-файлу нормализуется и проверяется на принадлежность разрешённому корню.
- Вывод ограничивается по числу строк и размеру.
- Чувствительные значения редактируются перед записью результата и логов.

## Остаточные риски

1. Пароль node-пользователя хранится в конфигурации планшета. Root/ADB или физический доступ могут привести к его компрометации.
2. Защита от root-компрометации Android не реализована.
3. Реальная интеграция с Supabase Auth, ротация refresh token, RLS/RPC и node binding ещё требуют отдельного тестирования.
4. RPC `report_service_status` реализован в API-клиенте, но пока не подключён к основному циклу агента.
5. Таймаут `command_timeout_seconds` не применяется ко всем обработчикам в v1. Не добавлять длительные обработчики без дедлайна.
6. Текущие unit-тесты не являются тестами реального Android/Termux окружения.
7. Подписанная цепочка обновлений отсутствует. Команда обновления должна оставаться выключенной.
8. Локальный администратор устройства и владелец Supabase-проекта остаются доверенными субъектами.

## Запреты до завершения приёмки

- Не устанавливать агент на рабочий планшет.
- Не включать `service_start`, `service_stop`, `service_restart` в каталоге команд.
- Не включать `update_and_restart_api`.
- Не помещать owner MFA seed на узел.
- Не использовать production Supabase для испытаний.

## Installer and rollback safeguards

- Installer is dry-run by default; writes require `--apply`.
- Refuses symlinked install/state/config/backup paths, uses a unique staging directory and unique backup ID, and keeps a rollback trap if the directory swap fails.
- Existing config is not overwritten; permissions are tightened to 0600 only with explicit `--apply`.
- State directory is created with mode 0700.
- Uninstaller/restore is dry-run by default; restore accepts only a timestamp plus generated suffix, validates the backup structure, stages the restore, and preserves the backup.
- The installer and restore regression tests run in CI. None of these scripts has been run on the production tablet.
