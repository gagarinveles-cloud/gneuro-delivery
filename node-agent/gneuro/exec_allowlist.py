import os
import shutil

MAX_LINES = 200


class CommandError(Exception):
    def __init__(self, code, message=None):
        Exception.__init__(self, message or code)
        self.code = code


ALLOWED = {"logs_tail"}
DEFERRED = {"service_start", "service_stop", "service_restart"}
FORBIDDEN = {"update_and_restart_api"}


def _resolve_log_path(service, cfg):
    if not isinstance(service, str) or not 1 <= len(service) <= 100:
        raise CommandError("invalid_service")
    if service not in cfg.log_sources:
        raise CommandError("service_not_configured")
    raw = cfg.log_sources[service]
    if not isinstance(raw, str) or not raw.strip():
        raise CommandError("service_not_configured")
    candidate = os.path.realpath(os.path.expanduser(raw))
    root = cfg.log_root
    if candidate != root and not candidate.startswith(root + os.sep):
        raise CommandError("path_outside_root")
    if not os.path.isfile(candidate):
        raise CommandError("log_not_found")
    return candidate


def _tail(path, lines, max_bytes):
    """Читает хвост файла без subprocess: фиксированный объём, без shell."""
    cap = max(4096, min(int(max_bytes), 48 * 1024))
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        if size > cap:
            handle.seek(-cap, os.SEEK_END)
            handle.readline()  # отбросить обрезанную первую строку
        data = handle.read().decode("utf-8", "replace")
    rows = data.splitlines()[-lines:]
    return rows


def exec_logs_tail(args, cfg):
    service = args.get("service")
    lines = args.get("lines", 100)
    if isinstance(lines, bool) or not isinstance(lines, int):
        raise CommandError("invalid_log_limit")
    if not 1 <= lines <= MAX_LINES:
        raise CommandError("invalid_log_limit")
    path = _resolve_log_path(service, cfg)
    rows = _tail(path, lines, cfg.max_output_bytes)
    return {
        "service": service,
        "path_basename": os.path.basename(path),
        "lines": len(rows),
        "tail": rows,
    }


HANDLERS = {"logs_tail": exec_logs_tail}


def execute(command, args, cfg):
    """Единственная точка выполнения. Всё неизвестное — fail-closed."""
    if not isinstance(command, str):
        raise CommandError("invalid_command")
    if command in FORBIDDEN:
        raise CommandError("command_forbidden_by_policy")
    if command in DEFERRED:
        raise CommandError("not_implemented_in_v1")
    if command not in ALLOWED:
        raise CommandError("command_not_allowlisted")
    if not isinstance(args, dict):
        raise CommandError("invalid_args")
    handler = HANDLERS.get(command)
    if handler is None:
        raise CommandError("not_implemented_in_v1")
    return handler(args, cfg)


def disk_free(path):
    try:
        usage = shutil.disk_usage(path)
        return usage.free
    except OSError:
        return None
