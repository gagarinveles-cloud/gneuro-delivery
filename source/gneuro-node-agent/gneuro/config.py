import base64
import json
import os
import re
import stat

_RE_URL = re.compile(r"^https://[a-z0-9]+\.supabase\.co$")

REQUIRED = (
    "supabase_url",
    "anon_key",
    "email",
    "password",
    "node_id",
)


class ConfigError(Exception):
    pass


def is_public_anon_key(value):
    """Accept Supabase publishable keys or legacy anon JWTs; reject secret/service_role keys."""
    if not isinstance(value, str):
        return False
    key = value.strip()
    if re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{16,}", key):
        return True
    if key.startswith("sb_secret_"):
        return False
    parts = key.split(".")
    if len(parts) != 3:
        return False
    try:
        payload_part = parts[1].replace("-", "+").replace("_", "/")
        payload_part += "=" * (-len(payload_part) % 4)
        payload = json.loads(base64.b64decode(payload_part).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(payload, dict) and payload.get("role") == "anon"


class Config(object):
    """Конфигурация агента. Все значения — только из файла, ничего из argv."""

    def __init__(self, data, source=None):
        self.source = source
        for key in REQUIRED:
            value = data.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ConfigError("missing_or_invalid_field: %s" % key)
        self.supabase_url = data["supabase_url"].strip().rstrip("/")
        if not _RE_URL.match(self.supabase_url):
            raise ConfigError(
                "supabase_url must look like https://<ref>.supabase.co (no trailing slash)"
            )
        self.anon_key = data["anon_key"].strip()
        if not is_public_anon_key(self.anon_key):
            raise ConfigError(
                "anon_key_must_be_supabase_publishable_or_legacy_anon_key; secret/service_role keys are forbidden"
            )
        self.email = data["email"].strip()
        self.password = data["password"]
        self.node_id = data["node_id"].strip()
        if (data.get("totp_secret") or "").strip():
            raise ConfigError("totp_secret_must_not_be_stored_on_node")
        self.totp_secret = None

        self.poll_interval_seconds = int(data.get("poll_interval_seconds", 10))
        self.max_backoff_seconds = int(data.get("max_backoff_seconds", 120))
        self.command_timeout_seconds = int(data.get("command_timeout_seconds", 60))
        self.max_output_bytes = int(data.get("max_output_bytes", 16384))

        state_dir = data.get("state_dir", "~/.local/state/gneuro-agent")
        self.state_dir = os.path.realpath(os.path.expanduser(state_dir))

        log_root = data.get("log_root", "~/gneuro/server/logs")
        self.log_root = os.path.realpath(os.path.expanduser(log_root))
        self.log_sources = data.get("log_sources") or {}
        if not isinstance(self.log_sources, dict):
            raise ConfigError("log_sources must be an object")

        allow = data.get("service_allowlist") or []
        if not isinstance(allow, list) or not all(isinstance(x, str) for x in allow):
            raise ConfigError("service_allowlist must be a list of strings")
        self.service_allowlist = allow

        for value, low, high, name in (
            (self.poll_interval_seconds, 1, 3600, "poll_interval_seconds"),
            (self.max_backoff_seconds, 1, 3600, "max_backoff_seconds"),
            (self.command_timeout_seconds, 1, 1800, "command_timeout_seconds"),
            (self.max_output_bytes, 256, 262144, "max_output_bytes"),
        ):
            if not low <= value <= high:
                raise ConfigError("%s out of range [%d..%d]" % (name, low, high))

    @property
    def session_path(self):
        return os.path.join(self.state_dir, "session.json")

    @property
    def token_path(self):
        return os.path.join(self.state_dir, "token")

    def ensure_state_dir(self):
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass


REQUIRED_KEYS = REQUIRED


def load(path):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise ConfigError("config file not found, unsafe, or inaccessible: %s" % path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError("config_file_must_be_regular")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ConfigError("config_file_wrong_owner")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise ConfigError("config_file_permissions_too_open: chmod 600")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = None
            try:
                data = json.load(handle)
            except ValueError as exc:
                raise ConfigError("config is not valid JSON: %s" % exc)
    finally:
        if fd is not None:
            os.close(fd)
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    cfg = Config(data, source=path)
    cfg.file_mode = mode
    return cfg
