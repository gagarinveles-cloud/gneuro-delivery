import re

MAX_SCAN = 200000

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_SBP = re.compile(r"\bsbp_[A-Za-z0-9]{16,}\b")
_SB_SECRET = re.compile(r"\bsb_secret_[A-Za-z0-9_-]{16,}\b")
_SK = re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{8,}\b")
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}")
_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization|refresh_token)"
    r"\s*[:=]\s*[^\s,;}]{3,}"
)
_ROLE = re.compile(r"\bservice_role\b")
_PW_URL = re.compile(r"://[^:/\s]+:[^@/\s]{3,}@")


class RULES(object):
    JWT = "[REDACTED_JWT]"
    SBP = "[REDACTED_SBP]"
    SB_SECRET = "[REDACTED_SUPABASE_SECRET]"
    SK = "[REDACTED_KEY]"
    BEARER = "Bearer [REDACTED]"
    ROLE = "[REDACTED_ROLE]"
    URL = "://[REDACTED]@"


def redact(text):
    """Убирает из строки всё, что похоже на секрет. Идемпотентна."""
    if text is None:
        return ""
    out = str(text)[:MAX_SCAN]
    out = _JWT.sub(RULES.JWT, out)
    out = _SBP.sub(RULES.SBP, out)
    out = _SB_SECRET.sub(RULES.SB_SECRET, out)
    out = _SK.sub(RULES.SK, out)
    out = _BEARER.sub(RULES.BEARER, out)
    out = _PW_URL.sub(RULES.URL, out)
    out = _ROLE.sub(RULES.ROLE, out)
    out = _ASSIGN.sub(lambda m: "%s=[REDACTED]" % m.group(1), out)
    return out


def contains_secret(text):
    """True, если в тексте остались следы секрета. Используется в тестах и self-check."""
    if not text:
        return False
    value = str(text)
    return bool(
        _JWT.search(value)
        or _SBP.search(value)
        or _SB_SECRET.search(value)
        or _SK.search(value)
        or _BEARER.search(value)
        or _ROLE.search(value)
        or _PW_URL.search(value)
    )
