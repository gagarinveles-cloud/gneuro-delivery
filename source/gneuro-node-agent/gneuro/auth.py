import json
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode

TIMEOUT = 30


class AuthError(Exception):
    pass


class Session(object):
    def __init__(self, access_token, refresh_token, expires_at, user_id=None, aal=None):
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.expires_at = expires_at
        self.user_id = user_id
        self.aal = aal

    def to_json(self):
        return {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_at": self.expires_at,
            "user_id": self.user_id,
            "aal": self.aal,
        }

    @classmethod
    def from_json(cls, data):
        return cls(
            data.get("access_token"),
            data.get("refresh_token"),
            data.get("expires_at") or 0,
            data.get("user_id"),
            data.get("aal"),
        )

    @property
    def expired(self):
        return not self.expires_at or self.expires_at - 60 <= time.time()


def _post(url, payload, headers=None, timeout=TIMEOUT):
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:400]
        raise AuthError("http_%s: %s" % (exc.code, detail))
    except urllib.error.URLError as exc:
        raise AuthError("network: %s" % exc.reason)
    try:
        return json.loads(raw)
    except ValueError:
        raise AuthError("invalid_json_from_auth")


def _parse(payload, aal=None):
    if not isinstance(payload, dict) or not payload.get("access_token"):
        raise AuthError("no_access_token_in_response")
    expires_in = payload.get("expires_in") or 3600
    return Session(
        payload["access_token"],
        payload.get("refresh_token"),
        int(time.time()) + int(expires_in),
        (payload.get("user") or {}).get("id"),
        aal or "aal1",
    )


class Auth(object):
    """Парольный вход + ротация refresh-токена. Хранит сессию в файле 0600."""

    def __init__(self, cfg, opener=None):
        self.cfg = cfg
        self._open = opener or _post
        self.session = None

    @property
    def base(self):
        return self.cfg.supabase_url + "/auth/v1"

    def _headers(self):
        return {"apikey": self.cfg.anon_key}

    def sign_in(self):
        payload = self._open(
            self.base + "/token?" + urlencode({"grant_type": "password"}),
            {"email": self.cfg.email, "password": self.cfg.password},
            self._headers(),
        )
        self.session = _parse(payload)
        return self.session

    def refresh(self):
        if not self.session or not self.session.refresh_token:
            return self.sign_in()
        payload = self._open(
            self.base + "/token?" + urlencode({"grant_type": "refresh_token"}),
            {"refresh_token": self.session.refresh_token},
            self._headers(),
        )
        new = _parse(payload, aal=self.session.aal)
        # Ротация: старый refresh_token больше не действителен.
        self.session = new
        self.save()
        return new

    def load(self):
        path = self.cfg.session_path
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return None
        self.session = Session.from_json(data)
        return self.session

    def save(self):
        if not self.session:
            return
        self.cfg.ensure_state_dir()
        path = self.cfg.session_path
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(self.session.to_json(), handle)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def ensure(self):
        """Гарантирует валидный access_token."""
        if self.session is None:
            self.load()
        if self.session is None:
            self.sign_in()
        elif self.session.expired:
            self.refresh()
        self.save()
        return self.session

    def elevate_mfa(self):
        """Поднимает сессию до aal2 кодом TOTP. Нужен только если у узла включена MFA."""
        if not self.cfg.totp_secret:
            raise AuthError("mfa_not_configured")
        from . import totp as totp_mod

        token = self.ensure().access_token
        factors = self._open(
            self.base + "/factors",
            {},
            {"apikey": self.cfg.anon_key, "Authorization": "Bearer " + token},
        )
        items = factors if isinstance(factors, list) else factors.get("all") or []
        verified = [f for f in items if f.get("status") == "verified"]
        if not verified:
            raise AuthError("no_verified_mfa_factor")
        factor_id = verified[0]["id"]
        headers = {"apikey": self.cfg.anon_key, "Authorization": "Bearer " + token}
        challenge = self._open(
            self.base + "/factors/%s/challenge" % factor_id, {}, headers
        )
        code = totp_mod.totp(self.cfg.totp_secret)
        payload = self._open(
            self.base + "/factors/%s/verify" % factor_id,
            {"challenge_id": challenge.get("id"), "code": code},
            headers,
        )
        self.session = _parse(payload, aal="aal2")
        self.save()
        return self.session
