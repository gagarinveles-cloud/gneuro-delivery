import json
import os
import socket
import stat
import tempfile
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
        if not isinstance(data, dict):
            raise AuthError("invalid_session_schema")
        access = data.get("access_token")
        refresh = data.get("refresh_token")
        expires = data.get("expires_at")
        user_id = data.get("user_id")
        aal = data.get("aal")
        if not isinstance(access, str) or not access:
            raise AuthError("invalid_session_access_token")
        if refresh is not None and (not isinstance(refresh, str) or not refresh):
            raise AuthError("invalid_session_refresh_token")
        if isinstance(expires, bool) or not isinstance(expires, (int, float)) or expires <= 0:
            raise AuthError("invalid_session_expiry")
        if user_id is not None and not isinstance(user_id, str):
            raise AuthError("invalid_session_user_id")
        if aal is not None and not isinstance(aal, str):
            raise AuthError("invalid_session_aal")
        return cls(access, refresh, expires, user_id, aal)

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
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise AuthError("timeout: %s" % (str(reason) or "request timed out"))
        raise AuthError("network: %s" % reason)
    except (TimeoutError, socket.timeout) as exc:
        raise AuthError("timeout: %s" % (str(exc) or "request timed out"))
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
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return None
            if stat.S_IMODE(st.st_mode) & 0o077:
                return None
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = None
                data = json.load(handle)
            self.session = Session.from_json(data)
            return self.session
        except (OSError, ValueError, AuthError):
            return None
        finally:
            if fd is not None:
                os.close(fd)

    def save(self):
        if not self.session:
            return
        self.cfg.ensure_state_dir()
        path = self.cfg.session_path
        fd, tmp = tempfile.mkstemp(prefix=".session-", dir=self.cfg.state_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = None
                json.dump(self.session.to_json(), handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(tmp)
            except FileNotFoundError:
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
