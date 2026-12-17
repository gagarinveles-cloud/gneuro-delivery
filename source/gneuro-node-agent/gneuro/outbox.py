"""Crash-safe single-command result outbox for the Node Agent.

The agent is single-instance. The outbox stores one already-executed result
until finish_command is acknowledged or its DB lease expires.
"""
import errno
import fcntl
import hashlib
import json
import os
import stat
import tempfile
import time
from datetime import datetime


class OutboxError(Exception):
    pass


class ResultOutbox(object):
    def __init__(self, state_dir):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "pending-result.json")
        self.lock_path = os.path.join(state_dir, "agent.lock")
        self._lock_fd = None

    def acquire_instance_lock(self):
        """Hold an advisory lock for the lifetime of this agent process."""
        self._ensure_dir()
        if self._lock_fd is not None:
            return
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise OutboxError("agent_lock_unavailable: %s" % exc)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OutboxError("agent_lock_not_regular_file")
            if hasattr(os, "getuid") and info.st_uid != os.getuid():
                raise OutboxError("agent_lock_wrong_owner")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise OutboxError("agent_lock_permissions_too_open")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    raise OutboxError("agent_already_running")
                raise
            self._lock_fd = fd
            fd = None
        finally:
            if fd is not None:
                os.close(fd)

    def release_instance_lock(self):
        if self._lock_fd is None:
            return
        fd, self._lock_fd = self._lock_fd, None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def expired_path_for(self, item):
        command_id = str(item.get("command_id", ""))
        digest = hashlib.sha256(command_id.encode("utf-8")).hexdigest()[:20]
        return os.path.join(self.state_dir, "expired-result-%s.json" % digest)

    def _ensure_dir(self):
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        os.chmod(self.state_dir, 0o700)

    def load(self):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise OutboxError("outbox_unavailable: %s" % exc)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OutboxError("outbox_not_regular_file")
            if hasattr(os, "getuid") and info.st_uid != os.getuid():
                raise OutboxError("outbox_wrong_owner")
            if stat.S_IMODE(info.st_mode) & 0o077:
                raise OutboxError("outbox_permissions_too_open")
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = None
                item = json.load(handle)
        except (ValueError, OSError) as exc:
            raise OutboxError("outbox_corrupt: %s" % exc)
        finally:
            if fd is not None:
                os.close(fd)
        required = ("command_id", "claim_token", "status", "result", "lease_expires_at")
        if not isinstance(item, dict) or any(key not in item for key in required):
            raise OutboxError("outbox_invalid_schema")
        if item["status"] not in ("done", "failed") or not isinstance(item["result"], dict):
            raise OutboxError("outbox_invalid_payload")
        self.lease_expiry(item)
        return item

    @staticmethod
    def lease_expiry(item):
        value = item.get("lease_expires_at")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                raise OutboxError("outbox_invalid_lease")
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise OutboxError("outbox_lease_must_be_timezone_aware")
            return parsed.timestamp()
        raise OutboxError("outbox_invalid_lease")

    def save(self, item):
        self._ensure_dir()
        fd, tmp = tempfile.mkstemp(prefix=".pending-result-", dir=self.state_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = None
                json.dump(item, handle, ensure_ascii=False, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
            dir_fd = os.open(self.state_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass

    def clear(self):
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            return
        dir_fd = os.open(self.state_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def quarantine_expired(self, item):
        """Keep an audit copy; never re-execute or resubmit an expired claim."""
        self._ensure_dir()
        fd, tmp = tempfile.mkstemp(prefix=".expired-result-", dir=self.state_dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                fd = None
                json.dump(item, handle, ensure_ascii=False, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.expired_path_for(item))
            self.clear()
        finally:
            if fd is not None:
                os.close(fd)
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
