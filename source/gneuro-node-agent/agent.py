#!/usr/bin/env python3
"""G-NEURO Termux Node Agent — точка входа.

Команды:
    selftest  — проверка конфига и синтаксиса без сети
    once      — один цикл: heartbeat + один claim + finish
    run       — постоянный цикл с backoff
"""

import argparse
import json
import logging
import os
import random
import sys
import time

from gneuro import api as api_mod
from gneuro import auth as auth_mod
from gneuro import config as config_mod
from gneuro import exec_allowlist
from gneuro import redact
from gneuro import telemetry
from gneuro.outbox import OutboxError, ResultOutbox

LOG = logging.getLogger("gneuro-agent")


def setup_logging(verbose=False):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


def sanitize(value):
    """Прогоняет всё, что уходит в лог и в result, через redaction."""
    if isinstance(value, str):
        return redact.redact(value)
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, dict):
        return {key: sanitize(item) for key, item in value.items()}
    return value


class Agent(object):
    def __init__(self, cfg):
        self.cfg = cfg
        self.auth = auth_mod.Auth(cfg)
        self.api = api_mod.Api(cfg, self.auth)
        self.outbox = ResultOutbox(cfg.state_dir)
        self.outbox.acquire_instance_lock()
        self.failures = 0

    # --- один цикл ---

    def heartbeat(self):
        payload = sanitize(telemetry.collect(os.path.expanduser("~/gneuro")))
        try:
            self.api.report_node_telemetry(payload)
            LOG.debug("telemetry ok: %s", sorted(payload.keys()))
            return True
        except api_mod.ApiError as exc:
            LOG.warning("telemetry failed: %s %s", exc.code, redact.redact(exc.message))
            return False

    def poll_once(self):
        if not self.flush_outbox():
            return False
        try:
            claimed = self.api.claim_next_command()
        except api_mod.ApiError as exc:
            LOG.warning("claim failed: %s %s", exc.code, redact.redact(exc.message))
            return False
        if not claimed:
            LOG.debug("no commands")
            return True
        if not isinstance(claimed, dict):
            LOG.error("claim returned unexpected type: %s" % type(claimed).__name__)
            return False
        return self.handle(claimed)

    def handle(self, claimed):
        command_id = claimed.get("command_id")
        claim_token = claimed.get("claim_token")
        command = claimed.get("command")
        args = claimed.get("args") or {}

        if not command_id or not claim_token:
            LOG.error("claim missing command_id/claim_token; ignoring")
            return False

        LOG.info("claimed %s (%s)", command, command_id)
        started = time.time()
        try:
            result = exec_allowlist.execute(command, args, self.cfg)
            result = sanitize(result)
            result["agent_version"] = __import__("gneuro").__version__
            result["duration_ms"] = int((time.time() - started) * 1000)
            return self.queue_finish(claimed, "done", result, None)
        except exec_allowlist.CommandError as exc:
            return self.queue_finish(
                claimed, "failed", {"error": exc.code}, exc.code[:100]
            )
        except Exception:  # noqa: BLE001 — агент не должен падать на одной команде
            LOG.exception("unexpected failure while executing %s", command)
            return self.queue_finish(
                claimed, "failed", {"error": "agent_internal_error"},
                "agent_internal_error",
            )

    def queue_finish(self, claimed, status, result, error_code):
        item = {
            "command_id": claimed.get("command_id"),
            "claim_token": claimed.get("claim_token"),
            "status": status,
            "result": sanitize(result),
            "error_code": error_code,
            "lease_expires_at": claimed.get("lease_expires_at"),
        }
        try:
            encoded = json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(encoded) > 60000:
                item["status"] = "failed"
                item["result"] = {
                    "error": "result_too_large",
                    "serialized_bytes": len(encoded),
                }
                item["error_code"] = "RESULT_TOO_LARGE"
            self.outbox.save(item)
        except (OutboxError, OSError, TypeError, ValueError) as exc:
            LOG.error("could not persist command result: %s", redact.redact(str(exc)))
            return False
        return self.flush_outbox()

    def flush_outbox(self):
        try:
            item = self.outbox.load()
        except OutboxError as exc:
            LOG.error("pending result outbox is unsafe or corrupt: %s", exc)
            return False
        if item is None:
            return True

        expired = self.outbox.lease_expiry(item) <= time.time()
        if not expired:
            try:
                self.api.finish_command(
                    item["command_id"], item["claim_token"], item["status"],
                    item["result"], item.get("error_code"),
                )
                self.outbox.clear()
                LOG.info("finished pending command %s", item["command_id"])
                return True
            except api_mod.ApiError as exc:
                LOG.warning(
                    "finish acknowledgement uncertain for %s: %s",
                    item["command_id"], exc.code,
                )

        try:
            state = self.api.get_command_status(item["command_id"])
        except api_mod.ApiError as exc:
            if expired:
                self.outbox.quarantine_expired(item)
                LOG.error(
                    "lease expired; status unavailable, result quarantined: %s",
                    exc.code,
                )
                return True
            LOG.warning("cannot reconcile pending result: %s", exc.code)
            return False

        status = state.get("status") if isinstance(state, dict) else None
        if status == item["status"] and status in ("done", "failed"):
            self.outbox.clear()
            LOG.info("database confirms command %s is %s", item["command_id"], status)
            return True
        if status in ("done", "failed", "interrupted", "expired", "cancelled") or expired:
            self.outbox.quarantine_expired(item)
            LOG.warning(
                "pending result for %s quarantined; database status=%s",
                item["command_id"], status,
            )
            return True
        return False

    def finish(self, command_id, claim_token, status, result, error_code):
        try:
            self.api.finish_command(command_id, claim_token, status, result, error_code)
            LOG.info("finished %s as %s", command_id, status)
            return True
        except api_mod.ApiError as exc:
            LOG.error(
                "finish_command rejected for %s: %s %s",
                command_id,
                exc.code,
                redact.redact(exc.message),
            )
            return False

    def run_cycle(self):
        """Выполняет heartbeat и polling; любая ошибка связи учитывается для backoff."""
        telemetry_ok = self.heartbeat()
        poll_ok = self.poll_once()
        return telemetry_ok and poll_ok

    # --- цикл ---

    def _retry_delay(self):
        # Ограничиваем показатель до вычисления степени: длительный outage
        # не должен создавать гигантское целое и нагружать интерпретатор.
        exponent = min(max(self.failures, 0), 12)
        base = min(
            self.cfg.max_backoff_seconds,
            max(self.cfg.poll_interval_seconds, 2 ** exponent),
        )
        jitter = random.random() * min(5.0, base * 0.2)
        return min(self.cfg.max_backoff_seconds, base + jitter)

    def run_forever(self):
        LOG.info("agent started, poll=%ss node=%s", self.cfg.poll_interval_seconds, self.cfg.node_id)
        while True:
            try:
                ok = self.run_cycle()
                self.failures = 0 if ok else min(self.failures + 1, 12)
                delay = self.cfg.poll_interval_seconds
            except auth_mod.AuthError as exc:
                LOG.error("auth error: %s", redact.redact(str(exc)))
                self.failures = min(self.failures + 1, 12)
                delay = 0
            except Exception:  # noqa: BLE001
                LOG.exception("loop error")
                self.failures = min(self.failures + 1, 12)
                delay = 0

            if self.failures:
                delay = self._retry_delay()
            LOG.debug("sleeping %.1fs (failures=%d)", delay, self.failures)
            time.sleep(delay)


# --- selftest ---

def selftest(cfg):
    """Проверки без обращения к сети. Возвращает код выхода."""
    problems = []

    if not cfg.node_id or len(cfg.node_id) != 36:
        problems.append("node_id does not look like a UUID")
    if not config_mod.is_public_anon_key(cfg.anon_key):
        problems.append("anon_key is not a recognised public Supabase key")

    for name, path in (cfg.log_sources or {}).items():
        resolved = os.path.realpath(os.path.expanduser(path))
        if not resolved.startswith(cfg.log_root + os.sep) and resolved != cfg.log_root:
            problems.append("log source %r resolves outside log_root" % name)
        elif not os.path.isfile(resolved):
            problems.append("log source %r not found: %s" % (name, resolved))

    sample = telemetry.collect(os.path.expanduser("~/gneuro"))
    if "reported_at" not in sample:
        problems.append("telemetry missing reported_at")

    try:
        exec_allowlist.execute("../etc/passwd", {}, cfg)
    except exec_allowlist.CommandError as exc:
        if exc.code != "command_not_allowlisted":
            problems.append("unknown command produced %r instead of command_not_allowlisted" % exc.code)
    else:
        problems.append("unknown command was NOT rejected")

    try:
        exec_allowlist.execute("update_and_restart_api", {}, cfg)
    except exec_allowlist.CommandError as exc:
        if exc.code != "command_forbidden_by_policy":
            problems.append("deployment command produced %r" % exc.code)
    else:
        problems.append("deployment command was NOT rejected")

    if problems:
        for item in problems:
            print("FAIL  " + item)
        return 1
    print("OK    config valid, policy fail-closed, telemetry collected")
    print("      cpu=%(cpu_percent)s mem=%(mem_percent)s disk=%(disk_percent)s" % {
        "cpu_percent": sample.get("cpu_percent"),
        "mem_percent": sample.get("mem_percent"),
        "disk_percent": sample.get("disk_percent"),
    })
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="G-NEURO Termux Node Agent")
    parser.add_argument("command", choices=("selftest", "once", "run"))
    parser.add_argument("--config", default="config.json")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)

    setup_logging(args.verbose)
    try:
        cfg = config_mod.load(args.config)
    except config_mod.ConfigError as exc:
        print("CONFIG ERROR: %s" % exc, file=sys.stderr)
        return 2

    if args.command == "selftest":
        return selftest(cfg)

    try:
        agent = Agent(cfg)
    except OutboxError as exc:
        LOG.error("agent startup blocked: %s", exc)
        return 3
    if args.command == "once":
        return 0 if agent.run_cycle() else 1

    agent.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
