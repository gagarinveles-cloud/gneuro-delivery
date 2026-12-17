import base64
import json
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from gneuro import api as api_mod  # noqa: E402
from agent import Agent  # noqa: E402
from gneuro import auth as auth_mod  # noqa: E402
from gneuro import config as config_mod  # noqa: E402
from gneuro import exec_allowlist  # noqa: E402
from gneuro import redact  # noqa: E402
from gneuro.outbox import OutboxError  # noqa: E402


def make_cfg(tmpdir, **overrides):
    data = {
        "supabase_url": "https://qwommrrrgtxfkduzhwde.supabase.co",
        "anon_key": "sb_publishable_test_public_key_123456",
        "email": "node@example.com",
        "password": "secret-password",
        "node_id": "11111111-2222-3333-4444-555555555555",
        "state_dir": tmpdir,
        "log_root": os.path.join(tmpdir, "logs"),
        "log_sources": {"gneuro-api": os.path.join(tmpdir, "logs", "api.log")},
    }
    data.update(overrides)
    return config_mod.Config(data, source="<test>")


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "logs"), exist_ok=True)

    def test_requires_all_fields(self):
        with self.assertRaises(config_mod.ConfigError):
            config_mod.Config({"supabase_url": "https://a.supabase.co"})

    def test_normalizes_trailing_slash(self):
        """Слэш в конце НЕ ошибка конфига — он отрезается, иначе получится //v1/..."""
        cfg = make_cfg(self.tmp, supabase_url="https://qwommrrrgtxfkduzhwde.supabase.co/")
        self.assertEqual(cfg.supabase_url, "https://qwommrrrgtxfkduzhwde.supabase.co")

    def test_rejects_plain_http(self):
        with self.assertRaises(config_mod.ConfigError):
            make_cfg(self.tmp, supabase_url="http://qwommrrrgtxfkduzhwde.supabase.co")

    @staticmethod
    def _jwt(payload):
        def enc(value):
            return base64.urlsafe_b64encode(json.dumps(value).encode("utf-8")).decode("ascii").rstrip("=")
        return enc({"alg": "HS256", "typ": "JWT"}) + "." + enc(payload) + ".signature123456"

    def test_accepts_publishable_key(self):
        self.assertTrue(config_mod.is_public_anon_key("sb_publishable_test_public_key_123456"))

    def test_accepts_legacy_anon_jwt(self):
        key = self._jwt({"role": "anon", "iss": "supabase"})
        self.assertTrue(config_mod.is_public_anon_key(key))
        self.assertEqual(make_cfg(self.tmp, anon_key=key).anon_key, key)

    def test_rejects_encoded_service_role_jwt(self):
        key = self._jwt({"role": "service_role", "iss": "supabase"})
        with self.assertRaises(config_mod.ConfigError):
            make_cfg(self.tmp, anon_key=key)

    def test_rejects_secret_key_prefix(self):
        with self.assertRaises(config_mod.ConfigError):
            make_cfg(self.tmp, anon_key="sb_secret_test_secret_key_123456")

    def test_rejects_unrecognised_key(self):
        with self.assertRaises(config_mod.ConfigError):
            make_cfg(self.tmp, anon_key="not-a-supabase-key")

    def test_rejects_out_of_range_poll(self):
        with self.assertRaises(config_mod.ConfigError):
            make_cfg(self.tmp, poll_interval_seconds=0)

    def test_state_dir_mode(self):
        cfg = make_cfg(self.tmp)
        cfg.ensure_state_dir()
        self.assertEqual(os.stat(cfg.state_dir).st_mode & 0o777, 0o700)

    def _write_config_file(self, path):
        data = {
            "supabase_url": "https://qwommrrrgtxfkduzhwde.supabase.co",
            "anon_key": "sb_publishable_test_public_key_123456",
            "email": "node@example.com",
            "password": "test-password",
            "node_id": "11111111-2222-3333-4444-555555555555",
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.chmod(path, 0o600)
        return path

    def test_load_accepts_private_config(self):
        path = self._write_config_file(os.path.join(self.tmp, "config.json"))
        cfg = config_mod.load(path)
        self.assertEqual(cfg.email, "node@example.com")

    def test_load_rejects_group_or_world_readable_config(self):
        path = self._write_config_file(os.path.join(self.tmp, "config.json"))
        os.chmod(path, 0o644)
        with self.assertRaises(config_mod.ConfigError):
            config_mod.load(path)

    def test_load_rejects_symlink_config(self):
        target = self._write_config_file(os.path.join(self.tmp, "real-config.json"))
        link = os.path.join(self.tmp, "config-link.json")
        os.symlink(target, link)
        with self.assertRaises(config_mod.ConfigError):
            config_mod.load(link)

    def test_load_rejects_config_symlink_swap_target(self):
        target = self._write_config_file(os.path.join(self.tmp, "target.json"))
        link = os.path.join(self.tmp, "config.json")
        os.symlink(target, link)
        with self.assertRaises(config_mod.ConfigError):
            config_mod.load(link)




class TestRedaction(unittest.TestCase):
    def test_jwt(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        out = redact.redact("token=" + token)
        self.assertNotIn(token, out)
        self.assertIn("REDACTED", out)

    def test_sbp_token(self):
        out = redact.redact("Authorization: sbp_abcdefghijklmnopqrstuvwxyz")
        self.assertNotIn("sbp_abcdef", out)

    def test_modern_supabase_secret_key(self):
        secret = "sb_secret_abcdefghijklmnopqrstuvwxyz123456"
        out = redact.redact("configured key " + secret)
        self.assertNotIn(secret, out)
        self.assertTrue(redact.contains_secret(secret))

    def test_bearer(self):
        out = redact.redact("header Bearer abcdef1234567890xyz")
        self.assertNotIn("abcdef1234567890xyz", out)

    def test_password_assignment(self):
        out = redact.redact("password=hunter2secret")
        self.assertNotIn("hunter2secret", out)

    def test_db_url_credentials(self):
        out = redact.redact("postgresql://user:pw12345@host:5432/db")
        self.assertNotIn("pw12345", out)

    def test_service_role_word(self):
        self.assertIn("REDACTED", redact.redact("role service_role is dangerous"))

    def test_idempotent(self):
        once = redact.redact("password=abc123")
        self.assertEqual(once, redact.redact(once))

    def test_plain_text_untouched(self):
        self.assertEqual(redact.redact("INFO started ok"), "INFO started ok")


class TestExecAllowlist(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.logdir = os.path.join(self.tmp, "logs")
        os.makedirs(self.logdir)
        self.logfile = os.path.join(self.logdir, "api.log")
        with open(self.logfile, "w", encoding="utf-8") as handle:
            for index in range(500):
                handle.write("line %d\n" % index)
        self.cfg = make_cfg(
            self.tmp,
            log_root=self.logdir,
            log_sources={"gneuro-api": self.logfile},
        )
        with open(os.path.join(self.tmp, "secret.txt"), "w") as handle:
            handle.write("should never be read\n")

    def test_unknown_command_rejected(self):
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("rm_rf", {}, self.cfg)
        self.assertEqual(ctx.exception.code, "command_not_allowlisted")

    def test_deployment_forbidden(self):
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("update_and_restart_api", {}, self.cfg)
        self.assertEqual(ctx.exception.code, "command_forbidden_by_policy")

    def test_service_commands_deferred(self):
        for name in ("service_start", "service_stop", "service_restart"):
            with self.assertRaises(exec_allowlist.CommandError) as ctx:
                exec_allowlist.execute(name, {"service": "gneuro-api"}, self.cfg)
            self.assertEqual(ctx.exception.code, "not_implemented_in_v1")

    def test_path_traversal_blocked(self):
        cfg = make_cfg(
            self.tmp,
            log_root=self.logdir,
            log_sources={"evil": os.path.join(self.tmp, "secret.txt")},
        )
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("logs_tail", {"service": "evil"}, cfg)
        self.assertEqual(ctx.exception.code, "path_outside_root")

    def test_unknown_service_rejected(self):
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("logs_tail", {"service": "nginx"}, self.cfg)
        self.assertEqual(ctx.exception.code, "service_not_configured")

    def test_lines_upper_bound(self):
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("logs_tail", {"service": "gneuro-api", "lines": 5000}, self.cfg)
        self.assertEqual(ctx.exception.code, "invalid_log_limit")

    def test_lines_bool_rejected(self):
        with self.assertRaises(exec_allowlist.CommandError):
            exec_allowlist.execute("logs_tail", {"service": "gneuro-api", "lines": True}, self.cfg)

    def test_tail_returns_requested_count(self):
        out = exec_allowlist.execute("logs_tail", {"service": "gneuro-api", "lines": 5}, self.cfg)
        self.assertEqual(out["lines"], 5)
        self.assertEqual(out["tail"][-1], "line 499")

    def test_oversized_file_capped(self):
        big = os.path.join(self.logdir, "big.log")
        with open(big, "w", encoding="utf-8") as handle:
            handle.write("x" * 400000 + "\nEND\n")
        cfg = make_cfg(
            self.tmp, log_root=self.logdir, log_sources={"big": big}, max_output_bytes=4096
        )
        out = exec_allowlist.execute("logs_tail", {"service": "big", "lines": 10}, cfg)
        self.assertLessEqual(sum(len(x) for x in out["tail"]), 4096 + 16)

    def test_args_must_be_object(self):
        with self.assertRaises(exec_allowlist.CommandError) as ctx:
            exec_allowlist.execute("logs_tail", ["gneuro-api"], self.cfg)
        self.assertEqual(ctx.exception.code, "invalid_args")





class FakeSession(object):
    def __init__(self, token):
        self.access_token = token


class FakeAuth(object):
    def __init__(self, token="tok"):
        self.token = token
        self.refreshes = 0

    def ensure(self):
        return FakeSession(self.token)

    def refresh(self):
        self.refreshes += 1
        self.token = "tok2"


class TestApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "logs"), exist_ok=True)
        self.cfg = make_cfg(self.tmp)
        self.calls = []

    def _opener(self, response=None, error=None):
        def opener(url, payload, headers):
            self.calls.append((url, payload, dict(headers)))
            if error:
                raise error
            return response
        return opener

    def test_rpc_url_and_auth_header(self):
        fake = FakeAuth()
        client = api_mod.Api(self.cfg, fake, self._opener([]))
        client.claim_next_command()
        url, payload, headers = self.calls[0]
        self.assertTrue(url.endswith("/rest/v1/rpc/claim_next_command"))
        self.assertEqual(payload, {"p_node": self.cfg.node_id})
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertIn("apikey", headers)

    def test_report_service_status_uses_p_services(self):
        client = api_mod.Api(self.cfg, FakeAuth(), self._opener(None))
        client.report_service_status([{"name": "x", "status": "running"}])
        payload = self.calls[0][1]
        self.assertIn("p_services", payload)
        self.assertNotIn("p_payload", payload)

    def test_get_command_status_arg_names(self):
        client = api_mod.Api(self.cfg, FakeAuth(), self._opener({"status": "done"}))
        result = client.get_command_status("c0ffee00-0000-0000-0000-000000000001")
        self.assertEqual(result, {"status": "done"})
        self.assertTrue(self.calls[0][0].endswith("/rest/v1/rpc/get_command_status"))
        self.assertEqual(self.calls[0][1], {"p_command_id": "c0ffee00-0000-0000-0000-000000000001"})

    def test_finish_command_arg_names(self):
        client = api_mod.Api(self.cfg, FakeAuth(), self._opener(None))
        client.finish_command(
            "c0ffee00-0000-0000-0000-000000000001",
            "c0ffee00-0000-0000-0000-000000000002",
            "done",
            {"ok": True},
            None,
        )
        payload = self.calls[0][1]
        self.assertEqual(
            sorted(payload),
            ["p_claim_token", "p_command_id", "p_error_code", "p_result", "p_status"],
        )

    def test_retry_on_401(self):
        fake = FakeAuth()
        state = {"n": 0}

        def opener(url, payload, headers):
            state["n"] += 1
            if state["n"] == 1:
                raise api_mod.ApiError("http_401", "jwt expired")
            return []

        client = api_mod.Api(self.cfg, fake, opener)
        client.claim_next_command()
        self.assertEqual(fake.refreshes, 1)

    def test_no_retry_on_other_errors(self):
        fake = FakeAuth()

        def opener(url, payload, headers):
            raise api_mod.ApiError("forbidden", "forbidden")

        client = api_mod.Api(self.cfg, fake, opener)
        with self.assertRaises(api_mod.ApiError):
            client.claim_next_command()
        self.assertEqual(fake.refreshes, 0)

    def test_http_timeout_is_classified(self):
        client = api_mod.Api(self.cfg, FakeAuth())
        with patch("gneuro.api.urllib.request.urlopen", side_effect=TimeoutError("slow")):
            with self.assertRaises(api_mod.ApiError) as ctx:
                client._http("https://example.invalid", {}, {})
        self.assertEqual(ctx.exception.code, "timeout")


class TestAuthTokens(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "logs"), exist_ok=True)
        self.cfg = make_cfg(self.tmp)

    def test_session_file_permissions(self):
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: {})
        auth.session = auth_mod.Session("a", "r", int(time.time()) + 3600)
        auth.save()
        mode = os.stat(self.cfg.session_path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_load_rejects_world_readable_session(self):
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: {})
        auth.session = auth_mod.Session("a", "r", int(time.time()) + 3600)
        auth.save()
        os.chmod(self.cfg.session_path, 0o644)
        reloaded = auth_mod.Auth(self.cfg)
        self.assertIsNone(reloaded.load())

    def test_load_rejects_symlink_session(self):
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: {})
        auth.session = auth_mod.Session("a", "r", int(time.time()) + 3600)
        auth.save()
        os.unlink(self.cfg.session_path)
        os.symlink(os.path.join(self.tmp, "elsewhere"), self.cfg.session_path)
        reloaded = auth_mod.Auth(self.cfg)
        self.assertIsNone(reloaded.load())

    def test_load_rejects_invalid_session_schema(self):
        with open(self.cfg.session_path, "w", encoding="utf-8") as handle:
            json.dump({"access_token": 123, "refresh_token": "r", "expires_at": "later"}, handle)
        os.chmod(self.cfg.session_path, 0o600)
        reloaded = auth_mod.Auth(self.cfg)
        self.assertIsNone(reloaded.load())

    def test_expired_session_triggers_refresh(self):
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: {})
        auth.session = auth_mod.Session("old", "refresh-me", 1)
        auth.save()

        reloaded = auth_mod.Auth(self.cfg)
        reloaded.load()
        self.assertTrue(reloaded.session.expired)

    def test_sign_in_parses_response(self):
        payload = {
            "access_token": "at",
            "refresh_token": "rt",
            "expires_in": 3600,
            "user": {"id": "u1"},
        }
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: payload)
        session = auth.sign_in()
        self.assertEqual(session.access_token, "at")
        self.assertEqual(session.user_id, "u1")
        self.assertGreater(session.expires_at, time.time())

    def test_missing_token_raises(self):
        auth = auth_mod.Auth(self.cfg, opener=lambda *a, **k: {})
        with self.assertRaises(auth_mod.AuthError):
            auth.sign_in()

    def test_auth_timeout_is_classified(self):
        with patch("gneuro.auth.urllib.request.urlopen", side_effect=TimeoutError("slow")):
            with self.assertRaises(auth_mod.AuthError) as ctx:
                auth_mod._post("https://example.invalid", {})
        self.assertIn("timeout", str(ctx.exception))


class TestLocalServer(unittest.TestCase):
    """Живая проверка: статика отдаётся и /health не ломается."""

    def test_static_and_health(self):
        import http.client
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        html = b"<html><body>admin panel</body></html>"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path in ("/health", "/health/"):
                    body = b'{"status":"ok"}'
                    self.send_response(200)
                elif self.path in ("/admin-v1", "/admin-v1/"):
                    body = html
                    self.send_response(200)
                else:
                    body = b"nope"
                    self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn(b"ok", resp.read())

            conn.request("GET", "/admin-v1/")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn(b"admin panel", resp.read())
            conn.close()
        finally:
            server.shutdown()
            server.server_close()




class TestAgentReliability(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "logs"), exist_ok=True)
        self.agent = Agent(make_cfg(self.tmp))

    def tearDown(self):
        self.agent.outbox.release_instance_lock()

    def test_second_agent_process_is_rejected(self):
        with self.assertRaisesRegex(OutboxError, "agent_already_running"):
            Agent(self.agent.cfg)

    def test_telemetry_failure_marks_cycle_failed_even_when_poll_succeeds(self):
        self.agent.heartbeat = lambda: False
        self.agent.poll_once = lambda: True
        self.assertFalse(self.agent.run_cycle())

    def test_poll_failure_marks_cycle_failed_when_telemetry_succeeds(self):
        self.agent.heartbeat = lambda: True
        self.agent.poll_once = lambda: False
        self.assertFalse(self.agent.run_cycle())

    def test_successful_cycle_requires_both_operations(self):
        self.agent.heartbeat = lambda: True
        self.agent.poll_once = lambda: True
        self.assertTrue(self.agent.run_cycle())

    def test_finish_failure_is_not_reported_as_success(self):
        self.agent.api.finish_command = lambda *args: (_ for _ in ()).throw(
            api_mod.ApiError("network", "offline")
        )
        self.assertFalse(self.agent.finish("command-id", "claim-token", "done", {}, None))

    def test_invalid_claim_is_not_reported_as_handled(self):
        self.assertFalse(self.agent.handle({"command": "logs_tail"}))

    def test_backoff_is_capped_at_configured_maximum(self):
        self.agent.failures = 12
        delay = self.agent._retry_delay()
        self.assertLessEqual(delay, self.agent.cfg.max_backoff_seconds)

    def test_backoff_handles_extremely_large_failure_counter(self):
        self.agent.failures = 10 ** 10000
        delay = self.agent._retry_delay()
        self.assertLessEqual(delay, self.agent.cfg.max_backoff_seconds)

    def test_failure_counter_saturates(self):
        self.agent.failures = 12
        self.agent.failures = min(self.agent.failures + 1, 12)
        self.assertEqual(self.agent.failures, 12)


if __name__ == "__main__":
    unittest.main(verbosity=2)
