import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from agent import Agent
from gneuro import api as api_mod
from gneuro import config as config_mod


def make_cfg(state_dir):
    return config_mod.Config({
        "supabase_url": "https://qwommrrrgtxfkduzhwde.supabase.co",
        "anon_key": "sb_publishable_test_public_key_123456",
        "email": "node@example.com",
        "password": "test-password",
        "node_id": "11111111-2222-3333-4444-555555555555",
        "state_dir": state_dir,
        "log_root": state_dir,
    })


class FakeApi(object):
    def __init__(self):
        self.claims = 0
        self.finishes = 0
        self.finish_args = []
        self.status = "running"
        self.fail_finish_once = False
        self.command = None

    def claim_next_command(self):
        self.claims += 1
        value = self.command
        self.command = None
        return value

    def finish_command(self, *args):
        self.finishes += 1
        self.finish_args.append(args)
        if self.fail_finish_once:
            self.fail_finish_once = False
            raise api_mod.ApiError("network", "response lost")

    def get_command_status(self, command_id):
        return {"id": command_id, "status": self.status}


class TestAgentOutbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.agent = Agent(make_cfg(self.tmp))
        self.api = FakeApi()
        self.agent.api = self.api

    def tearDown(self):
        self.agent.outbox.release_instance_lock()

    def claim(self):
        return {
            "command_id": "11111111-2222-3333-4444-555555555555",
            "claim_token": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "command": "logs_tail",
            "args": {},
            "lease_expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 120)),
        }

    def test_result_is_persisted_before_finish_and_flushed_after_restart(self):
        self.api.command = self.claim()
        self.api.fail_finish_once = True
        executions = []

        with patch("agent.exec_allowlist.execute", side_effect=lambda *a: executions.append(1) or {"tail": []}):
            self.assertFalse(self.agent.poll_once())
        self.assertEqual(len(executions), 1)
        self.assertIsNotNone(self.agent.outbox.load())
        self.assertEqual(self.api.claims, 1)

        self.agent.outbox.release_instance_lock()
        restarted = Agent(make_cfg(self.tmp))
        restarted.api = self.api
        with patch("agent.exec_allowlist.execute", side_effect=AssertionError("must not re-execute")):
            self.assertTrue(restarted.poll_once())
        self.assertEqual(len(executions), 1)
        self.assertIsNone(restarted.outbox.load())
        self.assertEqual(self.api.claims, 2)
        restarted.outbox.release_instance_lock()

    def test_lost_finish_response_reconciles_terminal_status(self):
        self.api.command = self.claim()
        self.api.fail_finish_once = True
        self.api.status = "done"
        with patch("agent.exec_allowlist.execute", return_value={"tail": []}):
            self.assertTrue(self.agent.poll_once())
        self.assertIsNone(self.agent.outbox.load())
        self.assertEqual(self.api.finishes, 1)

    def test_oversized_result_is_replaced_with_bounded_failure_receipt(self):
        self.api.command = self.claim()
        large = {"tail": ["x" * 70000]}
        with patch("agent.exec_allowlist.execute", return_value=large):
            self.assertTrue(self.agent.poll_once())
        self.assertIsNone(self.agent.outbox.load())
        self.assertEqual(self.api.finishes, 1)
        self.assertEqual(self.api.finish_args[0][2], "failed")
        self.assertEqual(self.api.finish_args[0][3]["error"], "result_too_large")
        self.assertEqual(self.api.finish_args[0][4], "RESULT_TOO_LARGE")

    def test_expired_lease_is_quarantined_without_reexecution(self):
        item = self.claim()
        item["lease_expires_at"] = "2000-01-01T00:00:00Z"
        self.agent.outbox.save({
            "command_id": item["command_id"],
            "claim_token": item["claim_token"],
            "status": "done",
            "result": {"tail": []},
            "lease_expires_at": item["lease_expires_at"],
        })
        self.api.status = "interrupted"
        with patch("agent.exec_allowlist.execute", side_effect=AssertionError("must not execute")):
            self.assertTrue(self.agent.poll_once())
        self.assertIsNone(self.agent.outbox.load())
        self.assertTrue(os.path.isfile(self.agent.outbox.expired_path_for({
            "command_id": item["command_id"],
        })))
        self.assertEqual(self.api.finishes, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
