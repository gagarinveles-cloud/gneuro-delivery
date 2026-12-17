import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from gneuro.outbox import OutboxError, ResultOutbox


class TestResultOutbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.outbox = ResultOutbox(os.path.join(self.tmp, "state"))

    def item(self, lease="2026-12-17T18:00:00+00:00"):
        return {
            "command_id": "11111111-2222-3333-4444-555555555555",
            "claim_token": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "status": "done",
            "result": {"ok": True},
            "lease_expires_at": lease,
        }

    def test_exclusive_agent_process_lock(self):
        other = ResultOutbox(self.outbox.state_dir)
        self.outbox.acquire_instance_lock()
        with self.assertRaisesRegex(OutboxError, "agent_already_running"):
            other.acquire_instance_lock()
        self.outbox.release_instance_lock()
        other.acquire_instance_lock()
        other.release_instance_lock()

    def test_lock_rejects_symlink(self):
        os.makedirs(self.outbox.state_dir, mode=0o700)
        target = os.path.join(self.tmp, "lock-target")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("not a lock")
        os.chmod(target, 0o600)
        os.symlink(target, self.outbox.lock_path)
        with self.assertRaises(OutboxError):
            self.outbox.acquire_instance_lock()

    def test_round_trip_postgres_timestamptz(self):
        item = self.item()
        self.outbox.save(item)
        loaded = self.outbox.load()
        self.assertEqual(loaded, item)
        self.assertGreater(self.outbox.lease_expiry(loaded), 0)

    def test_accepts_utc_z_timestamp(self):
        self.assertGreater(
            self.outbox.lease_expiry(self.item("2026-12-17T18:00:00Z")), 0
        )

    def test_rejects_timezone_naive_timestamp(self):
        with self.assertRaises(OutboxError):
            self.outbox.lease_expiry(self.item("2026-12-17T18:00:00"))

    def test_accepts_legacy_numeric_timestamp(self):
        self.assertEqual(
            self.outbox.lease_expiry(self.item(1234)), 1234.0
        )

    def test_state_directory_and_file_permissions(self):
        self.outbox.save(self.item())
        self.assertEqual(os.stat(self.outbox.state_dir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.outbox.path).st_mode & 0o777, 0o600)

    def test_rejects_symlink_outbox(self):
        os.makedirs(self.outbox.state_dir, mode=0o700)
        target = os.path.join(self.tmp, "target.json")
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(self.item(), handle)
        os.chmod(target, 0o600)
        os.symlink(target, self.outbox.path)
        with self.assertRaises(OutboxError):
            self.outbox.load()

    def test_quarantine_clears_pending_file(self):
        item = self.item()
        self.outbox.save(item)
        self.outbox.quarantine_expired(item)
        self.assertIsNone(self.outbox.load())
        self.assertTrue(os.path.isfile(self.outbox.expired_path_for(item)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
