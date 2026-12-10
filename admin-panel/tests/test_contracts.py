"""Static contract tests for the Admin Panel's database access boundaries.

These tests do not replace browser/authenticated integration tests. They guard
against reintroducing direct reads on tables that intentionally expose data
only through narrowly scoped SECURITY DEFINER RPCs.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "admin-v1" / "app.js").read_text(encoding="utf-8")
NODES_MIGRATION = (
    ROOT.parent
    / "database-review"
    / "20261210003000_add_get_nodes_rpc.sql"
).read_text(encoding="utf-8")


class AdminPanelContractTests(unittest.TestCase):
    def test_restricted_tables_are_not_read_directly(self):
        for table in ("nodes", "commands", "agent_messages", "access_agents"):
            with self.subTest(table=table):
                self.assertIsNone(
                    re.search(r"\\bq\\(\\s*['\\\"]" + table + r"['\\\"]", APP),
                    msg=f"{table} must be read through an authorized RPC",
                )

    def test_node_inventory_uses_role_checked_rpc(self):
        self.assertIn("rpc('get_nodes', {})", APP)
        self.assertIn("gneuro_private.has_role('viewer')", NODES_MIGRATION)
        self.assertIn("auth.uid() IS NULL", NODES_MIGRATION)
        self.assertIn("SECURITY DEFINER", NODES_MIGRATION)
        self.assertIn("SET search_path TO ''", NODES_MIGRATION)
        self.assertIn("REVOKE ALL ON FUNCTION public.get_nodes() FROM PUBLIC, anon", NODES_MIGRATION)
        self.assertIn("GRANT EXECUTE ON FUNCTION public.get_nodes() TO authenticated", NODES_MIGRATION)

    def test_command_and_agent_message_reads_use_rpc(self):
        self.assertIn("rpc('get_recent_commands'", APP)
        self.assertIn("rpc('get_agent_messages'", APP)

    def test_public_key_validation_rejects_secret_keys(self):
        self.assertIn("function isPublicAnonKey(key)", APP)
        self.assertIn("claims.role === 'anon'", APP)
        self.assertIn("Secret/service_role ключи запрещены", APP)

    def test_mfa_assurance_failure_is_fail_closed(self):
        self.assertIn("Не удалось проверить MFA", APP)
        self.assertIn("$('mfaBtn').disabled = true", APP)
        self.assertIn("$('mfaBtn').dataset.mode = 'blocked'", APP)


if __name__ == "__main__":
    unittest.main(verbosity=2)
