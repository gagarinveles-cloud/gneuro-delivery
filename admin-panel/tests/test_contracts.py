"""Static contract tests for the Admin Panel database access boundaries."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "admin-v1" / "app.js").read_text(encoding="utf-8")
NODES_MIGRATION = (
    ROOT.parent / "database-review" / "20261210003000_add_get_nodes_rpc.sql"
).read_text(encoding="utf-8")
METRICS_MIGRATION = (
    ROOT.parent / "database-review" / "20261210003100_sample_node_metrics_for_7d.sql"
).read_text(encoding="utf-8")
ACCESS_FIX_MIGRATION = (
    ROOT.parent / "database-review" / "20261211000100_fix_access_agents_and_aal1_confirmations.sql"
).read_text(encoding="utf-8")
OWNER_BOOTSTRAP = (
    ROOT.parent / "database-review" / "BOOTSTRAP-FIRST-OWNER-PASSWORD-ONLY.sql"
).read_text(encoding="utf-8")
PASSWORD_ONLY_MIGRATION = (
    ROOT.parent / "database-review" / "20261210010000_password_only_auth.sql"
).read_text(encoding="utf-8")
MFA_MIGRATION = (
    ROOT.parent / "database-review" / "20261211055506_enforce_recent_totp_mfa.sql"
).read_text(encoding="utf-8")
ROLE_GATE_MIGRATION = (
    ROOT.parent / "database-review" / "20261211060000_require_aal2_for_privileged_role_reads.sql"
).read_text(encoding="utf-8")


class AdminPanelContractTests(unittest.TestCase):
    def test_restricted_tables_are_not_read_directly(self):
        for table in ("nodes", "commands", "agent_messages", "access_agents"):
            with self.subTest(table=table):
                self.assertNotIn("q('" + table + "'", APP)
                self.assertNotIn('q("' + table + '"', APP)

    def test_node_inventory_uses_role_checked_rpc(self):
        self.assertIn("rpc('get_nodes', {})", APP)
        self.assertIn("gneuro_private.has_role('viewer')", NODES_MIGRATION)
        self.assertIn("CASE WHEN gneuro_private.has_role('owner')", NODES_MIGRATION)
        self.assertIn("auth.uid() IS NULL", NODES_MIGRATION)
        self.assertIn("SECURITY DEFINER", NODES_MIGRATION)
        self.assertIn("SET search_path TO ''", NODES_MIGRATION)
        self.assertIn("REVOKE ALL ON FUNCTION public.get_nodes() FROM PUBLIC, anon", NODES_MIGRATION)
        self.assertIn("GRANT EXECUTE ON FUNCTION public.get_nodes() TO authenticated", NODES_MIGRATION)

    def test_metrics_sampling_preserves_rpc_defaults(self):
        self.assertIn("row_number()", METRICS_MIGRATION)
        self.assertIn("1440", METRICS_MIGRATION)
        self.assertIn("DEFAULT (pg_catalog.now() - interval '24 hours')", METRICS_MIGRATION)
        self.assertIn("DEFAULT 1440", METRICS_MIGRATION)
        self.assertIn("gneuro_private.has_role('viewer')", METRICS_MIGRATION)

    def test_access_agents_cast_and_aal1_confirmation_constraint(self):
        self.assertIn("u.email::text", ACCESS_FIX_MIGRATION)
        self.assertIn("auth.uid() IS NULL", ACCESS_FIX_MIGRATION)
        self.assertIn("CHECK (aal IN ('aal1','aal2'))", ACCESS_FIX_MIGRATION)

    def test_command_and_agent_message_reads_use_rpc(self):
        self.assertIn("rpc('get_recent_commands'", APP)
        self.assertIn("rpc('get_agent_messages'", APP)

    def test_realtime_and_historical_metrics_are_wired(self):
        for table in ("node_live", "services", "command_events"):
            self.assertIn("table: '" + table + "'", APP)
        self.assertIn("rpc('get_node_metrics'", APP)
        for period in ("1h", "24h", "7d"):
            self.assertIn("'" + period + "'", APP)

    def test_first_owner_bootstrap_is_guarded(self):
        self.assertIn("v_user_count <> 1", OWNER_BOOTSTRAP)
        self.assertIn("confirmed_at IS NOT NULL", OWNER_BOOTSTRAP)
        self.assertNotIn("factor_type", OWNER_BOOTSTRAP)
        self.assertNotIn("totp", OWNER_BOOTSTRAP.lower())
        self.assertIn("role = 'owner'", OWNER_BOOTSTRAP)
        self.assertIn("INSERT INTO public.user_roles", OWNER_BOOTSTRAP)

    def test_setup_defaults_to_production_project(self):
        self.assertIn("ngqrbtmlqjoffnvgstcq", APP)
        self.assertNotIn("qwommrrrgtxfkduzhwde", APP)

    def test_public_key_validation_rejects_secret_keys(self):
        self.assertIn("function isPublicAnonKey(key)", APP)
        self.assertIn("claims.role === 'anon'", APP)
        self.assertIn("Secret/service_role ключи запрещены", APP)

    def test_owner_admin_require_totp_and_fail_closed(self):
        self.assertIn("auth.mfa.getAuthenticatorAssuranceLevel()", APP)
        self.assertIn("auth.mfa.listFactors()", APP)
        self.assertIn("auth.mfa.enroll(", APP)
        self.assertIn("auth.mfa.unenroll({ factorId: pendingId })", APP)
        self.assertIn("f.status === 'unverified' && f.friendly_name === 'G-NEURO Admin'", APP)
        self.assertIn("f.status === 'verified'", APP)
        self.assertIn("auth.mfa.challenge(", APP)
        self.assertIn("auth.mfa.verify(", APP)
        self.assertIn("currentLevel !== 'aal2'", APP)
        self.assertIn("state.role === 'owner' || state.role === 'admin'", APP)
        self.assertIn("Доступ закрыт", APP)
        self.assertIn("MFA stage=", APP)
        self.assertIn("TOTP factors=", APP)
        self.assertIn("safeFactorSummary", APP)
        self.assertIn("friendly_name: f && f.friendly_name", APP)
        self.assertIn("verify_pending_factor_removal", APP)

    def test_recent_totp_and_aal2_role_gates_are_present(self):
        self.assertIn("auth.jwt()->>'aal'", MFA_MIGRATION)
        self.assertIn("v_now_epoch - 300", MFA_MIGRATION)
        self.assertIn("method->>'method' = 'totp'", MFA_MIGRATION)
        self.assertIn("PERFORM gneuro_private.require_recent_mfa()", MFA_MIGRATION)
        self.assertIn("COALESCE(auth.jwt()->>'aal','aal1') = 'aal2'", ROLE_GATE_MIGRATION)
        self.assertIn("'mfa_required'", ROLE_GATE_MIGRATION)
        self.assertIn("auth.mfa.verify(", APP)

    def test_password_only_database_migration_preserves_authorization(self):
        self.assertIn("auth.uid() IS NULL", PASSWORD_ONLY_MIGRATION)
        self.assertIn("gneuro_private.has_role(cat.min_role)", PASSWORD_ONLY_MIGRATION)
        self.assertIn("fingerprint_mismatch", PASSWORD_ONLY_MIGRATION)
        self.assertIn("command_not_confirmable", PASSWORD_ONLY_MIGRATION)
        self.assertIn("write_audit", PASSWORD_ONLY_MIGRATION)
        self.assertIn("SET search_path TO ''", PASSWORD_ONLY_MIGRATION)
        self.assertNotIn("mfa_required", PASSWORD_ONLY_MIGRATION)


if __name__ == "__main__":
    unittest.main(verbosity=2)
