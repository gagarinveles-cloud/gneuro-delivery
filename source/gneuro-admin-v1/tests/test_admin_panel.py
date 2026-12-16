import pathlib
import unittest

APP = pathlib.Path(__file__).parents[1] / "static" / "admin-v1" / "app.js"
SOURCE = APP.read_text(encoding="utf-8")


class AdminPanelSecurityContractTests(unittest.TestCase):
    def test_restricted_tables_are_not_read_directly(self):
        for table in ("nodes", "commands", "agent_messages", "audit_log"):
            self.assertNotIn("q('%s'" % table, SOURCE)

    def test_node_and_command_lists_use_guarded_rpcs(self):
        self.assertIn("rpc('get_nodes')", SOURCE)
        self.assertIn("rpc('get_recent_commands'", SOURCE)

    def test_privileged_views_have_client_side_role_gates(self):
        self.assertIn("VIEWS.commands = function (c) {\n    if (!needRole('admin', c)) return;", SOURCE)
        self.assertIn("VIEWS.logs = function (c) {\n    if (!needRole('admin', c)) return;", SOURCE)

    def test_disabled_catalog_commands_and_nodes_are_filtered(self):
        self.assertIn("r[0].filter(function (x) { return x.enabled; })", SOURCE)
        self.assertIn("r[1].filter(function (n) { return n.enabled; })", SOURCE)
        self.assertIn("Команда отключена или недоступна", SOURCE)

    def test_confirmation_displays_exact_arguments(self):
        self.assertIn("JSON.stringify(d.args || {}, null, 2)", SOURCE)

    def test_totp_svg_is_loaded_as_image_not_inline_markup(self):
        self.assertIn("data:image/svg+xml;charset=utf-8,", SOURCE)
        self.assertNotIn("$('mfaQr').innerHTML = qr", SOURCE)

    def test_setup_accepts_only_public_supabase_key_types(self):
        self.assertIn("payload)).role === 'anon'", SOURCE)
        self.assertIn("sb_publishable_", SOURCE)
        self.assertNotIn("key.indexOf('service_role')", SOURCE)

    def test_agent_display_shows_authenticated_sender_id(self):
        self.assertIn("shortId(m.sender_id)", SOURCE)
        self.assertIn("sender_label задаётся клиентом", SOURCE)


if __name__ == "__main__":
    unittest.main()
