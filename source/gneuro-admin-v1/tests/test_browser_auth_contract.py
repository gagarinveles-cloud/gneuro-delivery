import pathlib
import unittest

APP = pathlib.Path(__file__).parents[1] / "static" / "admin-v1" / "app.js"
HTML = pathlib.Path(__file__).parents[1] / "static" / "admin-v1" / "index.html"
SOURCE = APP.read_text(encoding="utf-8")
MARKUP = HTML.read_text(encoding="utf-8")


class BrowserAuthFlowContractTests(unittest.TestCase):
    """Fast regression checks for the browser auth contract; not a live-browser E2E."""

    def test_password_sign_in_is_the_only_interactive_auth_method(self):
        self.assertIn("sb.auth.signInWithPassword({ email: email, password: pass })", SOURCE)
        self.assertNotIn("signInWithOtp(", SOURCE)
        self.assertNotIn("verifyOtp(", SOURCE)
        self.assertNotIn("mfa", SOURCE.lower())
        self.assertNotIn("totp", SOURCE.lower())
        self.assertNotIn("aal2", SOURCE.lower())

    def test_existing_session_is_restored_on_boot(self):
        self.assertIn("sb.auth.getSession()", SOURCE)
        self.assertIn("if (s) { state.session = s; afterLogin(); }", SOURCE)
        self.assertIn("else showScreen('login')", SOURCE)

    def test_authenticated_user_and_role_are_loaded_before_app_render(self):
        self.assertIn("sb.auth.getUser()", SOURCE)
        self.assertIn("rpc('get_my_role')", SOURCE)
        self.assertIn("function enterApp()", SOURCE)
        self.assertIn("showScreen('app')", SOURCE)
        self.assertIn("function loadRole()", SOURCE)

    def test_logout_calls_supabase_and_clears_client_state(self):
        self.assertIn("sb.auth.signOut()", SOURCE)
        self.assertIn("state.session = null; state.role = null;", SOURCE)
        self.assertIn("showScreen('login')", SOURCE)

    def test_password_field_and_email_semantics_are_present(self):
        self.assertIn('id="loginEmail" type="email" autocomplete="username"', MARKUP)
        self.assertIn('id="loginPass" type="password" autocomplete="current-password"', MARKUP)
        self.assertIn('id="loginBtn"', MARKUP)

    def test_browser_rejects_privileged_keys_without_misclassifying_warning_text(self):
        self.assertIn("isPublicSupabaseKey(key)", SOURCE)
        self.assertIn("sb_publishable_", SOURCE)
        self.assertIn("key.indexOf('sb_secret_') === 0", SOURCE)
        # The UI is expected to warn users not to use this key; mentioning its name is safe.
        self.assertIn("service_role", MARKUP.lower())
        self.assertNotIn("service_role", SOURCE.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
