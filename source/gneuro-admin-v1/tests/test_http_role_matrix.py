import importlib.util
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).with_name("http_role_matrix.py")
SPEC = importlib.util.spec_from_file_location("http_role_matrix", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AuthorizationDenialTests(unittest.TestCase):
    def test_401_is_denial(self):
        self.assertTrue(MODULE.is_authorization_denial((401, {"code": "PGRST301"})))

    def test_403_is_denial(self):
        self.assertTrue(MODULE.is_authorization_denial((403, {"code": "42501"})))

    def test_404_is_not_denial(self):
        self.assertFalse(MODULE.is_authorization_denial((404, {"code": "PGRST202"})))

    def test_400_is_not_denial(self):
        self.assertFalse(MODULE.is_authorization_denial((400, {"code": "PGRST100"})))

    def test_success_is_not_denial(self):
        self.assertFalse(MODULE.is_authorization_denial((200, [])))


if __name__ == "__main__":
    unittest.main()
