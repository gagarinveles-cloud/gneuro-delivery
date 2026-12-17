import socket
import sys
import unittest
from unittest.mock import patch

ROOT = __import__("os").path.dirname(__import__("os").path.dirname(__file__))
sys.path.insert(0, ROOT)

from gneuro import api, auth


class TestWrappedSocketTimeouts(unittest.TestCase):
    def test_api_classifies_timeout_wrapped_by_url_error(self):
        client = api.Api(None, None)
        error = __import__("urllib.error", fromlist=["URLError"]).URLError(
            socket.timeout("read timed out")
        )
        with patch("gneuro.api.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(api.ApiError) as ctx:
                client._http("https://example.invalid", {}, {})
        self.assertEqual(ctx.exception.code, "timeout")

    def test_auth_classifies_timeout_wrapped_by_url_error(self):
        error = __import__("urllib.error", fromlist=["URLError"]).URLError(
            socket.timeout("read timed out")
        )
        with patch("gneuro.auth.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(auth.AuthError) as ctx:
                auth._post("https://example.invalid", {})
        self.assertIn("timeout", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
