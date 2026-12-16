import http.client
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from static_handler_patch import monkeypatch


class StaticHandlerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "static")
        os.mkdir(self.root)
        with open(os.path.join(self.root, "index.html"), "wb") as handle:
            handle.write(b"admin panel")
        self.outside = os.path.join(self.tmp.name, "outside.txt")
        with open(self.outside, "wb") as handle:
            handle.write(b"secret")
        try:
            os.symlink(self.outside, os.path.join(self.root, "escape.html"))
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

        class Handler(BaseHTTPRequestHandler):
            def do_GET(inner):
                inner._dispatch(inner)

            def do_HEAD(inner):
                inner._dispatch(inner)

            def do_POST(inner):
                inner._dispatch(inner)

            def _dispatch(inner):
                if not inner.path.startswith("/admin-v1"):
                    inner.send_error(404)
                    return
                from static_handler_patch import serve
                serve(inner, self.root)

            def log_message(inner, *args):
                pass

        self.handler = Handler
        monkeypatch(self.handler, self.root)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, method, path):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request(method, path)
        response = conn.getresponse()
        result = (response.status, response.read(), dict(response.getheaders()))
        conn.close()
        return result

    def test_get_serves_file_with_security_headers(self):
        status, body, headers = self.request("GET", "/admin-v1/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"admin panel")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])

    def test_head_serves_headers_without_body(self):
        status, body, headers = self.request("HEAD", "/admin-v1/")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["Content-Length"], str(len(b"admin panel")))

    def test_post_is_rejected(self):
        status, _, _ = self.request("POST", "/admin-v1/")
        self.assertEqual(status, 405)

    def test_symlink_outside_root_is_rejected(self):
        status, _, _ = self.request("GET", "/admin-v1/escape.html")
        self.assertEqual(status, 404)

    def test_encoded_traversal_is_rejected(self):
        status, _, _ = self.request("GET", "/admin-v1/%2e%2e/outside.txt")
        self.assertEqual(status, 404)

    def test_unknown_extension_is_rejected(self):
        with open(os.path.join(self.root, "secret.txt"), "wb") as handle:
            handle.write(b"no")
        status, _, _ = self.request("GET", "/admin-v1/secret.txt")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
