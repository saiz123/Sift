"""
Tests for opt-in trusted-reverse-proxy header authentication. The security
model under test: the identity header is ignored entirely unless the direct
client IP is inside the TRUSTED_PROXY_IPS allowlist.
"""
import os
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

try:
    from test_auth_hardening import _start_server, _login, _cleanup, _NoRedirect
except ImportError:
    from tests.test_auth_hardening import _start_server, _login, _cleanup, _NoRedirect

_opener = urllib.request.build_opener(_NoRedirect)


def _get(port, path, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {})
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode()


def _set_proxy_config(header, cidrs, auto_create=False):
    import config as cfg
    from sift import routes
    cfg.TRUSTED_PROXY_HEADER = header
    cfg.TRUSTED_PROXY_IPS = cidrs
    cfg.PROXY_AUTO_CREATE = auto_create
    routes._proxy_networks = None  # drop the lazy CIDR cache


class TestProxyAuth(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        _set_proxy_config("", [], False)
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def setUp(self):
        _set_proxy_config("", [], False)

    def test_header_ignored_when_feature_off(self):
        status, headers, _ = _get(self.port, "/", {"X-Remote-User": "root"})
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])

    def test_header_maps_to_existing_user_when_ip_allowlisted(self):
        _set_proxy_config("X-Remote-User", ["127.0.0.1/32"])
        status, _, body = _get(self.port, "/", {"X-Remote-User": "root"})
        self.assertEqual(status, 200)
        self.assertIn("root", body)

    def test_header_refused_when_ip_not_allowlisted(self):
        _set_proxy_config("X-Remote-User", ["10.0.0.0/8"])
        status, headers, _ = _get(self.port, "/", {"X-Remote-User": "root"})
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])

    def test_unknown_user_without_auto_create_refused(self):
        _set_proxy_config("X-Remote-User", ["127.0.0.1/32"])
        status, headers, _ = _get(self.port, "/", {"X-Remote-User": "stranger"})
        self.assertEqual(status, 303)

    def test_unknown_user_auto_provisioned_read_only(self):
        _set_proxy_config("X-Remote-User", ["127.0.0.1/32"], auto_create=True)
        status, _, _ = _get(self.port, "/", {"X-Remote-User": "ssouser"})
        self.assertEqual(status, 200)
        from sift.storage import db
        user = db.get_user("ssouser")
        self.assertIsNotNone(user)
        self.assertEqual(user["role"], "read_only")
        events = [e["event_type"] for e in db.list_events(limit=200)]
        self.assertIn("proxy_user_created", events)

    def test_deactivated_user_refused(self):
        _set_proxy_config("X-Remote-User", ["127.0.0.1/32"])
        from sift.storage import db
        db.set_user_active("ana", False)
        try:
            status, _, _ = _get(self.port, "/", {"X-Remote-User": "ana"})
            self.assertEqual(status, 303)
        finally:
            db.set_user_active("ana", True)

    def test_cookie_sessions_still_work_alongside(self):
        _set_proxy_config("X-Remote-User", ["127.0.0.1/32"])
        cookie = _login(self.port, "root", "rootpass123")
        self.assertIsNotNone(cookie)
        status, _, _ = _get(self.port, "/", {"Cookie": f"sift_session={cookie}"})
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
