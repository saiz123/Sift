"""
End-to-end user-management tests — real server, real sessions, real cookies.
Covers the admin /users actions and the self-service /account password flow,
including the guard rails (last admin, self-delete, CSRF-carrying forms).
"""
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _start_server():
    import config as cfg
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    cfg.DB_PATH = tmp.name
    cfg.SIFT_DEV_NO_AUTH = False
    cfg.SIFT_COOKIE_SECURE = False

    from sift.storage import db
    db.init_db()
    db.create_user("root", "rootpass123", "admin")
    db.create_user("ana", "anapass123", "analyst")
    db.create_user("viewer", "viewerpass1", "read_only")

    from sift import Handler
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port, tmp.name


def _request(port, path, method="GET", data=None, cookie=None):
    """Return (status, headers, body_text) without following redirects."""
    headers = {}
    if cookie:
        headers["Cookie"] = f"sift_session={cookie}"
    if data is not None:
        data = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method
    )
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode()


def _login(port, username, password):
    """Return the session cookie value, or None on bad credentials."""
    status, headers, _ = _request(
        port, "/login", "POST", {"username": username, "password": password}
    )
    if status != 303:
        return None
    m = re.search(r"sift_session=([^;]+)", headers.get("Set-Cookie", ""))
    return m.group(1) if m else None


def _csrf_from(port, path, cookie):
    _, _, body = _request(port, path, cookie=cookie)
    m = re.search(r'name="csrf_token" value="([^"]+)"', body)
    return m.group(1) if m else ""


class TestUserManagement(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        os.unlink(cls.db_path)

    def setUp(self):
        self.admin = _login(self.port, "root", "rootpass123")
        self.assertIsNotNone(self.admin)
        self.csrf = _csrf_from(self.port, "/users", self.admin)

    def _admin_post(self, path, data):
        data = {"csrf_token": self.csrf, **data}
        return _request(self.port, path, "POST", data, cookie=self.admin)

    def test_users_page_admin_only(self):
        status, _, body = _request(self.port, "/users", cookie=self.admin)
        self.assertEqual(status, 200)
        self.assertIn("root", body)
        self.assertIn("ana", body)

        analyst = _login(self.port, "ana", "anapass123")
        status, _, _ = _request(self.port, "/users", cookie=analyst)
        self.assertEqual(status, 403)

    def test_create_and_delete_user(self):
        status, headers, _ = self._admin_post(
            "/users/create", {"username": "temp", "password": "temppass123", "role": "analyst"}
        )
        self.assertEqual(status, 303)
        self.assertIn("notice", headers["Location"])
        self.assertIsNotNone(_login(self.port, "temp", "temppass123"))

        # Active accounts can't be deleted directly — deactivate first.
        status, headers, _ = self._admin_post("/users/delete", {"username": "temp"})
        self.assertIn("error", headers["Location"])

        status, headers, _ = self._admin_post("/users/deactivate", {"username": "temp"})
        self.assertEqual(status, 303)
        self.assertIn("notice", headers["Location"])
        self.assertIsNone(_login(self.port, "temp", "temppass123"))

        status, headers, _ = self._admin_post("/users/delete", {"username": "temp"})
        self.assertEqual(status, 303)
        self.assertIn("notice", headers["Location"])
        self.assertIsNone(_login(self.port, "temp", "temppass123"))

    def test_create_duplicate_rejected(self):
        _, headers, _ = self._admin_post(
            "/users/create", {"username": "ana", "password": "whatever123", "role": "analyst"}
        )
        self.assertIn("error", headers["Location"])

    def test_short_password_rejected(self):
        _, headers, _ = self._admin_post(
            "/users/create", {"username": "shorty", "password": "short", "role": "analyst"}
        )
        self.assertIn("error", headers["Location"])

    def test_role_change_applies_to_live_session(self):
        analyst = _login(self.port, "ana", "anapass123")
        self._admin_post("/users/role", {"username": "ana", "role": "read_only"})
        # read_only sessions get 403 on write routes immediately (role is
        # joined from users at request time, not frozen into the session).
        ana_csrf = _csrf_from(self.port, "/account", analyst)
        status, _, _ = _request(
            self.port, "/alert/1/feedback", "POST",
            {"csrf_token": ana_csrf, "verdict": "false_positive"}, cookie=analyst,
        )
        self.assertEqual(status, 403)
        self._admin_post("/users/role", {"username": "ana", "role": "analyst"})

    def test_last_admin_cannot_be_demoted_or_deleted(self):
        _, headers, _ = self._admin_post("/users/role", {"username": "root", "role": "analyst"})
        self.assertIn("error", headers["Location"])
        _, headers, _ = self._admin_post("/users/delete", {"username": "root"})
        self.assertIn("error", headers["Location"])  # also blocked as self-delete

    def test_admin_password_reset_ends_target_sessions(self):
        analyst = _login(self.port, "ana", "anapass123")
        self._admin_post("/users/password", {"username": "ana", "password": "newanapass1"})
        status, headers, _ = _request(self.port, "/", cookie=analyst)
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])
        self.assertIsNone(_login(self.port, "ana", "anapass123"))
        self.assertIsNotNone(_login(self.port, "ana", "newanapass1"))
        self._admin_post("/users/password", {"username": "ana", "password": "anapass123"})

    def test_account_password_change_requires_current(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        _, headers, _ = _request(
            self.port, "/account/password", "POST",
            {"csrf_token": csrf, "current": "wrong", "new": "viewerpass2", "confirm": "viewerpass2"},
            cookie=viewer,
        )
        self.assertIn("error", headers["Location"])
        self.assertIsNotNone(_login(self.port, "viewer", "viewerpass1"))

    def test_account_password_change_success_signs_out(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        status, headers, _ = _request(
            self.port, "/account/password", "POST",
            {"csrf_token": csrf, "current": "viewerpass1", "new": "viewerpass2", "confirm": "viewerpass2"},
            cookie=viewer,
        )
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])
        status, headers, _ = _request(self.port, "/", cookie=viewer)
        self.assertIn("/login", headers["Location"])
        self.assertIsNotNone(_login(self.port, "viewer", "viewerpass2"))
        # restore for other tests
        cookie = _login(self.port, "viewer", "viewerpass2")
        csrf = _csrf_from(self.port, "/account", cookie)
        _request(self.port, "/account/password", "POST",
                 {"csrf_token": csrf, "current": "viewerpass2", "new": "viewerpass1", "confirm": "viewerpass1"},
                 cookie=cookie)

    def test_csrf_required_on_user_actions(self):
        status, _, _ = _request(
            self.port, "/users/create", "POST",
            {"username": "sneaky", "password": "sneakypass1", "role": "admin"},
            cookie=self.admin,
        )
        self.assertEqual(status, 403)
        from sift.storage import db
        self.assertIsNone(db.get_user("sneaky"))

    def test_mismatched_confirm_rejected(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        _, headers, _ = _request(
            self.port, "/account/password", "POST",
            {"csrf_token": csrf, "current": "viewerpass1", "new": "viewerpass2", "confirm": "different99"},
            cookie=viewer,
        )
        self.assertIn("error", headers["Location"])

    def test_account_email_saved_and_shown(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        status, headers, _ = _request(
            self.port, "/account/email", "POST",
            {"csrf_token": csrf, "email": "viewer@example.org"}, cookie=viewer,
        )
        self.assertEqual(status, 303)
        self.assertIn("notice", headers["Location"])
        _, _, body = _request(self.port, "/account", cookie=viewer)
        self.assertIn("viewer@example.org", body)
        from sift.storage import db
        self.assertEqual(db.get_user("viewer")["email"], "viewer@example.org")
        db.update_user_email("viewer", "")  # restore for other tests

    def test_account_email_rejects_invalid(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        _, headers, _ = _request(
            self.port, "/account/email", "POST",
            {"csrf_token": csrf, "email": "not-an-email"}, cookie=viewer,
        )
        self.assertIn("error", headers["Location"])

    def test_account_email_requires_csrf(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        status, _, _ = _request(
            self.port, "/account/email", "POST",
            {"email": "viewer@example.org"}, cookie=viewer,
        )
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
