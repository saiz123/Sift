"""
Saved dashboard filters — db-layer CRUD (scoping, upsert-on-name-conflict)
and end-to-end HTTP round trips (save, apply, delete, auth/CSRF gates).
"""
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

import config
from sift.storage import db


class TestSavedFiltersDB(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def test_save_and_list(self):
        db.save_filter("ana", "My escalates", "verdict=ESCALATE")
        rows = db.list_saved_filters("ana")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "My escalates")
        self.assertEqual(rows[0]["querystring"], "verdict=ESCALATE")

    def test_scoped_to_owner(self):
        db.save_filter("ana", "view", "verdict=REVIEW")
        db.save_filter("bob", "view", "verdict=JUNK")
        self.assertEqual(len(db.list_saved_filters("ana")), 1)
        self.assertEqual(len(db.list_saved_filters("bob")), 1)
        self.assertEqual(db.list_saved_filters("ana")[0]["querystring"], "verdict=REVIEW")

    def test_resaving_same_name_updates_in_place(self):
        db.save_filter("ana", "view", "verdict=REVIEW")
        db.save_filter("ana", "view", "verdict=ESCALATE")
        rows = db.list_saved_filters("ana")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["querystring"], "verdict=ESCALATE")

    def test_delete_scoped_to_owner(self):
        db.save_filter("ana", "view", "verdict=REVIEW")
        filter_id = db.list_saved_filters("ana")[0]["id"]
        self.assertFalse(db.delete_saved_filter(filter_id, "bob"))
        self.assertTrue(db.delete_saved_filter(filter_id, "ana"))
        self.assertEqual(db.list_saved_filters("ana"), [])

    def test_delete_unknown_returns_false(self):
        self.assertFalse(db.delete_saved_filter(999, "ana"))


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

    db.init_db()
    db.create_user("ana", "anapass123", "analyst")

    from sift import Handler
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port, tmp.name


def _request(port, path, method="GET", data=None, cookie=None):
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
    status, headers, _ = _request(port, "/login", "POST", {"username": username, "password": password})
    if status != 303:
        return None
    m = re.search(r"sift_session=([^;]+)", headers.get("Set-Cookie", ""))
    return m.group(1) if m else None


def _csrf_from(port, path, cookie):
    _, _, body = _request(port, path, cookie=cookie)
    m = re.search(r'name="csrf_token" value="([^"]+)"', body)
    return m.group(1) if m else ""


class TestSavedFiltersHTTP(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        os.unlink(cls.db_path)

    def setUp(self):
        self.ana = _login(self.port, "ana", "anapass123")
        self.assertIsNotNone(self.ana)
        self.csrf = _csrf_from(self.port, "/account", self.ana)

    def test_save_appears_on_dashboard(self):
        status, headers, _ = _request(
            self.port, "/saved-filters", "POST",
            {"csrf_token": self.csrf, "name": "Escalates", "verdict": "ESCALATE"},
            cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/?verdict=ESCALATE")
        _, _, body = _request(self.port, "/", cookie=self.ana)
        self.assertIn("Escalates", body)
        self.assertIn("/?verdict=ESCALATE", body)

    def test_save_requires_name(self):
        status, _, _ = _request(
            self.port, "/saved-filters", "POST",
            {"csrf_token": self.csrf, "verdict": "ESCALATE"},
            cookie=self.ana,
        )
        self.assertEqual(status, 400)

    def test_save_requires_csrf(self):
        status, _, _ = _request(
            self.port, "/saved-filters", "POST",
            {"name": "no csrf", "verdict": "ESCALATE"},
            cookie=self.ana,
        )
        self.assertEqual(status, 403)

    def test_save_requires_auth(self):
        status, _, _ = _request(
            self.port, "/saved-filters", "POST",
            {"csrf_token": "x", "name": "anon"},
        )
        self.assertEqual(status, 303)  # redirected to /login

    def _filter_id(self, username, name):
        for row in db.list_saved_filters(username):
            if row["name"] == name:
                return row["id"]
        return None

    def test_delete_removes_it(self):
        _request(self.port, "/saved-filters", "POST",
                 {"csrf_token": self.csrf, "name": "Temp", "verdict": "JUNK"}, cookie=self.ana)
        filter_id = self._filter_id("ana", "Temp")
        self.assertIsNotNone(filter_id)
        status, headers, _ = _request(
            self.port, f"/saved-filters/{filter_id}/delete", "POST",
            {"csrf_token": self.csrf}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        _, _, body = _request(self.port, "/", cookie=self.ana)
        self.assertNotIn("Temp", body)

    def test_delete_unknown_id_is_404(self):
        status, _, _ = _request(
            self.port, "/saved-filters/999999/delete", "POST",
            {"csrf_token": self.csrf}, cookie=self.ana,
        )
        self.assertEqual(status, 404)

    def test_cannot_delete_another_users_filter(self):
        db.create_user("bob", "bobpass123", "analyst")
        bob = _login(self.port, "bob", "bobpass123")
        bob_csrf = _csrf_from(self.port, "/account", bob)
        _request(self.port, "/saved-filters", "POST",
                 {"csrf_token": self.csrf, "name": "Ana's view", "verdict": "REVIEW"}, cookie=self.ana)
        filter_id = self._filter_id("ana", "Ana's view")
        self.assertIsNotNone(filter_id)
        status, _, _ = _request(
            self.port, f"/saved-filters/{filter_id}/delete", "POST",
            {"csrf_token": bob_csrf}, cookie=bob,
        )
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
