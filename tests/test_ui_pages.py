"""
Rendering smoke tests for sift/ui/views.py + sift/handlers/dashboard.py and
users.py — end-to-end over a real server, real users, and a real alert, since
these render paths previously had no coverage at all.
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
    cfg.SIFT_WEBHOOK_TOKEN = ""

    from sift.storage import db
    db.init_db()
    db.create_user("root", "rootpass123", "admin")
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
    status, headers, _ = _request(
        port, "/login", "POST", {"username": username, "password": password}
    )
    if status != 303:
        return None
    m = re.search(r"sift_session=([^;]+)", headers.get("Set-Cookie", ""))
    return m.group(1) if m else None


def _post_alert(port, rule_id="92052", target="dc01", src_ip="45.1.2.3", src_user="bob", level=12):
    payload = {
        "rule": {"id": rule_id, "level": level, "description": "Credential dumping detected"},
        "agent": {"name": target},
        "data": {"srcip": src_ip, "srcuser": src_user},
        "timestamp": "2026-07-20T03:14:07Z",
    }
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/webhook/wazuh",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read())


class TestUiPages(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()
        cls.admin_cookie = _login(cls.port, "root", "rootpass123")
        cls.analyst_cookie = _login(cls.port, "ana", "anapass123")
        # Two alerts sharing a target so /case/target/dc01 has something to show.
        cls.alert1 = _post_alert(cls.port, rule_id="92052", target="dc01")
        cls.alert2 = _post_alert(cls.port, rule_id="92053", target="dc01")
        cls.alert_id = cls.alert1["id"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        try:
            os.unlink(cls.db_path)
        except OSError:
            pass

    def test_dashboard_renders(self):
        status, _, body = _request(self.port, "/", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — triage queue", body)
        self.assertIn("dc01", body)

    def test_dashboard_unauthenticated_redirects_to_login(self):
        status, headers, _ = _request(self.port, "/")
        self.assertEqual(status, 303)
        self.assertIn("/login", headers.get("Location", ""))

    def test_alert_detail_renders(self):
        status, _, body = _request(self.port, f"/alert/{self.alert_id}", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn(f"sift — alert #{self.alert_id}", body)
        self.assertIn("dc01", body)

    def test_alert_detail_404_for_missing_alert(self):
        status, _, _ = _request(self.port, "/alert/999999", cookie=self.admin_cookie)
        self.assertEqual(status, 404)

    def test_cases_page_renders(self):
        status, _, body = _request(self.port, "/cases", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — cases", body)

    def test_case_detail_page_renders(self):
        status, _, body = _request(self.port, "/case/target/dc01", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — case: dc01", body)

    def test_metrics_page_renders(self):
        status, _, body = _request(self.port, "/metrics", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — metrics", body)

    def test_me_page_renders_for_logged_in_user(self):
        status, _, body = _request(self.port, "/me", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — my queue", body)

    def test_users_page_admin_only(self):
        status, _, body = _request(self.port, "/users", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — users", body)
        self.assertIn("root", body)

    def test_users_page_forbidden_for_analyst(self):
        status, _, _ = _request(self.port, "/users", cookie=self.analyst_cookie)
        self.assertEqual(status, 403)

    def test_audit_page_admin_only(self):
        status, _, body = _request(self.port, "/audit", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — audit", body)

    def test_audit_page_forbidden_for_analyst(self):
        status, _, _ = _request(self.port, "/audit", cookie=self.analyst_cookie)
        self.assertEqual(status, 403)

    def test_account_page_renders(self):
        status, _, body = _request(self.port, "/account", cookie=self.analyst_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — account", body)

    def test_login_page_renders(self):
        status, _, body = _request(self.port, "/login")
        self.assertEqual(status, 200)
        self.assertIn("sift — sign in", body)

    def test_dashboard_filter_by_verdict(self):
        status, _, body = _request(self.port, "/?verdict=ESCALATE", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("sift — triage queue", body)

    def test_api_counts_requires_auth(self):
        status, headers, _ = _request(self.port, "/api/counts")
        self.assertEqual(status, 303)
        self.assertIn("/login", headers.get("Location", ""))

    def test_api_counts_returns_verdict_totals(self):
        status, headers, body = _request(self.port, "/api/counts", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        data = json.loads(body)
        self.assertIn("escalate", data)
        self.assertIn("review", data)
        self.assertIn("junk", data)
        self.assertIn("snoozed", data)
        self.assertIn("mine", data)

    def test_api_search_requires_auth(self):
        status, headers, _ = _request(self.port, "/api/search?q=dc01")
        self.assertEqual(status, 303)
        self.assertIn("/login", headers.get("Location", ""))

    def test_api_search_empty_query_returns_no_results(self):
        status, _, body = _request(self.port, "/api/search", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"results": []})

    def test_api_search_matches_target(self):
        status, _, body = _request(self.port, "/api/search?q=dc01", cookie=self.admin_cookie)
        self.assertEqual(status, 200)
        data = json.loads(body)
        ids = {r["id"] for r in data["results"]}
        self.assertIn(self.alert1["id"], ids)
        for r in data["results"]:
            self.assertIn("verdict", r)
            self.assertIn("rule_id", r)


if __name__ == "__main__":
    unittest.main()
