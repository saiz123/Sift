"""
Bulk actions — db-layer (reassign, snooze-with-reason, scope filtering) and
end-to-end HTTP round trips (POST /bulk-assign, /bulk-snooze, GET /export.csv).
"""
import csv
import io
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


def _insert_alert(rule_id="R1", target="host1", verdict="REVIEW", src_ip="1.2.3.4"):
    alert = {
        "source": "wazuh", "rule_id": rule_id, "rule_desc": "test",
        "rule_level": 5, "src_ip": src_ip, "src_user": "bob",
        "target": target, "file_hash": None, "raw": {},
    }
    return db.insert_alert(alert, 30, verdict, [])


class TestBulkActionsDB(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def test_bulk_reassign(self):
        ids = [_insert_alert(), _insert_alert(), _insert_alert()]
        reassigned = db.bulk_reassign(ids, "ana")
        self.assertEqual(sorted(reassigned), sorted(ids))
        for i in ids:
            self.assertEqual(db.get_alert(i)["assigned_to"], "ana")

    def test_bulk_reassign_scoped(self):
        in_scope = _insert_alert(target="dc01")
        out_of_scope = _insert_alert(target="other")
        scopes = [{"dimension": "target", "pattern": "dc01"}]
        reassigned = db.bulk_reassign([in_scope, out_of_scope], "ana", scopes=scopes)
        self.assertEqual(reassigned, [in_scope])
        self.assertIsNone(db.get_alert(out_of_scope)["assigned_to"])

    def test_bulk_snooze_sets_reason(self):
        ids = [_insert_alert(), _insert_alert()]
        snoozed = db.bulk_snooze(ids, 4, reason="on vacation")
        self.assertEqual(sorted(snoozed), sorted(ids))
        for i in ids:
            row = db.get_alert(i)
            self.assertIsNotNone(row["snoozed_until"])
            self.assertEqual(row["snooze_reason"], "on vacation")

    def test_single_snooze_with_reason(self):
        aid = _insert_alert()
        db.snooze_alert(aid, "2030-01-01T00:00:00", reason="waiting on ticket")
        row = db.get_alert(aid)
        self.assertEqual(row["snooze_reason"], "waiting on ticket")

    def test_unsnooze_clears_reason(self):
        aid = _insert_alert()
        db.snooze_alert(aid, "2030-01-01T00:00:00", reason="test")
        db.unsnooze_alert(aid)
        row = db.get_alert(aid)
        self.assertIsNone(row["snoozed_until"])
        self.assertIsNone(row["snooze_reason"])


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
    db.create_user("bob", "bobpass123", "analyst")
    db.create_user("viewer", "viewerpass1", "read_only")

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
        data = urllib.parse.urlencode(data, doseq=True).encode()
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
    m = re.search(r'csrf_token" value="([^"]+)"', body)
    return m.group(1) if m else ""


class TestBulkActionsHTTP(unittest.TestCase):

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

    def test_bulk_assign_reassigns_and_redirects(self):
        ids = [_insert_alert(), _insert_alert()]
        status, headers, _ = _request(
            self.port, "/bulk-assign", "POST",
            {"csrf_token": self.csrf, "username": "bob", "ids": [str(i) for i in ids]},
            cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/")
        for i in ids:
            self.assertEqual(db.get_alert(i)["assigned_to"], "bob")

    def test_bulk_assign_unknown_user_rejected(self):
        aid = _insert_alert()
        status, _, _ = _request(
            self.port, "/bulk-assign", "POST",
            {"csrf_token": self.csrf, "username": "nosuchuser", "ids": [str(aid)]},
            cookie=self.ana,
        )
        self.assertEqual(status, 400)
        self.assertIsNone(db.get_alert(aid)["assigned_to"])

    def test_bulk_assign_requires_csrf(self):
        status, _, _ = _request(
            self.port, "/bulk-assign", "POST",
            {"username": "bob", "ids": []},
            cookie=self.ana,
        )
        self.assertEqual(status, 403)

    def test_bulk_assign_denied_without_assign_cap(self):
        db.set_user_caps("ana", denied_caps=["assign"])
        try:
            aid = _insert_alert()
            status, _, _ = _request(
                self.port, "/bulk-assign", "POST",
                {"csrf_token": self.csrf, "username": "bob", "ids": [str(aid)]},
                cookie=self.ana,
            )
            self.assertEqual(status, 403)
        finally:
            db.set_user_caps("ana")

    def test_read_only_cannot_bulk_assign(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        aid = _insert_alert()
        status, _, _ = _request(
            self.port, "/bulk-assign", "POST",
            {"csrf_token": csrf, "username": "bob", "ids": [str(aid)]},
            cookie=viewer,
        )
        self.assertEqual(status, 403)

    def test_bulk_snooze_sets_until_and_reason(self):
        ids = [_insert_alert(), _insert_alert()]
        status, headers, _ = _request(
            self.port, "/bulk-snooze", "POST",
            {"csrf_token": self.csrf, "hours": "4", "reason": "known maintenance",
             "ids": [str(i) for i in ids]},
            cookie=self.ana,
        )
        self.assertEqual(status, 303)
        for i in ids:
            row = db.get_alert(i)
            self.assertIsNotNone(row["snoozed_until"])
            self.assertEqual(row["snooze_reason"], "known maintenance")

    def test_bulk_snooze_denied_without_snooze_cap(self):
        db.set_user_caps("ana", denied_caps=["snooze"])
        try:
            aid = _insert_alert()
            status, _, _ = _request(
                self.port, "/bulk-snooze", "POST",
                {"csrf_token": self.csrf, "hours": "1", "ids": [str(aid)]},
                cookie=self.ana,
            )
            self.assertEqual(status, 403)
        finally:
            db.set_user_caps("ana")

    def test_bulk_snooze_invalid_hours(self):
        aid = _insert_alert()
        status, _, _ = _request(
            self.port, "/bulk-snooze", "POST",
            {"csrf_token": self.csrf, "hours": "not-a-number", "ids": [str(aid)]},
            cookie=self.ana,
        )
        self.assertEqual(status, 400)

    def test_bulk_action_from_case_redirects_to_case(self):
        ids = [_insert_alert(target="shared-host"), _insert_alert(target="shared-host")]
        status, headers, _ = _request(
            self.port, "/bulk-assign", "POST",
            {"csrf_token": self.csrf, "username": "bob", "case": "target/shared-host",
             "ids": [str(i) for i in ids]},
            cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/case/target/shared-host")

    def test_export_csv_basic(self):
        _insert_alert(rule_id="EXPORT1", target="exporthost", verdict="ESCALATE")
        status, headers, body = _request(self.port, "/export.csv", cookie=self.ana)
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["Content-Type"])
        self.assertIn("attachment", headers["Content-Disposition"])
        rows = list(csv.reader(io.StringIO(body)))
        self.assertGreaterEqual(len(rows), 2)
        header = rows[0]
        self.assertIn("rule_id", header)
        self.assertIn("verdict", header)
        self.assertNotIn("raw_json", header)
        self.assertNotIn("receipt_json", header)
        rule_col = header.index("rule_id")
        self.assertTrue(any(r[rule_col] == "EXPORT1" for r in rows[1:]))

    def test_export_csv_respects_filter(self):
        _insert_alert(rule_id="ESCROW", target="t1", verdict="ESCALATE")
        _insert_alert(rule_id="JUNKROW", target="t2", verdict="JUNK")
        status, _, body = _request(self.port, "/export.csv?verdict=ESCALATE", cookie=self.ana)
        self.assertEqual(status, 200)
        rows = list(csv.reader(io.StringIO(body)))
        header = rows[0]
        verdict_col = header.index("verdict")
        for r in rows[1:]:
            self.assertEqual(r[verdict_col], "ESCALATE")

    def test_export_csv_requires_auth(self):
        status, _, _ = _request(self.port, "/export.csv")
        self.assertEqual(status, 303)


if __name__ == "__main__":
    unittest.main()
