"""
Case-level triage — the lazy `cases` entity (status/assignee/notes), db-layer
functions, and end-to-end HTTP round trips: claim, notes, close, reopen, and
the stale-membership banner (a case must never silently hand its verdict to
an alert that arrives after it was closed).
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


def _insert_alert(rule_id="R1", target="host1", verdict="REVIEW", src_user="carol"):
    alert = {
        "source": "wazuh", "rule_id": rule_id, "rule_desc": "test",
        "rule_level": 5, "src_ip": "1.2.3.4", "src_user": src_user,
        "target": target, "file_hash": None, "raw": {},
    }
    return db.insert_alert(alert, 30, verdict, [])


def _set_received_at(alert_id, iso):
    conn = db.connect()
    try:
        conn.execute("UPDATE alerts SET received_at = ? WHERE id = ?", (iso, alert_id))
        conn.commit()
    finally:
        conn.close()


class TestCaseEntityDB(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def test_get_or_create_is_idempotent(self):
        first = db.get_or_create_case("target", "host1")
        second = db.get_or_create_case("target", "host1")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["status"], "open")

    def test_assign_case_sets_case_and_members(self):
        ids = [_insert_alert(target="host1"), _insert_alert(target="host1")]
        assigned = db.assign_case("target", "host1", "ana", window_hours=4)
        self.assertEqual(sorted(assigned), sorted(ids))
        for i in ids:
            self.assertEqual(db.get_alert(i)["assigned_to"], "ana")
        case = db.get_or_create_case("target", "host1")
        self.assertEqual(case["assigned_to"], "ana")

    def test_assign_case_respects_scope(self):
        # All case members share the same target ("dc01"), so a target-scope
        # can only include-all or exclude-all; scope on rule (which varies
        # per alert) to exercise real partial filtering within one case.
        visible = _insert_alert(rule_id="R-VISIBLE", target="dc01")
        hidden = _insert_alert(rule_id="R-HIDDEN", target="dc01")
        scopes = [{"dimension": "rule", "pattern": "r-visible"}]
        assigned = db.assign_case("target", "dc01", "ana", window_hours=4, scopes=scopes)
        self.assertEqual(assigned, [visible])
        self.assertEqual(db.get_alert(visible)["assigned_to"], "ana")
        self.assertIsNone(db.get_alert(hidden)["assigned_to"])

    def test_update_case_notes(self):
        db.update_case_notes("target", "host1", "keep an eye on this")
        case = db.get_or_create_case("target", "host1")
        self.assertEqual(case["notes"], "keep an eye on this")

    def test_close_case_applies_verdict_and_closes(self):
        ids = [_insert_alert(target="host1"), _insert_alert(target="host1")]
        decided = db.close_case("target", "host1", "true_positive", "ana", window_hours=4)
        self.assertEqual(sorted(decided), sorted(ids))
        for i in ids:
            self.assertEqual(db.get_alert(i)["analyst_verdict"], "true_positive")
        case = db.get_or_create_case("target", "host1")
        self.assertEqual(case["status"], "closed")
        self.assertIsNotNone(case["closed_at"])

    def test_reopen_case(self):
        _insert_alert(target="host1")
        db.close_case("target", "host1", "false_positive", "ana", window_hours=4)
        db.reopen_case("target", "host1", actor="ana")
        case = db.get_or_create_case("target", "host1")
        self.assertEqual(case["status"], "open")
        self.assertIsNone(case["closed_at"])

    def test_new_alert_after_close_keeps_own_verdict(self):
        old_id = _insert_alert(target="host1", verdict="REVIEW")
        db.close_case("target", "host1", "true_positive", "ana", window_hours=4)
        self.assertEqual(db.get_alert(old_id)["analyst_verdict"], "true_positive")
        new_id = _insert_alert(target="host1", verdict="ESCALATE")
        # never touched by the earlier close — no analyst verdict at all
        self.assertIsNone(db.get_alert(new_id)["analyst_verdict"])
        self.assertEqual(db.get_alert(new_id)["verdict"], "ESCALATE")


class TestBulkApplyFeedback(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def test_applies_to_all_visible_ids(self):
        ids = [_insert_alert(), _insert_alert(), _insert_alert()]
        decided = db.bulk_apply_feedback(ids, "false_positive", actor="ana")
        self.assertEqual(sorted(decided), sorted(ids))
        for i in ids:
            self.assertEqual(db.get_alert(i)["analyst_verdict"], "false_positive")

    def test_skips_out_of_scope(self):
        visible = _insert_alert(target="dc01")
        hidden = _insert_alert(target="other")
        scopes = [{"dimension": "target", "pattern": "dc01"}]
        decided = db.bulk_apply_feedback([visible, hidden], "true_positive", scopes=scopes)
        self.assertEqual(decided, [visible])
        self.assertIsNone(db.get_alert(hidden)["analyst_verdict"])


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


class TestCaseTriageHTTP(unittest.TestCase):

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

    def test_claim_sets_case_assignee(self):
        _insert_alert(target="claimhost")
        status, headers, _ = _request(
            self.port, "/case/target/claimhost/claim", "POST",
            {"csrf_token": self.csrf}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/case/target/claimhost")
        _, _, body = _request(self.port, "/case/target/claimhost", cookie=self.ana)
        self.assertIn("case assigned to", body)
        self.assertIn("ana", body)

    def test_assign_case_to_specific_user(self):
        db.create_user("bob", "bobpass123", "analyst")
        aid = _insert_alert(target="assignhost")
        status, headers, _ = _request(
            self.port, "/case/target/assignhost/assign", "POST",
            {"csrf_token": self.csrf, "username": "bob"}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/case/target/assignhost")
        case = db.get_or_create_case("target", "assignhost")
        self.assertEqual(case["assigned_to"], "bob")
        self.assertEqual(db.get_alert(aid)["assigned_to"], "bob")
        _, _, body = _request(self.port, "/case/target/assignhost", cookie=self.ana)
        self.assertIn("case assigned to", body)
        self.assertIn("bob", body)

    def test_assign_case_unknown_user_rejected(self):
        _insert_alert(target="badassignhost")
        status, _, _ = _request(
            self.port, "/case/target/badassignhost/assign", "POST",
            {"csrf_token": self.csrf, "username": "nosuchuser"}, cookie=self.ana,
        )
        self.assertEqual(status, 400)

    def test_assign_case_requires_assign_cap(self):
        db.set_user_caps("ana", denied_caps=["assign"])
        try:
            _insert_alert(target="noassigncaphost")
            status, _, _ = _request(
                self.port, "/case/target/noassigncaphost/assign", "POST",
                {"csrf_token": self.csrf, "username": "ana"}, cookie=self.ana,
            )
            self.assertEqual(status, 403)
        finally:
            db.set_user_caps("ana")

    def test_read_only_cannot_assign_case(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        _insert_alert(target="viewerassignhost")
        status, _, _ = _request(
            self.port, "/case/target/viewerassignhost/assign", "POST",
            {"csrf_token": csrf, "username": "viewer"}, cookie=viewer,
        )
        self.assertEqual(status, 403)

    def test_notes_saved_and_rendered(self):
        _insert_alert(target="noteshost")
        status, _, _ = _request(
            self.port, "/case/target/noteshost/notes", "POST",
            {"csrf_token": self.csrf, "notes": "watching this closely"}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        _, _, body = _request(self.port, "/case/target/noteshost", cookie=self.ana)
        self.assertIn("watching this closely", body)

    def test_notes_requires_assign_cap(self):
        db.set_user_caps("ana", denied_caps=["assign"])
        try:
            _insert_alert(target="noassignhost")
            status, _, _ = _request(
                self.port, "/case/target/noassignhost/notes", "POST",
                {"csrf_token": self.csrf, "notes": "x"}, cookie=self.ana,
            )
            self.assertEqual(status, 403)
        finally:
            db.set_user_caps("ana")

    def test_close_applies_verdict_and_shows_closed(self):
        aid = _insert_alert(target="closehost")
        status, headers, _ = _request(
            self.port, "/case/target/closehost/close", "POST",
            {"csrf_token": self.csrf, "analyst_verdict": "true_positive"}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/case/target/closehost")
        self.assertEqual(db.get_alert(aid)["analyst_verdict"], "true_positive")
        _, _, body = _request(self.port, "/case/target/closehost", cookie=self.ana)
        self.assertIn("case closed", body)

    def test_close_requires_triage_cap(self):
        db.set_user_caps("ana", denied_caps=["triage"])
        try:
            _insert_alert(target="notriagehost")
            status, _, _ = _request(
                self.port, "/case/target/notriagehost/close", "POST",
                {"csrf_token": self.csrf, "analyst_verdict": "true_positive"}, cookie=self.ana,
            )
            self.assertEqual(status, 403)
        finally:
            db.set_user_caps("ana")

    def test_close_invalid_verdict_rejected(self):
        _insert_alert(target="badverdicthost")
        status, _, _ = _request(
            self.port, "/case/target/badverdicthost/close", "POST",
            {"csrf_token": self.csrf, "analyst_verdict": "maybe"}, cookie=self.ana,
        )
        self.assertEqual(status, 400)

    def test_reopen_after_close(self):
        _insert_alert(target="reopenhost")
        _request(self.port, "/case/target/reopenhost/close", "POST",
                {"csrf_token": self.csrf, "analyst_verdict": "false_positive"}, cookie=self.ana)
        status, _, _ = _request(
            self.port, "/case/target/reopenhost/reopen", "POST",
            {"csrf_token": self.csrf}, cookie=self.ana,
        )
        self.assertEqual(status, 303)
        _, _, body = _request(self.port, "/case/target/reopenhost", cookie=self.ana)
        self.assertIn("case open", body)

    def test_read_only_cannot_claim_or_close(self):
        viewer = _login(self.port, "viewer", "viewerpass1")
        csrf = _csrf_from(self.port, "/account", viewer)
        _insert_alert(target="viewerhost")
        status, _, _ = _request(
            self.port, "/case/target/viewerhost/claim", "POST",
            {"csrf_token": csrf}, cookie=viewer,
        )
        self.assertEqual(status, 403)
        status, _, _ = _request(
            self.port, "/case/target/viewerhost/close", "POST",
            {"csrf_token": csrf, "analyst_verdict": "true_positive"}, cookie=viewer,
        )
        self.assertEqual(status, 403)

    def test_reopen_banner_for_new_alerts_after_close(self):
        old_id = _insert_alert(target="bannerhost", verdict="REVIEW")
        _request(self.port, "/case/target/bannerhost/close", "POST",
                {"csrf_token": self.csrf, "analyst_verdict": "true_positive"}, cookie=self.ana)
        case = db.get_or_create_case("target", "bannerhost")
        # a fresh alert, timestamped after the case's closed_at
        new_id = _insert_alert(target="bannerhost", verdict="ESCALATE")
        future = "2099-01-01T00:00:00"
        _set_received_at(new_id, future)
        self.assertGreater(future, case["closed_at"])

        _, _, body = _request(self.port, "/case/target/bannerhost", cookie=self.ana)
        self.assertIn("New alerts have arrived since this case was closed", body)
        self.assertIn("Reopen case", body)
        # the new alert must NOT have inherited the closed case's verdict
        self.assertIsNone(db.get_alert(new_id)["analyst_verdict"])
        self.assertEqual(db.get_alert(new_id)["verdict"], "ESCALATE")
        # the old, already-decided member is untouched by this check
        self.assertEqual(db.get_alert(old_id)["analyst_verdict"], "true_positive")

    def test_no_banner_when_no_new_alerts(self):
        _insert_alert(target="quiethost", verdict="REVIEW")
        _request(self.port, "/case/target/quiethost/close", "POST",
                {"csrf_token": self.csrf, "analyst_verdict": "true_positive"}, cookie=self.ana)
        _, _, body = _request(self.port, "/case/target/quiethost", cookie=self.ana)
        self.assertNotIn("New alerts have arrived", body)


if __name__ == "__main__":
    unittest.main()
