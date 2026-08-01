"""
End-to-end tests for the multi-user architecture layers: alert assignment
(/claim, /me), capability-based guards with per-user overrides, visibility
scopes (including the learning-loop integrity invariant), and per-analyst
trust weighting of the rule track record.
"""
import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

try:
    from test_auth_hardening import (
        _start_server, _request, _login, _csrf_from, _cleanup, _sql,
    )
except ImportError:
    from tests.test_auth_hardening import (
        _start_server, _request, _login, _csrf_from, _cleanup, _sql,
    )


def _insert_alert(rule_id="100100", target="srv-web-01", src_user="alice", src_ip="10.1.1.1"):
    from sift.storage import db
    return db.insert_alert(
        {"rule_id": rule_id, "rule_desc": "test rule", "rule_level": 7,
         "src_ip": src_ip, "src_user": src_user, "target": target,
         "file_hash": None, "source": "wazuh", "raw": {}},
        score=40, verdict="REVIEW", receipt=[],
    )


class _ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()
        from sift.storage import db
        db.create_user("bob", "bobpass1234", "analyst")
        db.create_user("viewer", "viewerpass1", "read_only")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def _post(self, path, data, cookie, csrf_page="/account"):
        csrf = _csrf_from(self.port, csrf_page, cookie)
        return _request(self.port, path, "POST",
                        {"csrf_token": csrf, **data}, cookie=cookie)


class TestAssignment(_ServerTest):

    def test_claim_takeover_unclaim(self):
        aid = _insert_alert()
        ana = _login(self.port, "ana", "anapass123")
        bob = _login(self.port, "bob", "bobpass1234")

        status, headers, _ = self._post(f"/alert/{aid}/claim", {}, ana)
        self.assertEqual(status, 303)
        row = _sql(self.db_path, "SELECT assigned_to, assigned_at FROM alerts WHERE id=?", (aid,))[0]
        self.assertEqual(row["assigned_to"], "ana")
        self.assertIsNotNone(row["assigned_at"])

        # Soft takeover is allowed and audited with both owners.
        self._post(f"/alert/{aid}/claim", {}, bob)
        row = _sql(self.db_path, "SELECT assigned_to FROM alerts WHERE id=?", (aid,))[0]
        self.assertEqual(row["assigned_to"], "bob")
        events = _sql(self.db_path,
                      "SELECT event_type, old_value, new_value FROM alert_events WHERE alert_id=?",
                      (aid,))
        reassigns = [e for e in events if e["event_type"] == "reassigned"]
        self.assertEqual(len(reassigns), 1)
        self.assertEqual(reassigns[0]["old_value"], "ana")
        self.assertEqual(reassigns[0]["new_value"], "bob")

        self._post(f"/alert/{aid}/unclaim", {}, bob)
        row = _sql(self.db_path, "SELECT assigned_to FROM alerts WHERE id=?", (aid,))[0]
        self.assertIsNone(row["assigned_to"])

    def test_assign_to_specific_user(self):
        aid = _insert_alert(rule_id="150150")
        ana = _login(self.port, "ana", "anapass123")
        status, headers, _ = self._post(f"/alert/{aid}/assign", {"username": "bob"}, ana)
        self.assertEqual(status, 303)
        row = _sql(self.db_path, "SELECT assigned_to FROM alerts WHERE id=?", (aid,))[0]
        self.assertEqual(row["assigned_to"], "bob")
        events = _sql(self.db_path,
                      "SELECT event_type, new_value FROM alert_events WHERE alert_id=?", (aid,))
        reassigns = [e for e in events if e["event_type"] == "reassigned"]
        self.assertEqual(len(reassigns), 1)
        self.assertEqual(reassigns[0]["new_value"], "bob")

    def test_assign_unknown_user_rejected(self):
        aid = _insert_alert(rule_id="150151")
        ana = _login(self.port, "ana", "anapass123")
        status, _, _ = self._post(f"/alert/{aid}/assign", {"username": "nosuchuser"}, ana)
        self.assertEqual(status, 400)
        row = _sql(self.db_path, "SELECT assigned_to FROM alerts WHERE id=?", (aid,))[0]
        self.assertIsNone(row["assigned_to"])

    def test_assign_requires_assign_cap(self):
        aid = _insert_alert(rule_id="150152")
        viewer = _login(self.port, "viewer", "viewerpass1")
        status, _, _ = self._post(f"/alert/{aid}/assign", {"username": "bob"}, viewer)
        self.assertEqual(status, 403)

    def test_me_lists_only_own_open_alerts(self):
        a1 = _insert_alert(rule_id="200201")
        a2 = _insert_alert(rule_id="200202")
        ana = _login(self.port, "ana", "anapass123")
        bob = _login(self.port, "bob", "bobpass1234")
        self._post(f"/alert/{a1}/claim", {}, ana)
        self._post(f"/alert/{a2}/claim", {}, bob)

        status, _, body = _request(self.port, "/me", cookie=ana)
        self.assertEqual(status, 200)
        self.assertIn("200201", body)
        self.assertNotIn("200202", body)

        # A decided alert leaves the open queue.
        self._post(f"/alert/{a1}/feedback", {"verdict": "true_positive"}, ana)
        _, _, body = _request(self.port, "/me", cookie=ana)
        self.assertNotIn("200201", body)

    def test_case_claim_claims_members(self):
        for _ in range(3):
            _insert_alert(rule_id="300300", src_user="casey")
        ana = _login(self.port, "ana", "anapass123")
        status, _, _ = self._post("/case/user/casey/claim", {}, ana)
        self.assertEqual(status, 303)
        rows = _sql(self.db_path,
                    "SELECT assigned_to FROM alerts WHERE src_user='casey'")
        self.assertTrue(all(r["assigned_to"] == "ana" for r in rows))
        events = [r["event_type"] for r in _sql(
            self.db_path, "SELECT event_type FROM alert_events WHERE alert_id=0")]
        self.assertIn("case_claimed", events)

    def test_auto_assign_on_verdict(self):
        aid = _insert_alert(rule_id="400400")
        ana = _login(self.port, "ana", "anapass123")
        self._post(f"/alert/{aid}/feedback", {"verdict": "false_positive"}, ana)
        row = _sql(self.db_path, "SELECT assigned_to FROM alerts WHERE id=?", (aid,))[0]
        self.assertEqual(row["assigned_to"], "ana")


class TestCapabilities(_ServerTest):

    def test_read_only_denied_triage_with_audit_row(self):
        aid = _insert_alert()
        viewer = _login(self.port, "viewer", "viewerpass1")
        status, _, _ = self._post(f"/alert/{aid}/feedback", {"verdict": "true_positive"}, viewer)
        self.assertEqual(status, 403)
        events = [r for r in _sql(
            self.db_path,
            "SELECT event_type, actor FROM alert_events WHERE alert_id=0 AND event_type='access_denied'")]
        self.assertTrue(any(e["actor"] == "viewer" for e in events))

    def test_denied_caps_blocks_only_that_capability(self):
        from sift.storage import db
        aid = _insert_alert()
        db.set_user_caps("bob", denied_caps=["bulk"])
        try:
            bob = _login(self.port, "bob", "bobpass1234")
            status, _, _ = self._post(
                "/bulk-feedback", {"analyst_verdict": "true_positive", "ids": str(aid)}, bob)
            self.assertEqual(status, 403)
            # Single-alert triage still allowed.
            status, _, _ = self._post(f"/alert/{aid}/feedback", {"verdict": "true_positive"}, bob)
            self.assertEqual(status, 303)
        finally:
            db.set_user_caps("bob")

    def test_extra_caps_grants_capability(self):
        from sift.storage import db
        db.set_user_caps("viewer", extra_caps=["assign"])
        try:
            aid = _insert_alert()
            viewer = _login(self.port, "viewer", "viewerpass1")
            status, _, _ = self._post(f"/alert/{aid}/claim", {}, viewer)
            self.assertEqual(status, 303)
        finally:
            db.set_user_caps("viewer")


class TestScopes(_ServerTest):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from sift.storage import db
        db.create_user("otonly", "otpass12345", "analyst")
        db.add_scope("otonly", "target", "ot-")

    def test_scoped_dashboard_excludes_out_of_scope(self):
        _insert_alert(rule_id="500501", target="ot-plc-7")
        _insert_alert(rule_id="500502", target="corp-dc-1")
        ot = _login(self.port, "otonly", "otpass12345")
        status, _, body = _request(self.port, "/", cookie=ot)
        self.assertEqual(status, 200)
        self.assertIn("500501", body)
        self.assertNotIn("500502", body)

        # Unscoped users still see everything.
        ana = _login(self.port, "ana", "anapass123")
        _, _, body = _request(self.port, "/", cookie=ana)
        self.assertIn("500501", body)
        self.assertIn("500502", body)

    def test_out_of_scope_alert_fetch_404(self):
        aid = _insert_alert(rule_id="500503", target="corp-fs-2")
        ot = _login(self.port, "otonly", "otpass12345")
        status, _, _ = _request(self.port, f"/alert/{aid}", cookie=ot)
        self.assertEqual(status, 404)

    def test_feedback_on_out_of_scope_alert_moves_no_stats(self):
        aid = _insert_alert(rule_id="500599", target="corp-sql-9")
        ot = _login(self.port, "otonly", "otpass12345")
        status, _, _ = self._post(f"/alert/{aid}/feedback", {"verdict": "false_positive"}, ot)
        self.assertEqual(status, 404)
        rows = _sql(self.db_path, "SELECT * FROM rule_stats WHERE rule_id='500599'")
        self.assertEqual(rows, [])
        row = _sql(self.db_path, "SELECT analyst_verdict FROM alerts WHERE id=?", (aid,))[0]
        self.assertIsNone(row["analyst_verdict"])

    def test_scoped_case_view_shows_only_in_scope_members(self):
        _insert_alert(rule_id="600601", target="ot-hmi-1", src_user="dana")
        _insert_alert(rule_id="600602", target="corp-mail", src_user="dana")
        _insert_alert(rule_id="600603", target="ot-hmi-2", src_user="dana")
        ot = _login(self.port, "otonly", "otpass12345")
        status, _, body = _request(self.port, "/case/user/dana", cookie=ot)
        self.assertEqual(status, 200)
        self.assertIn("600601", body)
        self.assertIn("600603", body)
        self.assertNotIn("600602", body)


class TestAnalystTrust(unittest.TestCase):

    def setUp(self):
        self.server, self.port, self.db_path = _start_server()
        from sift.storage import db
        self.db = db

    def tearDown(self):
        self.server.shutdown()
        _cleanup(self.db_path)

    def test_overturn_counted_against_original_decider_only(self):
        aid = _insert_alert()
        self.db.record_feedback(aid, "false_positive", actor="ana")
        self.db.record_feedback(aid, "true_positive", actor="root")
        self.assertEqual(self.db.get_analyst_stat("ana")["overturned"], 1)
        self.assertEqual(self.db.get_analyst_stat("root")["overturned"], 0)
        self.assertEqual(self.db.get_analyst_stat("ana")["decisions"], 1)
        self.assertEqual(self.db.get_analyst_stat("root")["decisions"], 1)
        events = [r["event_type"] for r in _sql(
            self.db_path, "SELECT event_type FROM alert_events WHERE alert_id=?", (aid,))]
        self.assertIn("verdict_overturned", events)

    def test_self_redecision_increments_nothing(self):
        aid = _insert_alert()
        self.db.record_feedback(aid, "false_positive", actor="ana")
        self.db.record_feedback(aid, "true_positive", actor="ana")
        stat = self.db.get_analyst_stat("ana")
        self.assertEqual(stat["decisions"], 1)
        self.assertEqual(stat["overturned"], 0)

    def test_weight_neutral_below_min_decisions_and_never_above_one(self):
        import config as cfg
        _sql(self.db_path,
             "INSERT INTO analyst_stats (username, decisions, overturned) VALUES"
             " ('newbie', ?, 1), ('star', 500, 0), ('sloppy', 100, 60)",
             (cfg.ANALYST_TRUST_MIN_DECISIONS - 1,))
        stats = {s["username"]: s["weight"] for s in self.db.list_analyst_stats()}
        self.assertEqual(stats["newbie"], 1.0)   # no track record != distrust
        self.assertEqual(stats["star"], 1.0)     # never amplify
        self.assertLess(stats["sloppy"], 1.0)
        self.assertGreaterEqual(stats["sloppy"], cfg.ANALYST_TRUST_FLOOR)

    def test_low_trust_verdict_moves_tally_fractionally(self):
        _sql(self.db_path,
             "INSERT INTO analyst_stats (username, decisions, overturned)"
             " VALUES ('sloppy', 100, 60)")
        aid = _insert_alert(rule_id="700700")
        self.db.record_feedback(aid, "false_positive", actor="sloppy")
        row = _sql(self.db_path, "SELECT total, fp FROM rule_stats WHERE rule_id='700700'")[0]
        self.assertLess(row["fp"], 1.0)
        self.assertEqual(row["fp"], row["total"])
        # The applied weight is remembered so a re-decision undoes it exactly.
        self.db.record_feedback(aid, "true_positive", actor="root")
        row = _sql(self.db_path, "SELECT total, fp FROM rule_stats WHERE rule_id='700700'")[0]
        self.assertEqual(row["fp"], 0)
        self.assertEqual(row["total"], 1.0)  # root is neutral weight

    def test_disabled_trust_reproduces_integer_tallies(self):
        import config as cfg
        old = cfg.ANALYST_TRUST_ENABLED
        cfg.ANALYST_TRUST_ENABLED = False
        try:
            _sql(self.db_path,
                 "INSERT INTO analyst_stats (username, decisions, overturned)"
                 " VALUES ('sloppy', 100, 60)")
            aid = _insert_alert(rule_id="800800")
            self.db.record_feedback(aid, "false_positive", actor="sloppy")
            row = _sql(self.db_path, "SELECT total, fp FROM rule_stats WHERE rule_id='800800'")[0]
            self.assertEqual(row["total"], 1)
            self.assertEqual(row["fp"], 1)
        finally:
            cfg.ANALYST_TRUST_ENABLED = old


if __name__ == "__main__":
    unittest.main()
