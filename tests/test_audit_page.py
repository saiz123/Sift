"""
Tests for the admin /audit page and audit-log retention.
"""
import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

try:
    from test_auth_hardening import _start_server, _request, _login, _cleanup, _sql
except ImportError:  # running as tests.test_audit_page
    from tests.test_auth_hardening import _start_server, _request, _login, _cleanup, _sql


class TestAuditPage(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_audit_page_admin_only(self):
        admin = _login(self.port, "root", "rootpass123")
        status, _, body = _request(self.port, "/audit", cookie=admin)
        self.assertEqual(status, 200)
        self.assertIn("Signed in", body)  # the login_success events render

        analyst = _login(self.port, "ana", "anapass123")
        status, _, _ = _request(self.port, "/audit", cookie=analyst)
        self.assertEqual(status, 403)
        events = [r["event_type"] for r in _sql(
            self.db_path, "SELECT event_type FROM alert_events WHERE alert_id=0")]
        self.assertIn("access_denied", events)

    def test_actor_and_action_filters(self):
        admin = _login(self.port, "root", "rootpass123")
        status, _, body = _request(self.port, "/audit?actor=root", cookie=admin)
        self.assertEqual(status, 200)
        self.assertIn("root", body)
        status, _, body = _request(self.port, "/audit?action=login_failed", cookie=admin)
        self.assertEqual(status, 200)
        self.assertNotIn("Signed in</td>", body)

    def test_pagination(self):
        from sift.storage import db
        for i in range(60):
            db.log_event(0, "login_success", actor=f"bulkuser{i}")
        admin = _login(self.port, "root", "rootpass123")
        status, _, body = _request(self.port, "/audit", cookie=admin)
        self.assertIn("older", body)
        status, _, body = _request(self.port, "/audit?page=2", cookie=admin)
        self.assertEqual(status, 200)
        self.assertIn("newer", body)

    def test_retention_purge(self):
        from sift.storage import db
        _sql(self.db_path,
             "INSERT INTO alert_events (alert_id, event_type, created_at)"
             " VALUES (0, 'login_success', '2020-01-01T00:00:00')")
        self.assertEqual(db.purge_old_events(0), 0)  # 0 disables
        self.assertGreaterEqual(db.purge_old_events(30), 1)
        rows = _sql(self.db_path,
                    "SELECT * FROM alert_events WHERE created_at < '2021-01-01'")
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
