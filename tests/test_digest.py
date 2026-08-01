"""
Digest email — db-layer state (digest_due/mark_digest_sent/recipients),
build/render logic, and send_digest_email/run_cycle with smtplib mocked out
(there's no in-process way to verify a real send — see GOALS.md T4 note).
"""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.storage import db
from sift.core import digest


def _insert_alert(rule_id="R1", target="host1", verdict="REVIEW", src_user="carol"):
    alert = {
        "source": "wazuh", "rule_id": rule_id, "rule_desc": "test",
        "rule_level": 5, "src_ip": "1.2.3.4", "src_user": src_user,
        "target": target, "file_hash": None, "raw": {},
    }
    return db.insert_alert(alert, 30, verdict, [])


def _set_last_sent(iso):
    conn = db.connect()
    try:
        conn.execute("UPDATE digest_state SET last_sent_at = ? WHERE id = 1", (iso,))
        conn.commit()
    finally:
        conn.close()


class DigestTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()
        self._orig_smtp = (config.SMTP_HOST, config.SMTP_PORT, config.SMTP_USER,
                           config.SMTP_PASSWORD, config.SMTP_FROM, config.SMTP_USE_TLS,
                           config.DIGEST_INTERVAL_HOURS)

    def tearDown(self):
        os.unlink(self._tmp.name)
        (config.SMTP_HOST, config.SMTP_PORT, config.SMTP_USER, config.SMTP_PASSWORD,
         config.SMTP_FROM, config.SMTP_USE_TLS, config.DIGEST_INTERVAL_HOURS) = self._orig_smtp


class TestDigestState(DigestTestCase):

    def test_due_when_never_sent(self):
        self.assertTrue(db.digest_due(24))

    def test_not_due_right_after_send(self):
        db.mark_digest_sent()
        self.assertFalse(db.digest_due(24))

    def test_due_again_after_interval_elapses(self):
        db.mark_digest_sent()
        _set_last_sent("2000-01-01T00:00:00")
        self.assertTrue(db.digest_due(24))

    def test_last_sent_at_roundtrip(self):
        self.assertIsNone(db.digest_last_sent_at())
        db.mark_digest_sent()
        self.assertIsNotNone(db.digest_last_sent_at())


class TestNotificationRecipients(DigestTestCase):

    def test_only_active_with_email(self):
        db.create_user("ana", "anapass123", "analyst")
        db.create_user("bob", "bobpass123", "analyst")
        db.create_user("noemail", "nopass1234", "analyst")
        db.update_user_email("ana", "ana@example.org")
        db.update_user_email("bob", "bob@example.org")
        db.set_user_active("bob", False)
        recipients = {r["username"]: r["email"] for r in db.list_notification_recipients()}
        self.assertEqual(recipients, {"ana": "ana@example.org"})

    def test_email_can_be_cleared(self):
        db.create_user("ana", "anapass123", "analyst")
        db.update_user_email("ana", "ana@example.org")
        db.update_user_email("ana", "")
        self.assertEqual(db.list_notification_recipients(), [])


class TestBuildAndRenderDigest(DigestTestCase):

    def test_filters_to_verdict_and_since(self):
        db.create_user("ana", "anapass123", "analyst")
        old_id = _insert_alert(verdict="ESCALATE")
        conn = db.connect()
        conn.execute("UPDATE alerts SET received_at = '2000-01-01T00:00:00' WHERE id = ?", (old_id,))
        conn.commit()
        conn.close()
        _insert_alert(verdict="JUNK")  # wrong verdict, excluded
        new_id = _insert_alert(verdict="REVIEW")  # new + right verdict, included
        alerts = digest.build_digest_for_recipient("ana", since="2020-01-01T00:00:00")
        ids = [a["id"] for a in alerts]
        self.assertEqual(ids, [new_id])

    def test_respects_scopes(self):
        db.create_user("ana", "anapass123", "analyst")
        db.add_scope("ana", "target", "dc01")
        _insert_alert(target="dc01", verdict="ESCALATE")
        _insert_alert(target="other", verdict="ESCALATE")
        alerts = digest.build_digest_for_recipient("ana", since="2000-01-01T00:00:00")
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["target"], "dc01")

    def test_render_empty(self):
        text = digest.render_digest_text([])
        self.assertIn("No new", text)

    def test_render_with_alerts(self):
        aid = _insert_alert(rule_id="R42", target="dc01", verdict="ESCALATE")
        alerts = [db.get_alert(aid)]
        text = digest.render_digest_text(alerts)
        self.assertIn("ESCALATE", text)
        self.assertIn(f"#{aid}", text)
        self.assertIn("dc01", text)


class TestSendDigestEmail(DigestTestCase):

    def setUp(self):
        super().setUp()
        config.SMTP_HOST = "smtp.example.org"
        config.SMTP_PORT = 587
        config.SMTP_USER = "sift"
        config.SMTP_PASSWORD = "secret"
        config.SMTP_FROM = "sift@example.org"

    def test_starttls_path(self):
        config.SMTP_USE_TLS = True
        with patch("smtplib.SMTP") as mock_smtp:
            server = MagicMock()
            mock_smtp.return_value.__enter__.return_value = server
            digest.send_digest_email("analyst@example.org", "subject", "body")
            mock_smtp.assert_called_once_with("smtp.example.org", 587, timeout=10)
            server.starttls.assert_called_once()
            server.login.assert_called_once_with("sift", "secret")
            server.send_message.assert_called_once()

    def test_ssl_path(self):
        config.SMTP_USE_TLS = False
        with patch("smtplib.SMTP_SSL") as mock_ssl:
            server = MagicMock()
            mock_ssl.return_value.__enter__.return_value = server
            digest.send_digest_email("analyst@example.org", "subject", "body")
            mock_ssl.assert_called_once_with("smtp.example.org", 587, timeout=10)
            server.login.assert_called_once_with("sift", "secret")
            server.send_message.assert_called_once()

    def test_message_headers(self):
        config.SMTP_USE_TLS = True
        with patch("smtplib.SMTP") as mock_smtp:
            server = MagicMock()
            mock_smtp.return_value.__enter__.return_value = server
            digest.send_digest_email("analyst@example.org", "the subject", "the body")
            sent_msg = server.send_message.call_args[0][0]
            self.assertEqual(sent_msg["To"], "analyst@example.org")
            self.assertEqual(sent_msg["From"], "sift@example.org")
            self.assertEqual(sent_msg["Subject"], "the subject")
            self.assertIn("the body", sent_msg.get_content())


class TestRunCycle(DigestTestCase):

    def setUp(self):
        super().setUp()
        config.SMTP_HOST = "smtp.example.org"
        config.DIGEST_INTERVAL_HOURS = 24

    def test_skips_without_smtp_host(self):
        config.SMTP_HOST = ""
        db.create_user("ana", "anapass123", "analyst")
        db.update_user_email("ana", "ana@example.org")
        with patch.object(digest, "send_digest_email") as mock_send:
            digest.run_cycle()
            mock_send.assert_not_called()
        self.assertIsNone(db.digest_last_sent_at())

    def test_skips_when_not_due(self):
        db.mark_digest_sent()
        db.create_user("ana", "anapass123", "analyst")
        db.update_user_email("ana", "ana@example.org")
        with patch.object(digest, "send_digest_email") as mock_send:
            digest.run_cycle()
            mock_send.assert_not_called()

    def test_sends_to_each_recipient_and_marks_sent(self):
        db.create_user("ana", "anapass123", "analyst")
        db.create_user("bob", "bobpass123", "analyst")
        db.update_user_email("ana", "ana@example.org")
        db.update_user_email("bob", "bob@example.org")
        _insert_alert(verdict="ESCALATE")
        with patch.object(digest, "send_digest_email") as mock_send:
            digest.run_cycle()
            self.assertEqual(mock_send.call_count, 2)
            recipients = {c.args[0] for c in mock_send.call_args_list}
            self.assertEqual(recipients, {"ana@example.org", "bob@example.org"})
        self.assertIsNotNone(db.digest_last_sent_at())

    def test_marks_sent_even_with_no_recipients(self):
        with patch.object(digest, "send_digest_email") as mock_send:
            digest.run_cycle()
            mock_send.assert_not_called()
        self.assertIsNotNone(db.digest_last_sent_at())

    def test_send_failure_does_not_block_other_recipients(self):
        db.create_user("ana", "anapass123", "analyst")
        db.create_user("bob", "bobpass123", "analyst")
        db.update_user_email("ana", "ana@example.org")
        db.update_user_email("bob", "bob@example.org")
        with patch.object(digest, "send_digest_email", side_effect=[Exception("smtp down"), None]) as mock_send:
            digest.run_cycle()
            self.assertEqual(mock_send.call_count, 2)
        self.assertIsNotNone(db.digest_last_sent_at())


if __name__ == "__main__":
    unittest.main()
