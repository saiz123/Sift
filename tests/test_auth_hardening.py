"""
End-to-end tests for the v1.10 auth hardening: legacy-hash upgrade, hashed
session tokens at rest, idle timeout, per-account lockout, deactivate-first
account retirement, and the reset-password CLI.
"""
import argparse
import hashlib
import os
import re
import sqlite3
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

    from sift import ratelimit
    ratelimit._login_failures.clear()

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


def _csrf_from(port, path, cookie):
    _, _, body = _request(port, path, cookie=cookie)
    m = re.search(r'name="csrf_token" value="([^"]+)"', body)
    return m.group(1) if m else ""


def _sql(db_path, query, params=()):
    """Run a DB-state query/mutation for a test assertion.

    On SQLite (the default) it reads the file directly — fast, no lock waits. On
    Postgres (SIFT_TEST_PG_DSN) it routes through the active backend so the same
    standard-SQL assertions work there too. The queries used here are portable.
    """
    if getattr(config, "STORAGE", "sqlite") == "postgres":
        from sift.storage import db
        conn = db.connect()
        try:
            with conn:
                return conn.execute(query, params).fetchall()
        finally:
            conn.close()
    conn = sqlite3.connect(db_path)
    try:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query, params).fetchall()
        conn.commit()
    finally:
        conn.close()
    return rows


def _cleanup(db_path):
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(db_path + suffix)
        except OSError:
            pass


class TestPasswordHashUpgrade(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_new_hashes_are_self_describing(self):
        import config as cfg
        row = _sql(self.db_path, "SELECT password_hash, salt FROM users WHERE username='root'")[0]
        self.assertTrue(row["password_hash"].startswith(f"pbkdf2_sha256${cfg.PBKDF2_ITERATIONS}$"))
        self.assertEqual(row["salt"], "")

    def test_legacy_hash_upgrades_on_login(self):
        import config as cfg
        # Insert a user the pre-v1.10 way: bare hex hash + salt column @ 260k.
        salt = "ab" * 32
        legacy = hashlib.pbkdf2_hmac(
            "sha256", b"legacypass1", salt.encode(), 260_000).hex()
        _sql(self.db_path,
             "INSERT INTO users (username, password_hash, salt, role, created_at)"
             " VALUES ('oldtimer', ?, ?, 'analyst', '2025-01-01T00:00:00')",
             (legacy, salt))

        self.assertIsNone(_login(self.port, "oldtimer", "wrongpass99"))
        row = _sql(self.db_path, "SELECT password_hash FROM users WHERE username='oldtimer'")[0]
        self.assertEqual(row["password_hash"], legacy)  # no rehash on failure

        self.assertIsNotNone(_login(self.port, "oldtimer", "legacypass1"))
        row = _sql(self.db_path, "SELECT password_hash, salt FROM users WHERE username='oldtimer'")[0]
        self.assertTrue(row["password_hash"].startswith(f"pbkdf2_sha256${cfg.PBKDF2_ITERATIONS}$"))
        self.assertEqual(row["salt"], "")
        # And the upgraded hash still verifies.
        self.assertIsNotNone(_login(self.port, "oldtimer", "legacypass1"))


class TestSessionHardening(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_session_table_stores_hash_not_cookie(self):
        cookie = _login(self.port, "root", "rootpass123")
        tokens = [r["token"] for r in _sql(self.db_path, "SELECT token FROM sessions")]
        self.assertNotIn(cookie, tokens)
        self.assertIn(hashlib.sha256(cookie.encode()).hexdigest(), tokens)

        status, _, _ = _request(self.port, "/", cookie=cookie)
        self.assertEqual(status, 200)

        csrf = _csrf_from(self.port, "/account", cookie)
        _request(self.port, "/logout", "POST", {"csrf_token": csrf}, cookie=cookie)
        tokens = [r["token"] for r in _sql(self.db_path, "SELECT token FROM sessions")]
        self.assertNotIn(hashlib.sha256(cookie.encode()).hexdigest(), tokens)

    def test_init_db_purges_legacy_raw_token_rows(self):
        _sql(self.db_path,
             "INSERT INTO sessions (token, username, csrf_token, expires_at)"
             " VALUES ('raw-urlsafe-token_ABC123', 'root', 'x', '2099-01-01T00:00:00')")
        from sift.storage import db
        db.init_db()
        rows = _sql(self.db_path, "SELECT token FROM sessions WHERE token='raw-urlsafe-token_ABC123'")
        self.assertEqual(rows, [])

    def test_idle_timeout_expires_session(self):
        import config as cfg
        cookie = _login(self.port, "root", "rootpass123")
        thash = hashlib.sha256(cookie.encode()).hexdigest()
        _sql(self.db_path, "UPDATE sessions SET last_seen='2020-01-01T00:00:00' WHERE token=?", (thash,))
        status, headers, _ = _request(self.port, "/", cookie=cookie)
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])
        self.assertEqual(_sql(self.db_path, "SELECT * FROM sessions WHERE token=?", (thash,)), [])

        # With the idle timeout disabled, a stale session stays valid.
        cookie = _login(self.port, "root", "rootpass123")
        thash = hashlib.sha256(cookie.encode()).hexdigest()
        _sql(self.db_path, "UPDATE sessions SET last_seen='2020-01-01T00:00:00' WHERE token=?", (thash,))
        old_idle = cfg.SESSION_IDLE_HOURS
        cfg.SESSION_IDLE_HOURS = 0
        try:
            status, _, _ = _request(self.port, "/", cookie=cookie)
            self.assertEqual(status, 200)
        finally:
            cfg.SESSION_IDLE_HOURS = old_idle

    def test_activity_refreshes_last_seen(self):
        cookie = _login(self.port, "root", "rootpass123")
        thash = hashlib.sha256(cookie.encode()).hexdigest()
        _sql(self.db_path, "UPDATE sessions SET last_seen='2024-01-01T00:00:00' WHERE token=?", (thash,))
        import config as cfg
        old_idle = cfg.SESSION_IDLE_HOURS
        cfg.SESSION_IDLE_HOURS = 0  # keep the stale session alive for this check
        try:
            _request(self.port, "/", cookie=cookie)
        finally:
            cfg.SESSION_IDLE_HOURS = old_idle
        row = _sql(self.db_path, "SELECT last_seen FROM sessions WHERE token=?", (thash,))[0]
        self.assertGreater(row["last_seen"], "2024-01-01T00:00:00")


class TestAccountLockout(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import config as cfg
        cls._old_ip_max = cfg.RATE_LIMIT_LOGIN_MAX
        cfg.RATE_LIMIT_LOGIN_MAX = 1000  # keep the per-IP limiter out of the way
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        import config as cfg
        cfg.RATE_LIMIT_LOGIN_MAX = cls._old_ip_max
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_lockout_after_threshold_and_backoff(self):
        import config as cfg
        for _ in range(cfg.LOGIN_LOCKOUT_THRESHOLD):
            self.assertIsNone(_login(self.port, "ana", "wrongpass99"))
        row = _sql(self.db_path, "SELECT failed_count, locked_until FROM users WHERE username='ana'")[0]
        self.assertEqual(row["failed_count"], cfg.LOGIN_LOCKOUT_THRESHOLD)
        self.assertIsNotNone(row["locked_until"])

        # Correct password while locked: same generic error, no session.
        status, headers, body = _request(
            self.port, "/login", "POST", {"username": "ana", "password": "anapass123"})
        self.assertEqual(status, 200)
        self.assertNotIn("Set-Cookie", headers)
        self.assertIn("Invalid username or password.", body)

        events = [r["event_type"] for r in _sql(
            self.db_path, "SELECT event_type FROM alert_events WHERE alert_id=0")]
        self.assertIn("account_locked", events)
        self.assertIn("login_locked_out", events)

        # Another failure past the threshold doubles the backoff.
        _sql(self.db_path, "UPDATE users SET locked_until='2020-01-01T00:00:00' WHERE username='ana'")
        self.assertIsNone(_login(self.port, "ana", "wrongpass99"))
        from sift.storage import db
        self.assertIsNotNone(db.is_user_locked("ana"))

        # Once the lock expires, the right password clears everything.
        _sql(self.db_path, "UPDATE users SET locked_until='2020-01-01T00:00:00' WHERE username='ana'")
        self.assertIsNotNone(_login(self.port, "ana", "anapass123"))
        row = _sql(self.db_path, "SELECT failed_count, locked_until FROM users WHERE username='ana'")[0]
        self.assertEqual(row["failed_count"], 0)
        self.assertIsNone(row["locked_until"])

    def test_unknown_user_gets_same_generic_error(self):
        status, _, body = _request(
            self.port, "/login", "POST", {"username": "ghost", "password": "whatever99"})
        self.assertEqual(status, 200)
        self.assertIn("Invalid username or password.", body)


class TestDeactivation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def setUp(self):
        self.admin = _login(self.port, "root", "rootpass123")
        self.assertIsNotNone(self.admin)
        self.csrf = _csrf_from(self.port, "/users", self.admin)

    def _admin_post(self, path, data):
        return _request(self.port, path, "POST",
                        {"csrf_token": self.csrf, **data}, cookie=self.admin)

    def test_deactivate_ends_sessions_and_blocks_login(self):
        ana = _login(self.port, "ana", "anapass123")
        status, headers, _ = self._admin_post("/users/deactivate", {"username": "ana"})
        self.assertIn("notice", headers["Location"])

        status, headers, _ = _request(self.port, "/", cookie=ana)
        self.assertEqual(status, 303)
        self.assertIn("/login", headers["Location"])
        self.assertIsNone(_login(self.port, "ana", "anapass123"))

        _, _, body = _request(self.port, "/users", cookie=self.admin)
        self.assertIn("deactivated", body)
        self.assertIn("/users/reactivate", body)

        status, headers, _ = self._admin_post("/users/reactivate", {"username": "ana"})
        self.assertIn("notice", headers["Location"])
        self.assertIsNotNone(_login(self.port, "ana", "anapass123"))

    def test_cannot_deactivate_self_or_last_admin(self):
        _, headers, _ = self._admin_post("/users/deactivate", {"username": "root"})
        self.assertIn("error", headers["Location"])

    def test_delete_requires_deactivation(self):
        self._admin_post("/users/create",
                         {"username": "gone", "password": "gonepass123", "role": "analyst"})
        _, headers, _ = self._admin_post("/users/delete", {"username": "gone"})
        self.assertIn("error", headers["Location"])
        self._admin_post("/users/deactivate", {"username": "gone"})
        _, headers, _ = self._admin_post("/users/delete", {"username": "gone"})
        self.assertIn("notice", headers["Location"])


class TestResetPasswordCLI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_reset_password_ends_sessions_and_unlocks(self):
        import cli
        from sift.storage import db
        ana = _login(self.port, "ana", "anapass123")
        self.assertIsNotNone(ana)
        db.set_user_active("ana", False)

        cli.cmd_reset_password(argparse.Namespace(
            username="ana", password="freshpass123", activate=True))

        status, headers, _ = _request(self.port, "/", cookie=ana)
        self.assertEqual(status, 303)  # old session is gone
        self.assertIsNone(_login(self.port, "ana", "anapass123"))
        self.assertIsNotNone(_login(self.port, "ana", "freshpass123"))

    def test_reset_password_unknown_user_exits(self):
        import cli
        with self.assertRaises(SystemExit):
            cli.cmd_reset_password(argparse.Namespace(
                username="nobody", password="whatever123", activate=False))


class TestCSRFProtection(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_feedback_without_csrf_token_is_rejected(self):
        ana = _login(self.port, "ana", "anapass123")
        self.assertIsNotNone(ana)
        status, _, body = _request(
            self.port, "/alert/1/feedback", "POST",
            {"verdict": "true_positive"}, cookie=ana)
        self.assertEqual(status, 403)
        self.assertIn("CSRF", body)

    def test_feedback_with_wrong_csrf_token_is_rejected(self):
        ana = _login(self.port, "ana", "anapass123")
        self.assertIsNotNone(ana)
        status, _, body = _request(
            self.port, "/alert/1/feedback", "POST",
            {"verdict": "true_positive", "csrf_token": "not-the-real-token"},
            cookie=ana)
        self.assertEqual(status, 403)
        self.assertIn("CSRF", body)

    def test_feedback_with_valid_csrf_token_is_accepted(self):
        ana = _login(self.port, "ana", "anapass123")
        self.assertIsNotNone(ana)
        csrf = _csrf_from(self.port, "/account", ana)
        self.assertTrue(csrf)
        status, _, _ = _request(
            self.port, "/alert/1/feedback", "POST",
            {"verdict": "true_positive", "csrf_token": csrf}, cookie=ana)
        self.assertIn(status, (303, 404))  # never 403 with a valid token


class TestLoginRateLimit(unittest.TestCase):
    """Per-IP login throttling (sift/ratelimit.py), distinct from the
    per-account lockout covered by TestAccountLockout."""

    @classmethod
    def setUpClass(cls):
        import config as cfg
        cls._old_ip_max = cfg.RATE_LIMIT_LOGIN_MAX
        cls._old_threshold = cfg.LOGIN_LOCKOUT_THRESHOLD
        cfg.RATE_LIMIT_LOGIN_MAX = 3
        cfg.LOGIN_LOCKOUT_THRESHOLD = 1000  # keep per-account lockout out of the way
        cls.server, cls.port, cls.db_path = _start_server()

    @classmethod
    def tearDownClass(cls):
        import config as cfg
        cfg.RATE_LIMIT_LOGIN_MAX = cls._old_ip_max
        cfg.LOGIN_LOCKOUT_THRESHOLD = cls._old_threshold
        cls.server.shutdown()
        _cleanup(cls.db_path)

    def test_per_ip_limit_returns_429_distinct_from_account_lockout(self):
        import config as cfg
        # Spread failures across distinct, nonexistent usernames so no single
        # account's lockout counter fires — only the shared per-IP bucket can.
        for i in range(cfg.RATE_LIMIT_LOGIN_MAX):
            status, _, body = _request(
                self.port, "/login", "POST",
                {"username": f"ghost{i}", "password": "whatever99"})
            self.assertEqual(status, 200)
            self.assertIn("Invalid username or password.", body)

        status, _, body = _request(
            self.port, "/login", "POST",
            {"username": "ghost-over-limit", "password": "whatever99"})
        self.assertEqual(status, 429)
        self.assertIn("Too many failed attempts", body)

        events = [r["event_type"] for r in _sql(
            self.db_path, "SELECT event_type FROM alert_events WHERE alert_id=0")]
        self.assertIn("login_rate_limited", events)


if __name__ == "__main__":
    unittest.main()
