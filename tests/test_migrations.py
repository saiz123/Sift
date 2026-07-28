"""
Tests for the numbered migration framework in sift.storage.db.

Covers: a fresh DB reaches head, run_migrations is idempotent, and a DB that
predates the framework (an old schema with no schema_migrations ledger, missing
the columns that used to be added ad-hoc) upgrades cleanly onto the ledger.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.storage import db

# Under the Postgres test harness (SIFT_TEST_PG_DSN), the framework tests below
# that only use db.init_db()/schema_version() run on Postgres too; the ones that
# introspect via PRAGMA or hand-build a legacy SQLite schema are SQLite-specific
# and skip.
_ON_PG = bool(os.environ.get("SIFT_TEST_PG_DSN"))


class MigrationTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name

    def tearDown(self):
        os.unlink(self._tmp.name)

    def _cols(self, conn, table):
        return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


class TestFreshDatabase(MigrationTestCase):

    def test_fresh_db_reaches_head(self):
        db.init_db()
        conn = db.connect()
        try:
            self.assertEqual(db.schema_version(conn), db.MIGRATIONS[-1][0])
        finally:
            conn.close()

    def test_all_migrations_recorded(self):
        db.init_db()
        conn = db.connect()
        try:
            recorded = {row["version"] for row in conn.execute("SELECT version FROM schema_migrations")}
            self.assertEqual(recorded, {v for v, _ in db.MIGRATIONS})
        finally:
            conn.close()

    @unittest.skipIf(_ON_PG, "column introspection here uses SQLite PRAGMA table_info")
    def test_expected_tables_and_columns_exist(self):
        db.init_db()
        conn = db.connect()
        try:
            tables = {row["name"] for row in
                      conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for t in ("alerts", "rule_stats", "rule_target_stats", "enrich_cache",
                      "alert_events", "users", "sessions", "scopes", "analyst_stats",
                      "schema_migrations"):
                self.assertIn(t, tables)
            # columns that were historically added by ad-hoc ALTERs
            self.assertLessEqual(
                {"snoozed_until", "source", "assigned_to", "assigned_at", "stat_weight"},
                self._cols(conn, "alerts"),
            )
            self.assertIn("last_seen", self._cols(conn, "sessions"))
            self.assertLessEqual({"extra_caps", "denied_caps"}, self._cols(conn, "users"))
        finally:
            conn.close()


class TestIdempotency(MigrationTestCase):

    def test_running_twice_is_a_noop(self):
        db.init_db()
        db.init_db()  # must not raise or duplicate
        conn = db.connect()
        try:
            self.assertEqual(db.schema_version(conn), db.MIGRATIONS[-1][0])
            count = conn.execute("SELECT COUNT(*) AS c FROM schema_migrations").fetchone()["c"]
            self.assertEqual(count, len(db.MIGRATIONS))
        finally:
            conn.close()

    def test_run_migrations_on_head_does_nothing(self):
        db.init_db()
        conn = db.connect()
        try:
            before = conn.execute("SELECT version, applied_at FROM schema_migrations "
                                  "ORDER BY version").fetchall()
            db.run_migrations(conn)
            after = conn.execute("SELECT version, applied_at FROM schema_migrations "
                                 "ORDER BY version").fetchall()
            self.assertEqual([tuple(r) for r in before], [tuple(r) for r in after])
        finally:
            conn.close()


@unittest.skipIf(_ON_PG, "hand-builds a legacy SQLite schema; SQLite-specific")
class TestUpgradeFromPreFramework(MigrationTestCase):
    """Simulate a DB created before the migration framework: base tables present
    but missing the ad-hoc columns and with no schema_migrations ledger."""

    def _make_legacy_db(self):
        conn = sqlite3.connect(self._tmp.name)
        conn.executescript(
            """
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at TEXT NOT NULL,
                rule_id TEXT, rule_desc TEXT, rule_level INTEGER,
                src_ip TEXT, src_user TEXT, target TEXT, file_hash TEXT,
                score INTEGER NOT NULL, verdict TEXT NOT NULL,
                receipt_json TEXT NOT NULL, raw_json TEXT NOT NULL,
                analyst_verdict TEXT, decided_at TEXT
            );
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
                salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst',
                created_at TEXT NOT NULL
            );
            CREATE TABLE sessions (
                token TEXT PRIMARY KEY, username TEXT NOT NULL,
                csrf_token TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            """
        )
        # An alert row and a legacy-format (non-hex) session token that the
        # v1.10 hashing migration must purge.
        conn.execute(
            "INSERT INTO alerts (received_at, score, verdict, receipt_json, raw_json) "
            "VALUES ('2026-07-01T00:00:00', 30, 'REVIEW', '[]', '{}')"
        )
        conn.execute(
            "INSERT INTO sessions (token, username, csrf_token, expires_at) "
            "VALUES ('legacy-base64-token', 'bob', 'csrf', '2030-01-01T00:00:00')"
        )
        conn.commit()
        conn.close()

    def test_legacy_db_upgrades_to_head(self):
        self._make_legacy_db()
        db.init_db()
        conn = db.connect()
        try:
            self.assertEqual(db.schema_version(conn), db.MIGRATIONS[-1][0])
            # ad-hoc columns now present
            self.assertLessEqual(
                {"snoozed_until", "source", "assigned_to", "stat_weight"},
                self._cols(conn, "alerts"),
            )
            self.assertLessEqual({"is_active", "extra_caps", "denied_caps"},
                                 self._cols(conn, "users"))
            self.assertIn("last_seen", self._cols(conn, "sessions"))
        finally:
            conn.close()

    def test_existing_data_preserved(self):
        self._make_legacy_db()
        db.init_db()
        conn = db.connect()
        try:
            n = conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
            self.assertEqual(n, 1)
        finally:
            conn.close()

    def test_legacy_session_token_purged(self):
        self._make_legacy_db()
        db.init_db()
        conn = db.connect()
        try:
            n = conn.execute("SELECT COUNT(*) AS c FROM sessions").fetchone()["c"]
            self.assertEqual(n, 0)  # non-hex token purged by migration 4
        finally:
            conn.close()

    def test_upgrade_is_idempotent(self):
        self._make_legacy_db()
        db.init_db()
        db.init_db()  # second pass must be a no-op
        conn = db.connect()
        try:
            count = conn.execute("SELECT COUNT(*) AS c FROM schema_migrations").fetchone()["c"]
            self.assertEqual(count, len(db.MIGRATIONS))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
