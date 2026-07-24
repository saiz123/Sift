"""
Tests for the storage backend seam (sift/storage/db.get_backend + the sqlite /
postgres backends). SQLite stays the zero-dependency default; Postgres is an
opt-in, lazily-imported stub for now.
"""
import os
import sys
import tempfile
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.storage import db, sqlite_backend


class BackendSelectionTestCase(unittest.TestCase):

    def setUp(self):
        self._orig_storage = config.STORAGE
        self._orig_dsn = config.DB_DSN
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name

    def tearDown(self):
        config.STORAGE = self._orig_storage
        config.DB_DSN = self._orig_dsn
        os.unlink(self._tmp.name)


class TestBackendSelection(BackendSelectionTestCase):

    def test_default_is_sqlite(self):
        config.STORAGE = "sqlite"
        self.assertIs(db.get_backend(), sqlite_backend)
        self.assertEqual(db.get_backend().NAME, "sqlite")

    def test_unknown_backend_raises(self):
        config.STORAGE = "mysql"
        with self.assertRaises(ValueError):
            db.get_backend()

    def test_sqlite_connect_and_init(self):
        config.STORAGE = "sqlite"
        db.init_db()
        conn = db.connect()
        try:
            self.assertEqual(db.schema_version(conn), db.MIGRATIONS[-1][0])
        finally:
            conn.close()

    def test_sqlite_backend_uses_qmark_placeholder(self):
        self.assertEqual(sqlite_backend.PLACEHOLDER, "?")


class TestPostgresStub(BackendSelectionTestCase):

    def test_postgres_selected_returns_backend_module(self):
        config.STORAGE = "postgres"
        backend = db.get_backend()
        self.assertEqual(backend.NAME, "postgres")
        self.assertEqual(backend.PLACEHOLDER, "%s")

    def test_postgres_without_dsn_raises_value_error(self):
        config.STORAGE = "postgres"
        config.DB_DSN = ""
        with self.assertRaises(ValueError):
            db.connect()

    def test_postgres_with_dsn_raises_clear_error(self):
        config.STORAGE = "postgres"
        config.DB_DSN = "postgresql://user@host/db"
        # psycopg missing -> RuntimeError; present but unported -> NotImplementedError.
        with self.assertRaises((RuntimeError, NotImplementedError)):
            db.connect()


if __name__ == "__main__":
    unittest.main()
