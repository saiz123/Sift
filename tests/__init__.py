"""Test-suite package initialization.

By default this does nothing and the suite runs against SQLite exactly as
before. When ``SIFT_TEST_PG_DSN`` is set, the entire suite instead runs against
that PostgreSQL database:

    SIFT_TEST_PG_DSN=postgresql://postgres:sift@localhost:5432/postgres \
        python -m unittest discover -s tests

This module (imported once by unittest discovery, before any test module loads)
switches the storage backend to postgres and wraps ``db.init_db`` so that the
Postgres schema is reset before each test re-initializes it — giving every test
a clean database the same way the tempfile-per-test pattern does on SQLite,
without editing the ~20 test files that call ``db.init_db()`` in setUp.
"""
import os

_PG_DSN = os.environ.get("SIFT_TEST_PG_DSN")

if _PG_DSN:
    import config
    from sift.storage import db

    config.STORAGE = "postgres"
    config.DB_DSN = _PG_DSN

    _real_init_db = db.init_db

    def _init_db_with_reset():
        # Drop and recreate the public schema so each test starts from a clean
        # database, then run the real migrations + startup hygiene. Gated behind
        # SIFT_TEST_PG_DSN and defined only here in the test package, so the
        # production db.init_db() is never wrapped and never drops anything.
        conn = db.connect()
        try:
            with conn:
                conn.execute("DROP SCHEMA public CASCADE")
                conn.execute("CREATE SCHEMA public")
        finally:
            conn.close()
        _real_init_db()

    db.init_db = _init_db_with_reset
