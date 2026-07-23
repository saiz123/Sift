"""
SQLite storage backend — sift's zero-dependency default.

Owns the connection primitives (opening the single-file DB, WAL mode, the busy
timeout). Query logic still lives in db.py, which routes every connection
through the selected backend so a future Postgres backend can slot in behind the
same seam without touching the ~120 call sites.
"""

import sqlite3

import config

NAME = "sqlite"
# Parameter placeholder in SQL strings (sqlite3 uses "?"). Exposed so db.py can
# stay backend-agnostic once queries are parameterised through the backend.
PLACEHOLDER = "?"


def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn
