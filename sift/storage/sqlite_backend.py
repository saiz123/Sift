"""
SQLite storage backend — sift's zero-dependency default.

Owns the SQLite-specific pieces: the connection primitives (single-file DB, WAL
mode, busy timeout), the schema migrations (AUTOINCREMENT DDL, PRAGMA
introspection), and the handful of statements whose syntax diverges from
standard SQL (GLOB hygiene, ``instr`` scope matching, boolean SUM aggregates,
``INSERT OR IGNORE``, ``BEGIN IMMEDIATE`` writer serialization). Every
dialect-portable query is shared from ``_queries`` and re-exported below, so the
Postgres backend implements the same interface from the same source of truth.
"""

import sqlite3

import config
from ._queries import (  # noqa: F401 — re-exported as this backend's interface
    add_scope,
    adjust_rule_stats,
    adjust_rule_target_stats,
    alert_filters,
    alerts_in_window,
    applied_migration_versions,
    apply_feedback_verdict,
    attack_json_since,
    bulk_assign,
    bulk_snooze,
    bump_analyst_decisions,
    bump_analyst_overturned,
    cache_get,
    cache_set,
    claim_due_enrichments,
    clear_assigned_to,
    clear_demo_tables,
    clear_login_failures,
    close_case_row,
    count_admins,
    count_my_open,
    count_pending_enrichments,
    count_recent_duplicates,
    count_users,
    daily_verdict_counts,
    delete_pending_enrichment,
    delete_saved_filter,
    delete_scope,
    delete_session_by_hash,
    delete_sessions_for_user,
    delete_user,
    ensure_migrations_table,
    enqueue_enrichment,
    get_alert,
    get_alert_events,
    get_analyst_record,
    get_analyst_stat_row,
    get_assigned_to,
    get_case,
    get_digest_state,
    get_failed_count,
    get_locked_until,
    get_rule_stats,
    get_rule_target_stats,
    get_session_row,
    get_user_auth_row,
    get_user_row,
    insert_alert_event,
    insert_session,
    insert_user,
    list_alert_ids,
    list_alerts,
    list_analyst_stats,
    list_case_alerts,
    list_events,
    list_my_queue,
    list_notification_recipients,
    list_saved_filters,
    list_scopes,
    list_users,
    noisiest_rules,
    purge_old_events,
    recent_distinct_source_ips,
    recent_source_ip_events,
    record_migration,
    reopen_case_row,
    reschedule_enrichment,
    rule_activity_stats,
    set_assigned_to,
    set_case_assigned,
    set_case_notes,
    set_digest_last_sent,
    set_login_failure,
    set_user_active_flag,
    set_user_caps,
    snooze_alert,
    snoozed_count,
    touch_session,
    unsnooze_alert,
    update_alert_score,
    update_password_hash,
    update_user_email,
    update_user_role,
    upsert_saved_filter,
    user_source_history,
    verdict_counts,
)

NAME = "sqlite"
# Parameter placeholder in SQL strings (sqlite3 uses "?"). Shared queries in
# _queries use it directly; db.py passes no SQL text of its own.
PLACEHOLDER = "?"


def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


# --- schema migrations -------------------------------------------------------
# DDL is inherently dialect-specific (AUTOINCREMENT, PRAGMA table_info, GLOB),
# so the migrations themselves live here. db.py's run_migrations() owns the
# version-ordering policy and calls back through the (portable) ledger helpers
# in _queries plus schema_version() below.

def _column_names(conn, table):
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _add_column_if_missing(conn, table, column, decl):
    """Idempotent ALTER: add `column` only if it isn't already present.

    Keeps each migration safe to run on both a fresh DB and one that predates
    the numbered-migration framework (where these columns were added ad-hoc at
    startup), so converging an old DB onto the version ledger is a no-op change.
    """
    if column not in _column_names(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def _migration_001_base_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at     TEXT NOT NULL,
            rule_id         TEXT,
            rule_desc       TEXT,
            rule_level      INTEGER,
            src_ip          TEXT,
            src_user        TEXT,
            target          TEXT,
            file_hash       TEXT,
            score           INTEGER NOT NULL,
            verdict         TEXT NOT NULL,
            receipt_json    TEXT NOT NULL,
            raw_json        TEXT NOT NULL,
            analyst_verdict TEXT,
            decided_at      TEXT
        );

        CREATE TABLE IF NOT EXISTS rule_stats (
            rule_id   TEXT PRIMARY KEY,
            total     INTEGER NOT NULL DEFAULT 0,
            fp        INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS rule_target_stats (
            rule_id   TEXT NOT NULL,
            target    TEXT NOT NULL,
            total     INTEGER NOT NULL DEFAULT 0,
            fp        INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (rule_id, target)
        );

        CREATE TABLE IF NOT EXISTS enrich_cache (
            cache_key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL,
            cached_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_received  ON alerts(received_at);
        CREATE INDEX IF NOT EXISTS idx_alerts_dedup     ON alerts(rule_id, src_ip);
        CREATE INDEX IF NOT EXISTS idx_alerts_verdict   ON alerts(verdict);
        CREATE INDEX IF NOT EXISTS idx_alerts_src_user  ON alerts(src_user);
        CREATE INDEX IF NOT EXISTS idx_alerts_src_ip    ON alerts(src_ip);
        CREATE INDEX IF NOT EXISTS idx_alerts_target    ON alerts(target);
        CREATE INDEX IF NOT EXISTS idx_alerts_rule_recv ON alerts(rule_id, received_at);

        CREATE TABLE IF NOT EXISTS alert_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id    INTEGER NOT NULL,
            event_type  TEXT NOT NULL,
            actor       TEXT,
            old_value   TEXT,
            new_value   TEXT,
            created_at  TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_events_alert ON alert_events(alert_id);

        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt          TEXT NOT NULL,
            role          TEXT NOT NULL DEFAULT 'analyst',
            created_at    TEXT NOT NULL,
            is_active     INTEGER NOT NULL DEFAULT 1,
            failed_count  INTEGER NOT NULL DEFAULT 0,
            locked_until  TEXT,
            extra_caps    TEXT,
            denied_caps   TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            username   TEXT NOT NULL,
            csrf_token TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_seen  TEXT
        );

        CREATE TABLE IF NOT EXISTS scopes (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            username  TEXT NOT NULL,
            dimension TEXT NOT NULL,     -- 'source' | 'target' | 'rule'
            pattern   TEXT NOT NULL      -- substring match, like CRITICAL_ASSETS
        );
        CREATE INDEX IF NOT EXISTS idx_scopes_user ON scopes(username);

        CREATE TABLE IF NOT EXISTS analyst_stats (
            username    TEXT PRIMARY KEY,
            decisions   INTEGER NOT NULL DEFAULT 0,
            overturned  INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_events_created ON alert_events(created_at);
        """
    )


def _migration_002_alert_columns(conn):
    for col in ("snoozed_until", "source", "analyst_user", "decision_reason", "attack_json",
                "assigned_to", "assigned_at"):
        _add_column_if_missing(conn, "alerts", col, "TEXT")
    # Trust weight applied to this decision's rule-stat contribution,
    # remembered so a re-decision can undo it exactly.
    _add_column_if_missing(conn, "alerts", "stat_weight", "REAL")


def _migration_003_user_columns(conn):
    _add_column_if_missing(conn, "users", "is_active", "INTEGER NOT NULL DEFAULT 1")
    _add_column_if_missing(conn, "users", "failed_count", "INTEGER NOT NULL DEFAULT 0")
    for col in ("locked_until", "extra_caps", "denied_caps"):
        _add_column_if_missing(conn, "users", col, "TEXT")


def _migration_004_sessions_last_seen(conn):
    _add_column_if_missing(conn, "sessions", "last_seen", "TEXT")


def _migration_005_pending_enrichments(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS pending_enrichments (
            alert_id        INTEGER PRIMARY KEY,
            initial_verdict TEXT NOT NULL,
            enqueued_at     TEXT NOT NULL,
            attempts        INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pending_due ON pending_enrichments(next_attempt_at);
        """
    )


def _migration_006_saved_filters(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS saved_filters (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_username  TEXT NOT NULL,
            name            TEXT NOT NULL,
            querystring     TEXT NOT NULL,
            created_at      TEXT NOT NULL,
            UNIQUE (owner_username, name)
        );
        CREATE INDEX IF NOT EXISTS idx_saved_filters_owner ON saved_filters(owner_username);
        """
    )


def _migration_007_snooze_reason(conn):
    _add_column_if_missing(conn, "alerts", "snooze_reason", "TEXT")


def _migration_008_cases(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cases (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            dimension    TEXT NOT NULL,
            value        TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'open',
            assigned_to  TEXT,
            notes        TEXT,
            created_at   TEXT NOT NULL,
            closed_at    TEXT,
            UNIQUE (dimension, value)
        );
        CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
        """
    )


def upsert_case(conn, dimension, value, created_at):
    conn.execute(
        "INSERT OR IGNORE INTO cases (dimension, value, status, created_at) VALUES (?,?,'open',?)",
        (dimension, value, created_at),
    )


def _migration_009_user_email(conn):
    _add_column_if_missing(conn, "users", "email", "TEXT")


def _migration_010_digest_state(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS digest_state (
            id           INTEGER PRIMARY KEY CHECK (id = 1),
            last_sent_at TEXT
        );
        INSERT OR IGNORE INTO digest_state (id, last_sent_at) VALUES (1, NULL);
        """
    )


def startup_hygiene(conn):
    """Cheap, idempotent invariants enforced on every startup (not one-time
    migrations). Sessions store sha256(token) — 64 lowercase hex chars; any row
    whose token isn't a hex digest (e.g. a raw url-safe-base64 token from before
    the v1.10 hashing change, or anything malformed) can never match a lookup,
    so purge it. Costs one re-login at most."""
    conn.execute("DELETE FROM sessions WHERE length(token) != 64 OR token GLOB '*[^0-9a-f]*'")
    conn.commit()


# Ordered schema history. Append-only: never renumber or edit a shipped
# migration — add a new (version, fn) entry instead. Each fn must be idempotent
# so it's safe on a fresh DB and on one predating this framework.
MIGRATIONS = [
    (1, _migration_001_base_schema),
    (2, _migration_002_alert_columns),
    (3, _migration_003_user_columns),
    (4, _migration_004_sessions_last_seen),
    (5, _migration_005_pending_enrichments),
    (6, _migration_006_saved_filters),
    (7, _migration_007_snooze_reason),
    (8, _migration_008_cases),
    (9, _migration_009_user_email),
    (10, _migration_010_digest_state),
]


def schema_version(conn):
    """Highest applied migration version, or 0 if none have run."""
    try:
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    except sqlite3.OperationalError:
        return 0
    return row["v"] if row and row["v"] is not None else 0


# --- alerts (dialect-specific inserts) ---------------------------------------

def insert_alert(conn, received_at, source, rule_id, rule_desc, rule_level, src_ip, src_user,
                  target, file_hash, score, verdict, receipt_json, raw_json, attack_json):
    cur = conn.execute(
        """
        INSERT INTO alerts (received_at, source, rule_id, rule_desc, rule_level,
                            src_ip, src_user, target, file_hash,
                            score, verdict, receipt_json, raw_json, attack_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (received_at, source, rule_id, rule_desc, rule_level, src_ip, src_user, target,
         file_hash, score, verdict, receipt_json, raw_json, attack_json),
    )
    return cur.lastrowid


def scope_clause(resolved_scopes):
    """WHERE fragment + params restricting rows to the given (column, lowercased
    pattern) pairs (OR across pairs). Returns (None, []) when there are none.
    Uses SQLite's instr(); the Postgres backend uses position()."""
    if not resolved_scopes:
        return None, []
    parts, params = [], []
    for column, pattern in resolved_scopes:
        parts.append(f"instr(lower(coalesce({column},'')), ?) > 0")
        params.append(pattern)
    return "(" + " OR ".join(parts) + ")", params


# --- the learning loop (dialect-specific writes) -----------------------------

def begin_write_transaction(conn):
    """Start a transaction that serializes concurrent writers rather than
    racing on a read-then-write (e.g. record_feedback's rule_stats update).
    SQLite: BEGIN IMMEDIATE makes writers wait (busy_timeout) instead of
    failing with SQLITE_BUSY. (Postgres relies on row-level FOR UPDATE locks
    instead, so its equivalent is a no-op.)"""
    conn.execute("BEGIN IMMEDIATE")


def get_alert_for_feedback(conn, alert_id):
    return conn.execute(
        "SELECT rule_id, target, analyst_verdict, analyst_user, assigned_to, stat_weight"
        " FROM alerts WHERE id = ?", (alert_id,)
    ).fetchone()


def ensure_rule_stats_row(conn, rule_id):
    conn.execute("INSERT OR IGNORE INTO rule_stats (rule_id, total, fp) VALUES (?,0,0)", (rule_id,))


def ensure_rule_target_stats_row(conn, rule_id, target):
    conn.execute(
        "INSERT OR IGNORE INTO rule_target_stats (rule_id, target, total, fp) VALUES (?,?,0,0)",
        (rule_id, target),
    )


# --- case correlation & metrics (boolean SUM aggregates) ---------------------
# SQLite treats `col = 'x'` as 1/0 inside SUM(); Postgres needs an explicit
# ::int cast, so these stay backend-specific.

def case_groups(conn, column, cutoff, min_alerts, scope_sql, scope_params):
    scope_frag = f" AND {scope_sql}" if scope_sql else ""
    return conn.execute(
        f"""
        SELECT {column} AS value, COUNT(*) AS count, MAX(received_at) AS latest,
               MIN(CASE verdict WHEN 'ESCALATE' THEN 0 WHEN 'REVIEW' THEN 1 ELSE 2 END) AS rank,
               SUM(verdict = 'ESCALATE') AS escalate_n,
               SUM(verdict = 'REVIEW') AS review_n,
               SUM(verdict = 'JUNK') AS junk_n
        FROM alerts
        WHERE {column} IS NOT NULL AND {column} != '' AND received_at >= ?{scope_frag}
        GROUP BY {column}
        HAVING COUNT(*) >= ?
        """,
        (cutoff, *scope_params, min_alerts),
    ).fetchall()


def feedback_trend(conn, cutoff):
    return conn.execute(
        """
        SELECT substr(decided_at, 1, 10) AS day,
               COUNT(*) AS decided,
               SUM(analyst_verdict = 'false_positive') AS fp
        FROM alerts
        WHERE analyst_verdict IS NOT NULL AND decided_at >= ?
        GROUP BY day ORDER BY day
        """,
        (cutoff,),
    ).fetchall()


def metrics_summary(conn):
    return conn.execute(
        """
        SELECT COUNT(*) AS total,
               SUM(verdict = 'ESCALATE') AS escalate_n,
               SUM(verdict = 'REVIEW') AS review_n,
               SUM(verdict = 'JUNK') AS junk_n,
               SUM(analyst_verdict IS NOT NULL) AS decided,
               SUM(analyst_verdict = 'false_positive') AS fp
        FROM alerts
        """
    ).fetchone()
