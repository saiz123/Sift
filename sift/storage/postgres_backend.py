"""
PostgreSQL storage backend — opt-in, for teams whose alert volume outgrows
SQLite's single-writer contention.

Selected with ``SIFT_STORAGE=postgres`` and a DSN in ``SIFT_DB_DSN``. The psycopg
(v3) driver is imported lazily inside connect(), so the default SQLite path never
needs it and sift stays clone-and-run. Every dialect-portable query is shared
from ``_queries``; only the statements whose syntax genuinely diverges from
SQLite live here (identity DDL, information_schema introspection, regex hygiene,
``position()`` scope matching, ``::int`` boolean sums, ``RETURNING`` insert,
``ON CONFLICT DO NOTHING``, and row-level ``FOR UPDATE`` locking).

connect() returns a thin :class:`_Conn` wrapper that rewrites the shared queries'
"?" placeholders to psycopg's "%s" at execute time and installs a row factory
giving sqlite3.Row-style access (``row["name"]`` and ``row[0]`` and
``dict(row)``), so the shared functions run unchanged.
"""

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

NAME = "postgres"
# psycopg's DB-API paramstyle is "%s"; the shared _queries are written with "?"
# and _Conn.execute() rewrites them at call time.
PLACEHOLDER = "%s"


# --- connection wrapper ------------------------------------------------------

class _Row:
    """A fetched row that behaves like sqlite3.Row: string keys, integer index,
    and ``dict(row)`` (via keys()/__getitem__), so the shared _queries need no
    special-casing for psycopg."""

    __slots__ = ("_cols", "_vals")

    def __init__(self, cols, vals):
        self._cols = cols
        self._vals = vals

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._vals[key]
        return self._vals[self._cols.index(key)]

    def keys(self):
        return self._cols


def _row_factory(cursor):
    desc = cursor.description
    cols = [c.name for c in desc] if desc else []
    return lambda values: _Row(cols, values)


class _Conn:
    """Wraps a psycopg connection so db.py and the shared _queries can treat it
    exactly like a sqlite3 connection. Rewrites "?" placeholders to "%s" on
    execute, and mimics sqlite3's context-manager semantics: ``with conn`` commits
    on success / rolls back on error but does NOT close (db.py's own ``finally``
    closes)."""

    __slots__ = ("_pg",)

    def __init__(self, pg):
        self._pg = pg

    def execute(self, sql, params=None):
        sql = sql.replace("?", "%s")
        if params is None:
            return self._pg.execute(sql)
        return self._pg.execute(sql, params)

    def commit(self):
        self._pg.commit()

    def rollback(self):
        self._pg.rollback()

    def close(self):
        self._pg.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self._pg.commit()
        else:
            self._pg.rollback()
        return False


def connect():
    if not getattr(config, "DB_DSN", ""):
        raise ValueError(
            "SIFT_STORAGE=postgres requires a connection string in SIFT_DB_DSN."
        )
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError(
            "The PostgreSQL backend needs the 'psycopg' driver "
            "(pip install psycopg[binary]); it is not installed."
        ) from exc
    pg = psycopg.connect(config.DB_DSN)
    pg.row_factory = _row_factory
    return _Conn(pg)


# --- schema migrations -------------------------------------------------------
# psycopg's execute() runs a single statement, so the DDL is a list of
# statements applied one at a time (no executescript). Migration 1 creates the
# full current schema; 2-4 are idempotent add-column no-ops on a fresh DB (they
# exist for ledger parity with the SQLite backend); 5 adds pending_enrichments.
#
# rule_stats/rule_target_stats totals and alerts.stat_weight are DOUBLE
# PRECISION, not INTEGER: a decision contributes its analyst's fractional trust
# weight to the tally, which SQLite stores transparently under INTEGER affinity
# but Postgres would reject/truncate in an integer column.

def _column_names(conn, table):
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns"
        " WHERE table_schema = 'public' AND table_name = ?",
        (table,),
    ).fetchall()
    return {r["column_name"] for r in rows}


def _add_column_if_missing(conn, table, column, decl):
    """Idempotent ALTER, mirroring the SQLite backend. Column already present on
    a fresh Postgres DB (migration 1 creates the full schema), so 2-4 no-op."""
    if column not in _column_names(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


_SCHEMA_001 = (
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id              BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
        decided_at      TEXT,
        snoozed_until   TEXT,
        source          TEXT,
        analyst_user    TEXT,
        decision_reason TEXT,
        attack_json     TEXT,
        assigned_to     TEXT,
        assigned_at     TEXT,
        stat_weight     DOUBLE PRECISION
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rule_stats (
        rule_id   TEXT PRIMARY KEY,
        total     DOUBLE PRECISION NOT NULL DEFAULT 0,
        fp        DOUBLE PRECISION NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rule_target_stats (
        rule_id   TEXT NOT NULL,
        target    TEXT NOT NULL,
        total     DOUBLE PRECISION NOT NULL DEFAULT 0,
        fp        DOUBLE PRECISION NOT NULL DEFAULT 0,
        PRIMARY KEY (rule_id, target)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS enrich_cache (
        cache_key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        cached_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_alerts_received  ON alerts(received_at)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_dedup     ON alerts(rule_id, src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_verdict   ON alerts(verdict)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_src_user  ON alerts(src_user)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_src_ip    ON alerts(src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_target    ON alerts(target)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_rule_recv ON alerts(rule_id, received_at)",
    """
    CREATE TABLE IF NOT EXISTS alert_events (
        id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        alert_id    BIGINT NOT NULL,
        event_type  TEXT NOT NULL,
        actor       TEXT,
        old_value   TEXT,
        new_value   TEXT,
        created_at  TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_events_alert ON alert_events(alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_events_created ON alert_events(created_at)",
    """
    CREATE TABLE IF NOT EXISTS users (
        id            BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT PRIMARY KEY,
        username   TEXT NOT NULL,
        csrf_token TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_seen  TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scopes (
        id        BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        username  TEXT NOT NULL,
        dimension TEXT NOT NULL,
        pattern   TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_scopes_user ON scopes(username)",
    """
    CREATE TABLE IF NOT EXISTS analyst_stats (
        username    TEXT PRIMARY KEY,
        decisions   INTEGER NOT NULL DEFAULT 0,
        overturned  INTEGER NOT NULL DEFAULT 0
    )
    """,
)


def _migration_001_base_schema(conn):
    for stmt in _SCHEMA_001:
        conn.execute(stmt)


def _migration_002_alert_columns(conn):
    for col in ("snoozed_until", "source", "analyst_user", "decision_reason", "attack_json",
                "assigned_to", "assigned_at"):
        _add_column_if_missing(conn, "alerts", col, "TEXT")
    _add_column_if_missing(conn, "alerts", "stat_weight", "DOUBLE PRECISION")


def _migration_003_user_columns(conn):
    _add_column_if_missing(conn, "users", "is_active", "INTEGER NOT NULL DEFAULT 1")
    _add_column_if_missing(conn, "users", "failed_count", "INTEGER NOT NULL DEFAULT 0")
    for col in ("locked_until", "extra_caps", "denied_caps"):
        _add_column_if_missing(conn, "users", col, "TEXT")


def _migration_004_sessions_last_seen(conn):
    _add_column_if_missing(conn, "sessions", "last_seen", "TEXT")


def _migration_005_pending_enrichments(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pending_enrichments (
            alert_id        BIGINT PRIMARY KEY,
            initial_verdict TEXT NOT NULL,
            enqueued_at     TEXT NOT NULL,
            attempts        INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pending_due ON pending_enrichments(next_attempt_at)")


def _migration_006_saved_filters(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS saved_filters (
            id              BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            owner_username  TEXT NOT NULL,
            name            TEXT NOT NULL,
            querystring     TEXT NOT NULL,
            created_at      TEXT NOT NULL,
            UNIQUE (owner_username, name)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_saved_filters_owner ON saved_filters(owner_username)")


def _migration_007_snooze_reason(conn):
    _add_column_if_missing(conn, "alerts", "snooze_reason", "TEXT")


def _migration_008_cases(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cases (
            id           BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            dimension    TEXT NOT NULL,
            value        TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'open',
            assigned_to  TEXT,
            notes        TEXT,
            created_at   TEXT NOT NULL,
            closed_at    TEXT,
            UNIQUE (dimension, value)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status)")


def upsert_case(conn, dimension, value, created_at):
    conn.execute(
        "INSERT INTO cases (dimension, value, status, created_at) VALUES (?,?,'open',?)"
        " ON CONFLICT (dimension, value) DO NOTHING",
        (dimension, value, created_at),
    )


def _migration_009_user_email(conn):
    _add_column_if_missing(conn, "users", "email", "TEXT")


def _migration_010_digest_state(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS digest_state (
            id           INTEGER PRIMARY KEY CHECK (id = 1),
            last_sent_at TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO digest_state (id, last_sent_at) VALUES (1, NULL) ON CONFLICT DO NOTHING"
    )


def startup_hygiene(conn):
    """Purge session rows whose token isn't a 64-char lowercase-hex sha256 digest
    (a single regex covers both the length and hex checks the SQLite backend
    splits into length() + GLOB)."""
    conn.execute("DELETE FROM sessions WHERE token !~ '^[0-9a-f]{64}$'")
    conn.commit()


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
    """Highest applied migration version, or 0 if none have run. A missing
    schema_migrations table aborts the transaction on Postgres, so roll back
    before returning."""
    import psycopg
    try:
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    except psycopg.errors.UndefinedTable:
        conn.rollback()
        return 0
    return row["v"] if row and row["v"] is not None else 0


# --- alerts (dialect-specific inserts) ---------------------------------------

def insert_alert(conn, received_at, source, rule_id, rule_desc, rule_level, src_ip, src_user,
                  target, file_hash, score, verdict, receipt_json, raw_json, attack_json):
    row = conn.execute(
        """
        INSERT INTO alerts (received_at, source, rule_id, rule_desc, rule_level,
                            src_ip, src_user, target, file_hash,
                            score, verdict, receipt_json, raw_json, attack_json)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        RETURNING id
        """,
        (received_at, source, rule_id, rule_desc, rule_level, src_ip, src_user, target,
         file_hash, score, verdict, receipt_json, raw_json, attack_json),
    ).fetchone()
    return row["id"]


def scope_clause(resolved_scopes):
    """WHERE fragment + params restricting rows to the given (column, lowercased
    pattern) pairs (OR across pairs). Postgres uses position(); SQLite instr()."""
    if not resolved_scopes:
        return None, []
    parts, params = [], []
    for column, pattern in resolved_scopes:
        parts.append(f"position(? in lower(coalesce({column},''))) > 0")
        params.append(pattern)
    return "(" + " OR ".join(parts) + ")", params


# --- the learning loop (dialect-specific writes) -----------------------------

def begin_write_transaction(conn):
    """No-op on Postgres: record_feedback serializes concurrent writers via the
    row-level FOR UPDATE lock in get_alert_for_feedback plus the row locks its
    rule_stats UPDATEs take, rather than SQLite's whole-transaction BEGIN
    IMMEDIATE."""
    pass


def get_alert_for_feedback(conn, alert_id):
    return conn.execute(
        "SELECT rule_id, target, analyst_verdict, analyst_user, assigned_to, stat_weight"
        " FROM alerts WHERE id = ? FOR UPDATE", (alert_id,)
    ).fetchone()


def ensure_rule_stats_row(conn, rule_id):
    conn.execute(
        "INSERT INTO rule_stats (rule_id, total, fp) VALUES (?,0,0) ON CONFLICT DO NOTHING",
        (rule_id,),
    )


def ensure_rule_target_stats_row(conn, rule_id, target):
    conn.execute(
        "INSERT INTO rule_target_stats (rule_id, target, total, fp) VALUES (?,?,0,0)"
        " ON CONFLICT DO NOTHING",
        (rule_id, target),
    )


# --- case correlation & metrics (boolean SUM aggregates) ---------------------
# Postgres needs an explicit ::int cast where SQLite reads `col = 'x'` as 1/0.

def case_groups(conn, column, cutoff, min_alerts, scope_sql, scope_params):
    scope_frag = f" AND {scope_sql}" if scope_sql else ""
    return conn.execute(
        f"""
        SELECT {column} AS value, COUNT(*) AS count, MAX(received_at) AS latest,
               MIN(CASE verdict WHEN 'ESCALATE' THEN 0 WHEN 'REVIEW' THEN 1 ELSE 2 END) AS rank,
               SUM((verdict = 'ESCALATE')::int) AS escalate_n,
               SUM((verdict = 'REVIEW')::int) AS review_n,
               SUM((verdict = 'JUNK')::int) AS junk_n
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
               SUM((analyst_verdict = 'false_positive')::int) AS fp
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
               SUM((verdict = 'ESCALATE')::int) AS escalate_n,
               SUM((verdict = 'REVIEW')::int) AS review_n,
               SUM((verdict = 'JUNK')::int) AS junk_n,
               SUM((analyst_verdict IS NOT NULL)::int) AS decided,
               SUM((analyst_verdict = 'false_positive')::int) AS fp
        FROM alerts
        """
    ).fetchone()
