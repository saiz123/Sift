"""
SQLite storage backend — sift's zero-dependency default.

Owns everything dialect-specific: the connection primitives (single-file DB,
WAL mode, busy timeout), the schema migrations, and every raw SQL statement.
db.py holds the business logic (Wilson/trust math, verdict semantics, window
computation, JSON marshaling) and calls in through the functions defined here,
so a Postgres backend can implement the same interface without db.py changing.
"""

import sqlite3

import config

NAME = "sqlite"
# Parameter placeholder in SQL strings (sqlite3 uses "?"). Every query in this
# module uses it; db.py passes no SQL text of its own.
PLACEHOLDER = "?"


def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


# --- schema migrations -------------------------------------------------------
# DDL is inherently dialect-specific (AUTOINCREMENT, PRAGMA table_info, GLOB),
# so the migrations themselves — and the bookkeeping queries that track which
# have run — live here. db.py's run_migrations() owns the version-ordering
# policy and calls back into this module for each step.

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
]


def ensure_migrations_table(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    conn.commit()


def applied_migration_versions(conn):
    return {row["version"] for row in conn.execute("SELECT version FROM schema_migrations")}


def record_migration(conn, version, applied_at):
    conn.execute(
        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        (version, applied_at),
    )


def schema_version(conn):
    """Highest applied migration version, or 0 if none have run."""
    try:
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    except sqlite3.OperationalError:
        return 0
    return row["v"] if row and row["v"] is not None else 0


# --- audit log ---------------------------------------------------------------

def insert_alert_event(conn, alert_id, event_type, actor, old_value, new_value, created_at):
    conn.execute(
        """
        INSERT INTO alert_events (alert_id, event_type, actor, old_value, new_value, created_at)
        VALUES (?,?,?,?,?,?)
        """,
        (alert_id, event_type, actor, old_value, new_value, created_at),
    )


def get_alert_events(conn, alert_id):
    return conn.execute(
        "SELECT * FROM alert_events WHERE alert_id = ? ORDER BY id",
        (alert_id,),
    ).fetchall()


def list_events(conn, limit, offset, actor, action):
    clauses, params = ["1=1"], []
    if actor:
        clauses.append("actor LIKE ?")
        params.append(f"%{actor}%")
    if action:
        clauses.append("event_type = ?")
        params.append(action)
    query = ("SELECT * FROM alert_events WHERE " + " AND ".join(clauses)
             + " ORDER BY id DESC LIMIT ? OFFSET ?")
    return conn.execute(query, params + [limit, offset]).fetchall()


def purge_old_events(conn, cutoff):
    return conn.execute("DELETE FROM alert_events WHERE created_at < ?", (cutoff,)).rowcount


# --- alerts --------------------------------------------------------------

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
    pattern) pairs (OR across pairs). Returns (None, []) when there are none."""
    if not resolved_scopes:
        return None, []
    parts, params = [], []
    for column, pattern in resolved_scopes:
        parts.append(f"instr(lower(coalesce({column},'')), ?) > 0")
        params.append(pattern)
    return "(" + " OR ".join(parts) + ")", params


def get_alert(conn, alert_id, scope_sql, scope_params):
    query = "SELECT * FROM alerts WHERE id = ?"
    params = [alert_id]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    return conn.execute(query, params).fetchone()


def alert_filters(now, verdict_filter, q, snoozed, min_age_cutoff, assigned, scope_sql, scope_params):
    """WHERE clauses + params shared by list_alerts and list_alert_ids."""
    clauses, params = [], []
    if scope_sql:
        clauses.append(scope_sql)
        params.extend(scope_params)
    if assigned == "none":
        clauses.append("assigned_to IS NULL")
    elif assigned:
        clauses.append("assigned_to = ?")
        params.append(assigned)
    if snoozed:
        clauses.append("snoozed_until IS NOT NULL AND snoozed_until > ?")
        params.append(now)
    else:
        clauses.append("(snoozed_until IS NULL OR snoozed_until <= ?)")
        params.append(now)
    if verdict_filter:
        clauses.append("verdict = ?")
        params.append(verdict_filter)
    if q:
        clauses.append(
            "(rule_id LIKE ? OR rule_desc LIKE ? OR target LIKE ?"
            " OR src_ip LIKE ? OR src_user LIKE ?)"
        )
        like = f"%{q}%"
        params.extend([like] * 5)
    if min_age_cutoff is not None:
        clauses.append("received_at <= ?")
        params.append(min_age_cutoff)
    return clauses, params


def list_alerts(conn, clauses, params, limit, offset):
    query = ("SELECT * FROM alerts WHERE " + " AND ".join(clauses)
             + " ORDER BY id DESC LIMIT ? OFFSET ?")
    return conn.execute(query, params + [limit, offset]).fetchall()


def list_alert_ids(conn, clauses, params, limit):
    query = "SELECT id FROM alerts WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?"
    return conn.execute(query, params + [limit]).fetchall()


# --- assignment ------------------------------------------------------------

def get_assigned_to(conn, alert_id):
    return conn.execute("SELECT assigned_to FROM alerts WHERE id = ?", (alert_id,)).fetchone()


def set_assigned_to(conn, alert_id, username, assigned_at):
    conn.execute(
        "UPDATE alerts SET assigned_to = ?, assigned_at = ? WHERE id = ?",
        (username, assigned_at, alert_id),
    )


def clear_assigned_to(conn, alert_id):
    return conn.execute(
        "UPDATE alerts SET assigned_to = NULL, assigned_at = NULL WHERE id = ?",
        (alert_id,),
    ).rowcount > 0


def alerts_in_window(conn, column, value, cutoff):
    return conn.execute(
        f"SELECT id FROM alerts WHERE {column} = ? AND received_at >= ?",
        (value, cutoff),
    ).fetchall()


def bulk_assign(conn, ids, username, assigned_at):
    marks = ",".join("?" * len(ids))
    conn.execute(
        f"UPDATE alerts SET assigned_to = ?, assigned_at = ? WHERE id IN ({marks})",
        (username, assigned_at, *ids),
    )


def list_my_queue(conn, username, now, scope_sql, scope_params):
    query = (
        "SELECT * FROM alerts WHERE assigned_to = ? AND analyst_verdict IS NULL"
        " AND (snoozed_until IS NULL OR snoozed_until <= ?)"
    )
    params = [username, now]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    query += " ORDER BY id"
    return conn.execute(query, params).fetchall()


def count_my_open(conn, username, now):
    return conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE assigned_to = ? AND analyst_verdict IS NULL"
        " AND (snoozed_until IS NULL OR snoozed_until <= ?)",
        (username, now),
    ).fetchone()[0]


# --- visibility scopes -------------------------------------------------------

def list_scopes(conn, username):
    return conn.execute(
        "SELECT id, username, dimension, pattern FROM scopes WHERE username = ? ORDER BY id",
        (username,),
    ).fetchall()


def add_scope(conn, username, dimension, pattern):
    conn.execute(
        "INSERT INTO scopes (username, dimension, pattern) VALUES (?,?,?)",
        (username, dimension, pattern),
    )


def delete_scope(conn, scope_id):
    return conn.execute("DELETE FROM scopes WHERE id = ?", (scope_id,)).rowcount > 0


# --- analyst stats -----------------------------------------------------------

def list_analyst_stats(conn):
    return conn.execute(
        "SELECT username, decisions, overturned FROM analyst_stats ORDER BY username"
    ).fetchall()


def get_analyst_stat_row(conn, username):
    return conn.execute(
        "SELECT username, decisions, overturned FROM analyst_stats WHERE username = ?",
        (username,),
    ).fetchone()


def verdict_counts(conn, now):
    return conn.execute(
        "SELECT verdict, COUNT(*) AS n FROM alerts"
        " WHERE snoozed_until IS NULL OR snoozed_until <= ?"
        " GROUP BY verdict",
        (now,),
    ).fetchall()


# --- the learning loop --------------------------------------------------------

def get_analyst_record(conn, username):
    return conn.execute(
        "SELECT decisions, overturned FROM analyst_stats WHERE username = ?",
        (username,),
    ).fetchone()


def adjust_rule_stats(conn, rule_id, previous, analyst_verdict, prev_weight, new_weight):
    _adjust_stats(conn, "rule_stats", "rule_id = ?", (rule_id,),
                  previous, analyst_verdict, prev_weight, new_weight)


def adjust_rule_target_stats(conn, rule_id, target, previous, analyst_verdict,
                             prev_weight, new_weight):
    _adjust_stats(conn, "rule_target_stats", "rule_id = ? AND target = ?", (rule_id, target),
                  previous, analyst_verdict, prev_weight, new_weight)


def _adjust_stats(conn, table, where_sql, where_params, previous, analyst_verdict,
                  prev_weight, new_weight):
    """
    Undo the previous decision's contribution to (total, fp), if any, then
    apply the new one. Shared by the global and per-asset rule track records.
    """
    if previous == "true_positive":
        conn.execute(f"UPDATE {table} SET total = total - ? WHERE {where_sql}",
                     (prev_weight, *where_params))
    elif previous == "false_positive":
        conn.execute(f"UPDATE {table} SET total = total - ?, fp = fp - ? WHERE {where_sql}",
                     (prev_weight, prev_weight, *where_params))

    if analyst_verdict == "true_positive":
        conn.execute(f"UPDATE {table} SET total = total + ? WHERE {where_sql}",
                     (new_weight, *where_params))
    else:
        conn.execute(f"UPDATE {table} SET total = total + ?, fp = fp + ? WHERE {where_sql}",
                     (new_weight, new_weight, *where_params))


def begin_write_transaction(conn):
    """Start a transaction that serializes concurrent writers rather than
    racing on a read-then-write (e.g. record_feedback's rule_stats update).
    SQLite: BEGIN IMMEDIATE makes writers wait (busy_timeout) instead of
    failing with SQLITE_BUSY."""
    conn.execute("BEGIN IMMEDIATE")


def get_alert_for_feedback(conn, alert_id):
    return conn.execute(
        "SELECT rule_id, target, analyst_verdict, analyst_user, assigned_to, stat_weight"
        " FROM alerts WHERE id = ?", (alert_id,)
    ).fetchone()


def bump_analyst_decisions(conn, username):
    conn.execute(
        "INSERT INTO analyst_stats (username, decisions) VALUES (?, 1)"
        " ON CONFLICT(username) DO UPDATE SET decisions = decisions + 1",
        (username,),
    )


def bump_analyst_overturned(conn, username):
    conn.execute(
        "INSERT INTO analyst_stats (username, decisions, overturned) VALUES (?, 0, 1)"
        " ON CONFLICT(username) DO UPDATE SET overturned = overturned + 1",
        (username,),
    )


def apply_feedback_verdict(conn, alert_id, analyst_verdict, decided_at, actor, new_weight,
                           assign_to=None, assigned_at=None):
    assign_sql, assign_params = "", []
    if assign_to is not None:
        assign_sql = ", assigned_to = ?, assigned_at = ?"
        assign_params = [assign_to, assigned_at]
    conn.execute(
        f"UPDATE alerts SET analyst_verdict = ?, decided_at = ?, analyst_user = ?,"
        f" stat_weight = ?{assign_sql} WHERE id = ?",
        [analyst_verdict, decided_at, actor, new_weight, *assign_params, alert_id],
    )


def ensure_rule_stats_row(conn, rule_id):
    conn.execute("INSERT OR IGNORE INTO rule_stats (rule_id, total, fp) VALUES (?,0,0)", (rule_id,))


def ensure_rule_target_stats_row(conn, rule_id, target):
    conn.execute(
        "INSERT OR IGNORE INTO rule_target_stats (rule_id, target, total, fp) VALUES (?,?,0,0)",
        (rule_id, target),
    )


def get_rule_stats(conn, rule_id):
    return conn.execute("SELECT total, fp FROM rule_stats WHERE rule_id = ?", (rule_id,)).fetchone()


def get_rule_target_stats(conn, rule_id, target):
    return conn.execute(
        "SELECT total, fp FROM rule_target_stats WHERE rule_id = ? AND target = ?",
        (rule_id, target),
    ).fetchone()


def rule_activity_stats(conn, rule_id, cutoff):
    return conn.execute(
        """
        SELECT COUNT(*) AS total, MIN(received_at) AS first_seen,
               SUM(CASE WHEN received_at >= ? THEN 1 ELSE 0 END) AS recent
        FROM alerts WHERE rule_id = ?
        """,
        (cutoff, rule_id),
    ).fetchone()


# --- snooze --------------------------------------------------------------

def snoozed_count(conn, now):
    return conn.execute(
        "SELECT COUNT(*) AS n FROM alerts WHERE snoozed_until IS NOT NULL AND snoozed_until > ?",
        (now,),
    ).fetchone()


def snooze_alert(conn, alert_id, until_iso):
    return conn.execute(
        "UPDATE alerts SET snoozed_until = ? WHERE id = ?", (until_iso, alert_id)
    ).rowcount > 0


def unsnooze_alert(conn, alert_id):
    return conn.execute(
        "UPDATE alerts SET snoozed_until = NULL WHERE id = ?", (alert_id,)
    ).rowcount > 0


def count_recent_duplicates(conn, rule_id, src_ip, cutoff):
    return conn.execute(
        """
        SELECT COUNT(*) AS n FROM alerts
        WHERE rule_id = ? AND src_ip = ? AND received_at >= ?
        """,
        (rule_id, src_ip, cutoff),
    ).fetchone()


def recent_distinct_source_ips(conn, src_user, cutoff):
    return conn.execute(
        """
        SELECT DISTINCT src_ip FROM alerts
        WHERE src_user = ? AND received_at >= ? AND src_ip IS NOT NULL
        """,
        (src_user, cutoff),
    ).fetchall()


def recent_source_ip_events(conn, src_user, cutoff):
    """Every (src_ip, received_at) pair for this user since cutoff, oldest
    first — feeds the refined impossible-travel min-time-gap signal (as
    opposed to recent_distinct_source_ips's plain DISTINCT set, which loses
    the timing needed for that)."""
    return conn.execute(
        """
        SELECT src_ip, received_at FROM alerts
        WHERE src_user = ? AND received_at >= ? AND src_ip IS NOT NULL
        ORDER BY received_at
        """,
        (src_user, cutoff),
    ).fetchall()


def user_source_history(conn, src_user, src_ip):
    total = conn.execute(
        "SELECT COUNT(*) AS n FROM alerts WHERE src_user = ?", (src_user,)
    ).fetchone()["n"]
    seen_this_ip = False
    if src_ip:
        seen_this_ip = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE src_user = ? AND src_ip = ?",
            (src_user, src_ip),
        ).fetchone()["n"] > 0
    return total, seen_this_ip


# --- case correlation --------------------------------------------------------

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


def list_case_alerts(conn, column, value, cutoff, scope_sql, scope_params):
    query = f"SELECT * FROM alerts WHERE {column} = ? AND received_at >= ?"
    params = [value, cutoff]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    query += " ORDER BY id DESC"
    return conn.execute(query, params).fetchall()


# --- metrics -----------------------------------------------------------------

def daily_verdict_counts(conn, cutoff):
    return conn.execute(
        """
        SELECT substr(received_at, 1, 10) AS day, verdict, COUNT(*) AS n
        FROM alerts WHERE received_at >= ?
        GROUP BY day, verdict
        """,
        (cutoff,),
    ).fetchall()


def noisiest_rules(conn, limit):
    return conn.execute(
        """
        SELECT rs.rule_id, rs.total, rs.fp,
               (SELECT a.rule_desc FROM alerts a
                WHERE a.rule_id = rs.rule_id AND a.rule_desc IS NOT NULL
                ORDER BY a.id DESC LIMIT 1) AS rule_desc
        FROM rule_stats rs
        WHERE rs.total > 0 AND rs.fp > 0
        ORDER BY CAST(rs.fp AS REAL) / rs.total DESC, rs.total DESC
        LIMIT ?
        """,
        (limit,),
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


def attack_json_since(conn, cutoff):
    return conn.execute(
        "SELECT attack_json FROM alerts"
        " WHERE received_at >= ? AND attack_json IS NOT NULL AND attack_json != '[]'",
        (cutoff,),
    ).fetchall()


# --- enrichment cache ----------------------------------------------------

def cache_get(conn, key, cutoff=None):
    if cutoff is not None:
        return conn.execute(
            "SELECT value_json FROM enrich_cache WHERE cache_key = ? AND cached_at >= ?",
            (key, cutoff),
        ).fetchone()
    return conn.execute(
        "SELECT value_json FROM enrich_cache WHERE cache_key = ?", (key,)
    ).fetchone()


def cache_set(conn, key, value_json, cached_at):
    conn.execute(
        """
        INSERT INTO enrich_cache (cache_key, value_json, cached_at)
        VALUES (?,?,?)
        ON CONFLICT(cache_key) DO UPDATE SET value_json = excluded.value_json,
                                             cached_at  = excluded.cached_at
        """,
        (key, value_json, cached_at),
    )


def update_alert_score(conn, alert_id, score, verdict, receipt_json):
    conn.execute(
        "UPDATE alerts SET score = ?, verdict = ?, receipt_json = ? WHERE id = ?",
        (score, verdict, receipt_json, alert_id),
    )


# --- durable enrichment queue ----------------------------------------------

def enqueue_enrichment(conn, alert_id, initial_verdict, now):
    conn.execute(
        """
        INSERT INTO pending_enrichments
            (alert_id, initial_verdict, enqueued_at, attempts, next_attempt_at)
        VALUES (?,?,?,0,?)
        ON CONFLICT(alert_id) DO UPDATE SET
            initial_verdict = excluded.initial_verdict,
            enqueued_at     = excluded.enqueued_at,
            attempts        = 0,
            next_attempt_at = excluded.next_attempt_at
        """,
        (alert_id, initial_verdict, now, now),
    )


def claim_due_enrichments(conn, limit, now):
    return conn.execute(
        "SELECT alert_id, initial_verdict, attempts FROM pending_enrichments "
        "WHERE next_attempt_at <= ? ORDER BY enqueued_at LIMIT ?",
        (now, limit),
    ).fetchall()


def delete_pending_enrichment(conn, alert_id):
    conn.execute("DELETE FROM pending_enrichments WHERE alert_id = ?", (alert_id,))


def reschedule_enrichment(conn, alert_id, next_attempt_at):
    conn.execute(
        "UPDATE pending_enrichments SET attempts = attempts + 1, next_attempt_at = ? "
        "WHERE alert_id = ?",
        (next_attempt_at, alert_id),
    )


def count_pending_enrichments(conn):
    return conn.execute("SELECT COUNT(*) AS c FROM pending_enrichments").fetchone()["c"]


# --- authentication ---------------------------------------------------------
# Password hashing/verification and session-token hashing are pure crypto and
# live in db.py; only the row storage lives here.

_USER_COLUMNS = ("id, username, role, created_at, is_active, locked_until,"
                 " extra_caps, denied_caps")


def count_users(conn):
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def insert_user(conn, username, password_hash, salt, role, created_at):
    conn.execute(
        "INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
        (username, password_hash, salt, role, created_at),
    )


def get_user_auth_row(conn, username):
    return conn.execute(
        "SELECT id, username, password_hash, salt, role, is_active FROM users WHERE username = ?",
        (username,),
    ).fetchone()


def update_password_hash(conn, username, password_hash):
    return conn.execute(
        "UPDATE users SET password_hash = ?, salt = '' WHERE username = ?",
        (password_hash, username),
    ).rowcount > 0


def get_locked_until(conn, username):
    return conn.execute(
        "SELECT locked_until FROM users WHERE username = ?", (username,)
    ).fetchone()


def get_failed_count(conn, username):
    return conn.execute(
        "SELECT failed_count FROM users WHERE username = ?", (username,)
    ).fetchone()


def set_login_failure(conn, username, failed, locked_until):
    conn.execute(
        "UPDATE users SET failed_count = ?, locked_until = ? WHERE username = ?",
        (failed, locked_until, username),
    )


def clear_login_failures(conn, username):
    conn.execute(
        "UPDATE users SET failed_count = 0, locked_until = NULL WHERE username = ?",
        (username,),
    )


def insert_session(conn, token_hash, username, csrf_token, expires_at, last_seen):
    conn.execute(
        "INSERT INTO sessions (token, username, csrf_token, expires_at, last_seen) VALUES (?,?,?,?,?)",
        (token_hash, username, csrf_token, expires_at, last_seen),
    )


def get_session_row(conn, token_hash, now):
    return conn.execute(
        """SELECT s.username, s.csrf_token, s.last_seen, u.role
           FROM sessions s JOIN users u ON s.username = u.username
           WHERE s.token = ? AND s.expires_at > ? AND u.is_active = 1""",
        (token_hash, now),
    ).fetchone()


def touch_session(conn, token_hash, now):
    conn.execute("UPDATE sessions SET last_seen = ? WHERE token = ?", (now, token_hash))


def delete_session_by_hash(conn, token_hash):
    conn.execute("DELETE FROM sessions WHERE token = ?", (token_hash,))


def list_users(conn):
    return conn.execute(f"SELECT {_USER_COLUMNS} FROM users ORDER BY id").fetchall()


def get_user_row(conn, username):
    return conn.execute(
        f"SELECT {_USER_COLUMNS} FROM users WHERE username = ?", (username,)
    ).fetchone()


def count_admins(conn):
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
    ).fetchone()[0]


def set_user_active_flag(conn, username, active):
    return conn.execute(
        "UPDATE users SET is_active = ? WHERE username = ?",
        (1 if active else 0, username),
    ).rowcount > 0


def update_user_role(conn, username, role):
    return conn.execute(
        "UPDATE users SET role = ? WHERE username = ?", (role, username)
    ).rowcount > 0


def set_user_caps(conn, username, extra_json, denied_json):
    return conn.execute(
        "UPDATE users SET extra_caps = ?, denied_caps = ? WHERE username = ?",
        (extra_json, denied_json, username),
    ).rowcount > 0


def delete_user(conn, username):
    return conn.execute("DELETE FROM users WHERE username = ?", (username,)).rowcount > 0


def delete_sessions_for_user(conn, username):
    conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
