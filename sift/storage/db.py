"""
Storage for sift — a single SQLite file, standard library only.

Three tables:
  alerts        every alert we've scored, with its receipt and (later) the
                analyst's verdict.
  rule_stats    per-rule tally of how often a rule turned out to be a real
                threat vs a false alarm. This is what lets sift get smarter.
  enrich_cache  cached AbuseIPDB / VirusTotal lookups so we don't re-query the
                same IP or hash and burn through rate limits.
"""

import contextlib
import hashlib
import hmac
import json
import secrets as _secrets
import sqlite3
import datetime as dt

import config
from . import sqlite_backend

# Registered storage backends. SQLite is always available; Postgres is imported
# lazily (see get_backend) so its psycopg dependency never burdens the default.
_BACKENDS = {sqlite_backend.NAME: sqlite_backend}


def get_backend():
    """Return the storage backend selected by config.STORAGE."""
    name = getattr(config, "STORAGE", "sqlite")
    if name == "postgres":
        from . import postgres_backend
        return postgres_backend
    backend = _BACKENDS.get(name)
    if backend is None:
        raise ValueError(
            f"Unknown SIFT_STORAGE backend {name!r}; expected 'sqlite' or 'postgres'."
        )
    return backend


def connect():
    """Open a connection to the active storage backend."""
    return get_backend().connect()


@contextlib.contextmanager
def _db():
    """Open a connection, manage the transaction, and guarantee close."""
    conn = connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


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


def _startup_hygiene(conn):
    """Cheap, idempotent invariants enforced on every startup (not one-time
    migrations). Sessions store sha256(token) — 64 lowercase hex chars; any row
    whose token isn't a hex digest (e.g. a raw url-safe-base64 token from before
    the v1.10 hashing change, or anything malformed) can never match a lookup,
    so purge it. Costs one re-login at most."""
    conn.execute("DELETE FROM sessions WHERE length(token) != 64 OR token GLOB '*[^0-9a-f]*'")
    conn.commit()


# Ordered schema history. Append-only: never renumber or edit a shipped
# migration — add a new (version, fn) entry instead. Each fn must be idempotent
# so it's safe on a fresh DB and on one predating this framework. The Phase 2
# storage work will add a per-backend dialect hook at this boundary.
MIGRATIONS = [
    (1, _migration_001_base_schema),
    (2, _migration_002_alert_columns),
    (3, _migration_003_user_columns),
    (4, _migration_004_sessions_last_seen),
    (5, _migration_005_pending_enrichments),
]


def run_migrations(conn):
    """Apply every migration whose version isn't recorded yet, in order, each
    committed on its own. Safe to call repeatedly and on a DB created before
    this framework existed (its already-present schema converges as no-ops)."""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    conn.commit()
    applied = {row["version"] for row in conn.execute("SELECT version FROM schema_migrations")}
    for version, migrate in MIGRATIONS:
        if version in applied:
            continue
        try:
            migrate(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (version, _now()),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def schema_version(conn):
    """Highest applied migration version, or 0 if none have run."""
    try:
        row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    except sqlite3.OperationalError:
        return 0
    return (row["v"] if row and row["v"] is not None else 0)


def init_db():
    conn = connect()
    try:
        run_migrations(conn)
        _startup_hygiene(conn)
    finally:
        conn.close()


def _now():
    return dt.datetime.now().isoformat(timespec="seconds")


# --- audit log ------------------------------------------------------------

def log_event(alert_id, event_type, actor=None, old_value=None, new_value=None):
    """Append a row to alert_events. Never raises — audit failures must not break ingestion."""
    try:
        with _db() as conn:
            conn.execute(
                """
                INSERT INTO alert_events (alert_id, event_type, actor, old_value, new_value, created_at)
                VALUES (?,?,?,?,?,?)
                """,
                (alert_id, event_type, actor, old_value, new_value, _now()),
            )
    except Exception:
        pass


def get_alert_events(alert_id):
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM alert_events WHERE alert_id = ? ORDER BY id",
            (alert_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def list_events(limit=50, offset=0, actor=None, action=None):
    """All audit events newest-first, optionally filtered. alert_id=0 rows
    are system/auth events; alert_id>0 rows link back to their alert."""
    clauses, params = ["1=1"], []
    if actor:
        clauses.append("actor LIKE ?")
        params.append(f"%{actor}%")
    if action:
        clauses.append("event_type = ?")
        params.append(action)
    query = ("SELECT * FROM alert_events WHERE " + " AND ".join(clauses)
             + " ORDER BY id DESC LIMIT ? OFFSET ?")
    with _db() as conn:
        return [dict(r) for r in conn.execute(query, params + [limit, offset]).fetchall()]


def purge_old_events(days):
    """Delete audit rows older than `days` days; 0 disables. Returns rows deleted."""
    if not days:
        return 0
    cutoff = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
    with _db() as conn:
        cur = conn.execute("DELETE FROM alert_events WHERE created_at < ?", (cutoff,))
        return cur.rowcount


# --- alerts ---------------------------------------------------------------

def insert_alert(alert, score, verdict, receipt):
    with _db() as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts (received_at, source, rule_id, rule_desc, rule_level,
                                src_ip, src_user, target, file_hash,
                                score, verdict, receipt_json, raw_json, attack_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                _now(),
                alert.get("source"),
                alert.get("rule_id"),
                alert.get("rule_desc"),
                alert.get("rule_level"),
                alert.get("src_ip"),
                alert.get("src_user"),
                alert.get("target"),
                alert.get("file_hash"),
                score,
                verdict,
                json.dumps(receipt),
                json.dumps(alert.get("raw", {})),
                json.dumps(alert.get("attack") or []),
            ),
        )
        alert_id = cur.lastrowid
    log_event(alert_id, "alert_ingested", new_value=alert.get("source"))
    log_event(alert_id, "alert_scored", new_value=verdict)
    return alert_id


# Visibility-scope dimensions map onto these alert columns. Matching is
# case-insensitive substring, deliberately identical to CRITICAL_ASSETS
# matching in checks.py. A user with no scope rows sees everything.
_SCOPE_COLUMNS = {"source": "source", "target": "target", "rule": "rule_id"}


def _scope_clause(scopes):
    """WHERE fragment + params restricting alerts to the given scope rows
    (OR across rows). Returns (None, []) when the user is unscoped."""
    parts, params = [], []
    for s in scopes or []:
        column = _SCOPE_COLUMNS.get(s["dimension"])
        if column:
            parts.append(f"instr(lower(coalesce({column},'')), ?) > 0")
            params.append(s["pattern"].lower())
    if not parts:
        return None, []
    return "(" + " OR ".join(parts) + ")", params


def get_alert(alert_id, scopes=None):
    scope_sql, scope_params = _scope_clause(scopes)
    query = "SELECT * FROM alerts WHERE id = ?"
    params = [alert_id]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    with _db() as conn:
        row = conn.execute(query, params).fetchone()
        return dict(row) if row else None


def _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes=None, assigned=None):
    """WHERE clauses + params shared by list_alerts and list_alert_ids."""
    clauses = []
    params = []
    now = _now()
    scope_sql, scope_params = _scope_clause(scopes)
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
    if min_age_hours is not None:
        cutoff = (dt.datetime.now() - dt.timedelta(hours=min_age_hours)).isoformat(timespec="seconds")
        clauses.append("received_at <= ?")
        params.append(cutoff)
    return clauses, params


def list_alerts(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200, offset=0,
                scopes=None, assigned=None):
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes, assigned)
    query = ("SELECT * FROM alerts WHERE " + " AND ".join(clauses)
             + " ORDER BY id DESC LIMIT ? OFFSET ?")
    with _db() as conn:
        return [dict(r) for r in conn.execute(query, params + [limit, offset]).fetchall()]


def list_alert_ids(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200,
                   scopes=None, assigned=None):
    """Ordered alert ids for the same filter as list_alerts — used for prev/next navigation."""
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes, assigned)
    query = "SELECT id FROM alerts WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?"
    with _db() as conn:
        return [r["id"] for r in conn.execute(query, params + [limit]).fetchall()]


# --- assignment -------------------------------------------------------------

def assign_alert(alert_id, username):
    """Soft-claim an alert. Returns the previous owner ('' if none) or None
    when the alert doesn't exist. Takeovers are allowed by design — a dead
    browser tab must never strand an alert."""
    with _db() as conn:
        row = conn.execute("SELECT assigned_to FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE alerts SET assigned_to = ?, assigned_at = ? WHERE id = ?",
            (username, _now(), alert_id),
        )
    return row["assigned_to"] or ""


def unassign_alert(alert_id):
    with _db() as conn:
        cur = conn.execute(
            "UPDATE alerts SET assigned_to = NULL, assigned_at = NULL WHERE id = ?",
            (alert_id,),
        )
        return cur.rowcount > 0


def claim_case_alerts(dimension, value, window_hours, username):
    """Claim every member alert of a case in one UPDATE; returns their ids."""
    column = {"user": "src_user", "ip": "src_ip", "target": "target"}.get(dimension)
    if column is None:
        return []
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
    with _db() as conn:
        ids = [r["id"] for r in conn.execute(
            f"SELECT id FROM alerts WHERE {column} = ? AND received_at >= ?",
            (value, cutoff),
        ).fetchall()]
        if ids:
            marks = ",".join("?" * len(ids))
            conn.execute(
                f"UPDATE alerts SET assigned_to = ?, assigned_at = ? WHERE id IN ({marks})",
                (username, _now(), *ids),
            )
    return ids


def list_my_queue(username, scopes=None):
    """The user's open claimed alerts: assigned to them, no verdict yet, not
    snoozed, oldest first — the personal work queue behind /me."""
    scope_sql, scope_params = _scope_clause(scopes)
    now = _now()
    query = (
        "SELECT * FROM alerts WHERE assigned_to = ? AND analyst_verdict IS NULL"
        " AND (snoozed_until IS NULL OR snoozed_until <= ?)"
    )
    params = [username, now]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    query += " ORDER BY id"
    with _db() as conn:
        return [dict(r) for r in conn.execute(query, params).fetchall()]


def count_my_open(username):
    with _db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE assigned_to = ? AND analyst_verdict IS NULL"
            " AND (snoozed_until IS NULL OR snoozed_until <= ?)",
            (username, _now()),
        ).fetchone()[0]


# --- visibility scopes ------------------------------------------------------

def list_scopes(username):
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, username, dimension, pattern FROM scopes WHERE username = ? ORDER BY id",
            (username,),
        ).fetchall()
    return [dict(r) for r in rows]


def add_scope(username, dimension, pattern):
    if dimension not in _SCOPE_COLUMNS:
        raise ValueError(f"unknown scope dimension {dimension!r}")
    with _db() as conn:
        conn.execute(
            "INSERT INTO scopes (username, dimension, pattern) VALUES (?,?,?)",
            (username, dimension, pattern),
        )


def delete_scope(scope_id):
    with _db() as conn:
        cur = conn.execute("DELETE FROM scopes WHERE id = ?", (scope_id,))
        return cur.rowcount > 0


# --- analyst stats ----------------------------------------------------------

def list_analyst_stats():
    """Decisions, overturns, and current trust weight per analyst — for the
    admin section on /users and each analyst's own number on /me."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT username, decisions, overturned FROM analyst_stats ORDER BY username"
        ).fetchall()
        return [
            {**dict(r), "weight": _analyst_weight(conn, r["username"])}
            for r in rows
        ]


def get_analyst_stat(username):
    if not username:
        return None
    with _db() as conn:
        row = conn.execute(
            "SELECT username, decisions, overturned FROM analyst_stats WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        return {**dict(row), "weight": _analyst_weight(conn, username)}


def verdict_counts():
    """Counts for the chips — excludes alerts currently snoozed out of the queue."""
    now = _now()
    with _db() as conn:
        rows = conn.execute(
            "SELECT verdict, COUNT(*) AS n FROM alerts"
            " WHERE snoozed_until IS NULL OR snoozed_until <= ?"
            " GROUP BY verdict",
            (now,),
        ).fetchall()
    counts = {"ESCALATE": 0, "REVIEW": 0, "JUNK": 0}
    for r in rows:
        counts[r["verdict"]] = r["n"]
    return counts


# --- snooze -----------------------------------------------------------------

def snoozed_count():
    now = _now()
    with _db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE snoozed_until IS NOT NULL AND snoozed_until > ?",
            (now,),
        ).fetchone()
    return row["n"]


def snooze_alert(alert_id, until_iso):
    with _db() as conn:
        cur = conn.execute(
            "UPDATE alerts SET snoozed_until = ? WHERE id = ?", (until_iso, alert_id)
        )
        ok = cur.rowcount > 0
    if ok:
        log_event(alert_id, "snoozed", new_value=until_iso)
    return ok


def unsnooze_alert(alert_id):
    with _db() as conn:
        cur = conn.execute(
            "UPDATE alerts SET snoozed_until = NULL WHERE id = ?", (alert_id,)
        )
        ok = cur.rowcount > 0
    if ok:
        log_event(alert_id, "unsnoozed")
    return ok


def count_recent_duplicates(rule_id, src_ip, window_hours):
    """How many prior alerts share this rule + source within the window."""
    if not rule_id or not src_ip:
        return 0
    cutoff = (
        dt.datetime.now() - dt.timedelta(hours=window_hours)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS n FROM alerts
            WHERE rule_id = ? AND src_ip = ? AND received_at >= ?
            """,
            (rule_id, src_ip, cutoff),
        ).fetchone()
    return row["n"]


def recent_distinct_source_ips(src_user, window_hours):
    """
    Distinct source IPs this user has alerted from within the last
    window_hours — feeds the velocity (impossible-travel) signal.
    """
    if not src_user:
        return set()
    cutoff = (
        dt.datetime.now() - dt.timedelta(hours=window_hours)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT DISTINCT src_ip FROM alerts
            WHERE src_user = ? AND received_at >= ? AND src_ip IS NOT NULL
            """,
            (src_user, cutoff),
        ).fetchall()
    return {r["src_ip"] for r in rows}


def user_source_history(src_user, src_ip):
    """
    How many prior alerts mention this user, and has this user + source IP
    combination been seen before? Used by the "unfamiliar source" signal.
    """
    if not src_user:
        return {"total": 0, "seen_this_ip": False}
    with _db() as conn:
        total = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE src_user = ?", (src_user,)
        ).fetchone()["n"]
        seen_this_ip = False
        if src_ip:
            seen_this_ip = conn.execute(
                "SELECT COUNT(*) AS n FROM alerts WHERE src_user = ? AND src_ip = ?",
                (src_user, src_ip),
            ).fetchone()["n"] > 0
    return {"total": total, "seen_this_ip": seen_this_ip}


# --- the learning loop ----------------------------------------------------

def _wilson_lower_bound(successes, total, z):
    """Wilson score interval lower bound — same math as sift.core.checks
    (duplicated locally because checks imports db)."""
    if total == 0:
        return 0.0
    phat = successes / total
    denom = 1 + z * z / total
    centre = phat + z * z / (2 * total)
    margin = z * ((phat * (1 - phat) + z * z / (4 * total)) / total) ** 0.5
    return max(0.0, (centre - margin) / denom)


def _analyst_weight(conn, username):
    """How much this analyst's verdict moves a rule's track record, in
    [ANALYST_TRUST_FLOOR, 1.0]. Dampen-only: a spotless record weighs 1.0,
    never more. Below MIN_DECISIONS the weight is a neutral 1.0 — absence of
    track record is not evidence of unreliability."""
    if not config.ANALYST_TRUST_ENABLED or not username:
        return 1.0
    row = conn.execute(
        "SELECT decisions, overturned FROM analyst_stats WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None or row["decisions"] < config.ANALYST_TRUST_MIN_DECISIONS:
        return 1.0
    if not row["overturned"]:
        return 1.0
    reliability = _wilson_lower_bound(
        row["decisions"] - row["overturned"], row["decisions"], config.ANALYST_TRUST_Z
    )
    return min(1.0, max(config.ANALYST_TRUST_FLOOR, reliability))


def _adjust_stats(conn, table, where_sql, where_params, previous, analyst_verdict,
                  prev_weight=1.0, new_weight=1.0):
    """
    Undo the previous decision's contribution to (total, fp), if any, then
    apply the new one. Shared by the global and per-asset rule track records.
    A decision contributes its analyst's trust weight (1.0 unweighted) to
    both counters, so a dampened analyst moves the tally like a fraction of
    a decision without distorting the rate itself.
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


def record_feedback(alert_id, analyst_verdict, actor=None):
    """
    Save the analyst's call ('true_positive' or 'false_positive') and update
    the rule's running track record, both globally and for this rule on this
    asset. Re-deciding an alert adjusts the tally correctly instead of
    double-counting. A different analyst reversing the call is an overturn
    against the original decider; self-re-decisions are just a change of mind.
    """
    if analyst_verdict not in ("true_positive", "false_positive"):
        raise ValueError(f"analyst_verdict must be 'true_positive' or 'false_positive', got {analyst_verdict!r}")

    overturned_user = None
    # BEGIN IMMEDIATE so the read-then-write on rule_stats can't race with
    # another concurrent feedback submission — writers wait (busy_timeout)
    # rather than failing with SQLITE_BUSY.
    with contextlib.closing(connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT rule_id, target, analyst_verdict, analyst_user, assigned_to, stat_weight"
                " FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                conn.rollback()
                return False
            rule_id = row["rule_id"]
            target = row["target"]
            previous = row["analyst_verdict"]
            previous_user = row["analyst_user"]
            prev_weight = row["stat_weight"] if row["stat_weight"] is not None else 1.0

            # Analyst track record: a decision counts once per deciding user;
            # a different user flipping the verdict overturns the original.
            same_user = previous is not None and previous_user == actor
            if actor and not same_user:
                conn.execute(
                    "INSERT INTO analyst_stats (username, decisions) VALUES (?, 1)"
                    " ON CONFLICT(username) DO UPDATE SET decisions = decisions + 1",
                    (actor,),
                )
            if (previous is not None and previous != analyst_verdict
                    and previous_user and previous_user != actor):
                conn.execute(
                    "INSERT INTO analyst_stats (username, decisions, overturned) VALUES (?, 0, 1)"
                    " ON CONFLICT(username) DO UPDATE SET overturned = overturned + 1",
                    (previous_user,),
                )
                overturned_user = previous_user

            new_weight = _analyst_weight(conn, actor)

            assign_sql, assign_params = "", []
            if config.AUTO_ASSIGN_ON_VERDICT and actor and not row["assigned_to"]:
                assign_sql = ", assigned_to = ?, assigned_at = ?"
                assign_params = [actor, _now()]
            conn.execute(
                f"UPDATE alerts SET analyst_verdict = ?, decided_at = ?, analyst_user = ?,"
                f" stat_weight = ?{assign_sql} WHERE id = ?",
                [analyst_verdict, _now(), actor, new_weight, *assign_params, alert_id],
            )

            if rule_id:
                conn.execute(
                    "INSERT OR IGNORE INTO rule_stats (rule_id, total, fp) VALUES (?,0,0)",
                    (rule_id,),
                )
                _adjust_stats(conn, "rule_stats", "rule_id = ?", (rule_id,),
                              previous, analyst_verdict, prev_weight, new_weight)

                if target:
                    conn.execute(
                        "INSERT OR IGNORE INTO rule_target_stats (rule_id, target, total, fp) VALUES (?,?,0,0)",
                        (rule_id, target),
                    )
                    _adjust_stats(
                        conn, "rule_target_stats", "rule_id = ? AND target = ?",
                        (rule_id, target), previous, analyst_verdict, prev_weight, new_weight,
                    )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    log_event(alert_id, f"feedback_{analyst_verdict}", actor=actor,
              old_value=previous, new_value=analyst_verdict)
    if overturned_user:
        log_event(alert_id, "verdict_overturned", actor=actor, old_value=overturned_user,
                  new_value=analyst_verdict)
    return True


def get_rule_stats(rule_id):
    if not rule_id:
        return None
    with _db() as conn:
        row = conn.execute(
            "SELECT total, fp FROM rule_stats WHERE rule_id = ?", (rule_id,)
        ).fetchone()
    return dict(row) if row else None


def get_rule_target_stats(rule_id, target):
    """Per-asset track record for this rule — feeds per-asset noisy-rule tuning."""
    if not rule_id or not target:
        return None
    with _db() as conn:
        row = conn.execute(
            "SELECT total, fp FROM rule_target_stats WHERE rule_id = ? AND target = ?",
            (rule_id, target),
        ).fetchone()
    return dict(row) if row else None


def rule_activity_stats(rule_id, window_hours):
    """
    How many times this rule has fired recently vs. over its whole lifetime —
    feeds the rule-drift signal (a normally-quiet rule suddenly firing a lot).
    """
    if not rule_id:
        return None
    cutoff = (
        dt.datetime.now() - dt.timedelta(hours=window_hours)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total, MIN(received_at) AS first_seen,
                   SUM(CASE WHEN received_at >= ? THEN 1 ELSE 0 END) AS recent
            FROM alerts WHERE rule_id = ?
            """,
            (cutoff, rule_id),
        ).fetchone()
    if row["total"] == 0:
        return None
    return {"total": row["total"], "first_seen": row["first_seen"], "recent": row["recent"]}


# --- case correlation ------------------------------------------------------

_VERDICT_RANK = {"ESCALATE": 0, "REVIEW": 1, "JUNK": 2}
_RANK_VERDICT = {v: k for k, v in _VERDICT_RANK.items()}
_VERDICT_RANK_SQL = "CASE verdict WHEN 'ESCALATE' THEN 0 WHEN 'REVIEW' THEN 1 ELSE 2 END"

_CASE_DIMENSIONS = (("user", "src_user"), ("ip", "src_ip"), ("target", "target"))


def list_cases(window_hours, min_alerts, scopes=None):
    """
    Group alerts that share a src_user, src_ip, or target within the last
    window_hours into "cases" — bursts of related activity worth triaging
    together. Returns a list of dicts: {dimension, value, count, latest,
    rollup_verdict, escalate_n, review_n, junk_n}, most severe and most
    recent first.
    """
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
    scope_sql, scope_params = _scope_clause(scopes)
    scope_frag = f" AND {scope_sql}" if scope_sql else ""
    cases = []
    with _db() as conn:
        for dimension, column in _CASE_DIMENSIONS:
            rows = conn.execute(
                f"""
                SELECT {column} AS value, COUNT(*) AS count, MAX(received_at) AS latest,
                       MIN({_VERDICT_RANK_SQL}) AS rank,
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
            for row in rows:
                cases.append({
                    "dimension": dimension,
                    "value": row["value"],
                    "count": row["count"],
                    "latest": row["latest"],
                    "rollup_verdict": _RANK_VERDICT[row["rank"]],
                    "escalate_n": row["escalate_n"],
                    "review_n": row["review_n"],
                    "junk_n": row["junk_n"],
                })
    cases.sort(key=lambda c: c["latest"], reverse=True)
    cases.sort(key=lambda c: _VERDICT_RANK[c["rollup_verdict"]])
    return cases


def list_case_alerts(dimension, value, window_hours, scopes=None):
    """
    All alerts for one (dimension, value) case within window_hours, newest
    first. dimension is one of "user"/"ip"/"target", mapping to
    src_user/src_ip/target. Snoozed and already-decided alerts are included
    intentionally — a case is the recent history of related activity, not
    just the open queue. A scoped user sees only in-scope members.
    """
    column = {"user": "src_user", "ip": "src_ip", "target": "target"}.get(dimension)
    if column is None:
        return []
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
    scope_sql, scope_params = _scope_clause(scopes)
    query = f"SELECT * FROM alerts WHERE {column} = ? AND received_at >= ?"
    params = [value, cutoff]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    query += " ORDER BY id DESC"
    with _db() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


# --- metrics ----------------------------------------------------------------

def daily_verdict_counts(days=14):
    """
    Alert volume per day per verdict for the last `days` days, oldest first.
    Every day in the window is present even when nothing arrived — the chart
    should show quiet days, not skip them.
    """
    today = dt.date.today()
    cutoff = (today - dt.timedelta(days=days - 1)).isoformat()
    with _db() as conn:
        rows = conn.execute(
            """
            SELECT substr(received_at, 1, 10) AS day, verdict, COUNT(*) AS n
            FROM alerts WHERE received_at >= ?
            GROUP BY day, verdict
            """,
            (cutoff,),
        ).fetchall()
    series = {
        (today - dt.timedelta(days=i)).isoformat(): {"ESCALATE": 0, "REVIEW": 0, "JUNK": 0}
        for i in range(days - 1, -1, -1)
    }
    for r in rows:
        if r["day"] in series and r["verdict"] in series[r["day"]]:
            series[r["day"]][r["verdict"]] = r["n"]
    return [{"day": day, **counts} for day, counts in series.items()]


def noisiest_rules(limit=10):
    """Rules ranked by analyst-confirmed false-positive rate, worst first."""
    with _db() as conn:
        rows = conn.execute(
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
    return [dict(r) for r in rows]


def feedback_trend(days=30):
    """
    Per-day analyst decisions and how many were false alarms, oldest first.
    Only days with at least one decision appear.
    """
    cutoff = (dt.date.today() - dt.timedelta(days=days - 1)).isoformat()
    with _db() as conn:
        rows = conn.execute(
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
    return [dict(r) for r in rows]


def metrics_summary():
    """All-time headline numbers for the metrics page."""
    with _db() as conn:
        row = conn.execute(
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
    out = {k: (row[k] or 0) for k in row.keys()}
    out["fp_rate"] = (out["fp"] / out["decided"]) if out["decided"] else None
    return out


def top_attack_techniques(days=30, limit=10):
    """Most-seen MITRE ATT&CK techniques over the last `days` days."""
    cutoff = (dt.date.today() - dt.timedelta(days=days - 1)).isoformat()
    counts = {}
    names = {}
    with _db() as conn:
        rows = conn.execute(
            "SELECT attack_json FROM alerts"
            " WHERE received_at >= ? AND attack_json IS NOT NULL AND attack_json != '[]'",
            (cutoff,),
        ).fetchall()
    for r in rows:
        try:
            tags = json.loads(r["attack_json"])
        except (TypeError, ValueError):
            continue
        for tag in tags:
            tid = tag.get("id")
            if not tid:
                continue
            counts[tid] = counts.get(tid, 0) + 1
            if tag.get("name"):
                names[tid] = tag["name"]
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"id": tid, "name": names.get(tid, ""), "count": n} for tid, n in ranked]


# --- enrichment cache -----------------------------------------------------

def cache_get(key, max_age_hours=None):
    with _db() as conn:
        if max_age_hours is not None:
            cutoff = (dt.datetime.now() - dt.timedelta(hours=max_age_hours)).isoformat(timespec="seconds")
            row = conn.execute(
                "SELECT value_json FROM enrich_cache WHERE cache_key = ? AND cached_at >= ?",
                (key, cutoff),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT value_json FROM enrich_cache WHERE cache_key = ?", (key,)
            ).fetchone()
    return json.loads(row["value_json"]) if row else None


def update_alert_score(alert_id, score, verdict, receipt):
    """Update score/verdict/receipt after background enrichment re-scores the alert."""
    with _db() as conn:
        conn.execute(
            "UPDATE alerts SET score = ?, verdict = ?, receipt_json = ? WHERE id = ?",
            (score, verdict, json.dumps(receipt), alert_id),
        )


# --- durable enrichment queue ---------------------------------------------
# Ingest enqueues a row here instead of spawning a fire-and-forget thread, so a
# crash mid-enrichment leaves the row for the next startup to retry rather than
# silently losing the rescore. A single background worker drains it.

def enqueue_enrichment(alert_id, initial_verdict):
    """Queue an alert for background enrichment, due immediately. Re-enqueuing
    the same alert resets its attempt count (idempotent by alert_id)."""
    now = _now()
    with _db() as conn:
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


def claim_due_enrichments(limit, now=None):
    """Pending rows whose next_attempt_at has arrived, oldest first."""
    now = now or _now()
    with _db() as conn:
        rows = conn.execute(
            "SELECT alert_id, initial_verdict, attempts FROM pending_enrichments "
            "WHERE next_attempt_at <= ? ORDER BY enqueued_at LIMIT ?",
            (now, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def delete_pending_enrichment(alert_id):
    with _db() as conn:
        conn.execute("DELETE FROM pending_enrichments WHERE alert_id = ?", (alert_id,))


def reschedule_enrichment(alert_id, next_attempt_at):
    """Bump the attempt count and defer the next try (failure backoff)."""
    with _db() as conn:
        conn.execute(
            "UPDATE pending_enrichments SET attempts = attempts + 1, next_attempt_at = ? "
            "WHERE alert_id = ?",
            (next_attempt_at, alert_id),
        )


def count_pending_enrichments():
    with _db() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM pending_enrichments").fetchone()["c"]


def cache_set(key, value):
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO enrich_cache (cache_key, value_json, cached_at)
            VALUES (?,?,?)
            ON CONFLICT(cache_key) DO UPDATE SET value_json = excluded.value_json,
                                                 cached_at  = excluded.cached_at
            """,
            (key, json.dumps(value), _now()),
        )


# --- authentication -------------------------------------------------------

_LEGACY_PBKDF2_ITERATIONS = 260_000  # pinned: pre-v1.10 hashes used the salt column at this cost


def _hash_password(password, iterations=None):
    """Return a self-describing 'pbkdf2_sha256$iterations$salt$hash' string."""
    iterations = iterations or config.PBKDF2_ITERATIONS
    salt = _secrets.token_hex(32)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${key.hex()}"


def _verify_password(password, stored_hash, legacy_salt):
    """Return (ok, needs_rehash). Understands the self-describing format and
    the legacy scheme (bare hex hash + separate salt column, 260k iterations)."""
    if stored_hash.startswith("pbkdf2_sha256$"):
        _, iters_s, salt, expected = stored_hash.split("$", 3)
        iterations = int(iters_s)
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
        return hmac.compare_digest(key.hex(), expected), iterations != config.PBKDF2_ITERATIONS
    key = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), (legacy_salt or "").encode("utf-8"),
        _LEGACY_PBKDF2_ITERATIONS,
    )
    return hmac.compare_digest(key.hex(), stored_hash), True


def _hash_token(token):
    """Sessions store sha256(token), never the raw cookie value."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def has_any_user():
    with _db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0


def create_user(username, password, role="analyst"):
    with _db() as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
            (username, _hash_password(password), "", role, _now()),
        )


def verify_user(username, password):
    """Check credentials. Returns the user dict, or None for a bad password
    or a deactivated account (same answer on purpose — no enumeration oracle).
    A legacy or differently-costed hash is upgraded in place on success."""
    with _db() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, salt, role, is_active FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if row is None:
        return None
    ok, needs_rehash = _verify_password(password, row["password_hash"], row["salt"])
    if not ok or not row["is_active"]:
        return None
    if needs_rehash:
        with _db() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, salt = '' WHERE username = ?",
                (_hash_password(password), username),
            )
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def is_user_locked(username):
    """Return the locked_until timestamp if the account is currently locked, else None."""
    with _db() as conn:
        row = conn.execute(
            "SELECT locked_until FROM users WHERE username = ?", (username,)
        ).fetchone()
    if row and row["locked_until"] and row["locked_until"] > _now():
        return row["locked_until"]
    return None


def record_user_login_failure(username):
    """Bump the account's failure counter; at the lockout threshold and beyond,
    set locked_until with exponential backoff (60s doubling, capped). Returns
    the new locked_until, or None. No-op for unknown usernames."""
    with _db() as conn:
        row = conn.execute(
            "SELECT failed_count FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None:
            return None
        failed = row["failed_count"] + 1
        locked_until = None
        if failed >= config.LOGIN_LOCKOUT_THRESHOLD:
            backoff = min(
                60 * 2 ** (failed - config.LOGIN_LOCKOUT_THRESHOLD),
                config.LOGIN_LOCKOUT_MAX_S,
            )
            locked_until = (
                dt.datetime.now() + dt.timedelta(seconds=backoff)
            ).isoformat(timespec="seconds")
        conn.execute(
            "UPDATE users SET failed_count = ?, locked_until = ? WHERE username = ?",
            (failed, locked_until, username),
        )
    return locked_until


def clear_user_login_failures(username):
    """Reset the failure counter and lockout — on success and on admin reset."""
    with _db() as conn:
        conn.execute(
            "UPDATE users SET failed_count = 0, locked_until = NULL WHERE username = ?",
            (username,),
        )


def create_session(username):
    token = _secrets.token_urlsafe(32)
    csrf_token = _secrets.token_urlsafe(32)
    now = _now()
    expires_at = (
        dt.datetime.now() + dt.timedelta(hours=config.SESSION_MAX_HOURS)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, csrf_token, expires_at, last_seen) VALUES (?,?,?,?,?)",
            (_hash_token(token), username, csrf_token, expires_at, now),
        )
    return {"token": token, "csrf_token": csrf_token}


def get_session(token):
    if not token:
        return None
    now = _now()
    thash = _hash_token(token)
    with _db() as conn:
        row = conn.execute(
            """SELECT s.username, s.csrf_token, s.last_seen, u.role
               FROM sessions s JOIN users u ON s.username = u.username
               WHERE s.token = ? AND s.expires_at > ? AND u.is_active = 1""",
            (thash, now),
        ).fetchone()
        if row is None:
            return None
        if config.SESSION_IDLE_HOURS > 0:
            idle_cutoff = (
                dt.datetime.now() - dt.timedelta(hours=config.SESSION_IDLE_HOURS)
            ).isoformat(timespec="seconds")
            if (row["last_seen"] or "") < idle_cutoff:
                conn.execute("DELETE FROM sessions WHERE token = ?", (thash,))
                return None
        if (row["last_seen"] or "") < now:  # refresh at most once per second
            conn.execute("UPDATE sessions SET last_seen = ? WHERE token = ?", (now, thash))
    return {"username": row["username"], "csrf_token": row["csrf_token"], "role": row["role"]}


def delete_session(token):
    if not token:
        return
    with _db() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (_hash_token(token),))


def list_users():
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at, is_active, locked_until,"
            " extra_caps, denied_caps FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def get_user(username):
    with _db() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at, is_active, locked_until,"
            " extra_caps, denied_caps FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def count_admins():
    """Active admins only — deactivated accounts can't stop a demotion."""
    with _db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()[0]


def set_user_active(username, active):
    """Deactivate (lock out) or reactivate an account. Deactivation ends all
    of the user's sessions; reactivation clears any login lockout."""
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET is_active = ? WHERE username = ?",
            (1 if active else 0, username),
        )
        if active:
            conn.execute(
                "UPDATE users SET failed_count = 0, locked_until = NULL WHERE username = ?",
                (username,),
            )
        else:
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        return cur.rowcount > 0


def user_capabilities(username, role, extra_caps=None, denied_caps=None):
    """Effective capability set: ROLE_CAPS[role] | extra_caps - denied_caps.
    The overrides arrive as JSON-list strings from the users row."""
    caps = set(config.ROLE_CAPS.get(role, set()))
    for raw, op in ((extra_caps, caps.update), (denied_caps, caps.difference_update)):
        if raw:
            try:
                op(json.loads(raw))
            except (TypeError, ValueError):
                pass
    return caps


def update_user_role(username, role):
    if role not in ("admin", "analyst", "read_only"):
        raise ValueError(f"unknown role {role!r}")
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET role = ? WHERE username = ?", (role, username)
        )
        return cur.rowcount > 0


def update_user_password(username, new_password):
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ?, salt = '' WHERE username = ?",
            (_hash_password(new_password), username),
        )
        return cur.rowcount > 0


def set_user_caps(username, extra_caps=None, denied_caps=None):
    """Set the per-user capability overrides (lists, stored as JSON; None clears)."""
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET extra_caps = ?, denied_caps = ? WHERE username = ?",
            (json.dumps(extra_caps) if extra_caps else None,
             json.dumps(denied_caps) if denied_caps else None,
             username),
        )
        return cur.rowcount > 0


def delete_user(username):
    """Remove a user and every session they hold."""
    with _db() as conn:
        cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        return cur.rowcount > 0


def delete_sessions_for(username):
    """Log a user out everywhere — used after password/role changes."""
    with _db() as conn:
        conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
