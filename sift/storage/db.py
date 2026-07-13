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


def connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextlib.contextmanager
def _db():
    """Open a connection, manage the transaction, and guarantee close."""
    conn = connect()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with _db() as conn:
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
                created_at    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token      TEXT PRIMARY KEY,
                username   TEXT NOT NULL,
                csrf_token TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            """
        )
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for col in ("snoozed_until", "source", "analyst_user", "decision_reason", "attack_json"):
            if col not in cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} TEXT")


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


def get_alert(alert_id):
    with _db() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None


def _alert_filters(verdict_filter, q, snoozed, min_age_hours):
    """WHERE clauses + params shared by list_alerts and list_alert_ids."""
    clauses = []
    params = []
    now = _now()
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


def list_alerts(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200, offset=0):
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours)
    query = ("SELECT * FROM alerts WHERE " + " AND ".join(clauses)
             + " ORDER BY id DESC LIMIT ? OFFSET ?")
    with _db() as conn:
        return [dict(r) for r in conn.execute(query, params + [limit, offset]).fetchall()]


def list_alert_ids(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200):
    """Ordered alert ids for the same filter as list_alerts — used for prev/next navigation."""
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours)
    query = "SELECT id FROM alerts WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?"
    with _db() as conn:
        return [r["id"] for r in conn.execute(query, params + [limit]).fetchall()]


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

def _adjust_stats(conn, table, where_sql, where_params, previous, analyst_verdict):
    """
    Undo the previous decision's contribution to (total, fp), if any, then
    apply the new one. Shared by the global and per-asset rule track records.
    """
    if previous == "true_positive":
        conn.execute(f"UPDATE {table} SET total = total - 1 WHERE {where_sql}", where_params)
    elif previous == "false_positive":
        conn.execute(f"UPDATE {table} SET total = total - 1, fp = fp - 1 WHERE {where_sql}", where_params)

    if analyst_verdict == "true_positive":
        conn.execute(f"UPDATE {table} SET total = total + 1 WHERE {where_sql}", where_params)
    else:
        conn.execute(f"UPDATE {table} SET total = total + 1, fp = fp + 1 WHERE {where_sql}", where_params)


def record_feedback(alert_id, analyst_verdict, actor=None):
    """
    Save the analyst's call ('true_positive' or 'false_positive') and update
    the rule's running track record, both globally and for this rule on this
    asset. Re-deciding an alert adjusts the tally correctly instead of
    double-counting.
    """
    if analyst_verdict not in ("true_positive", "false_positive"):
        raise ValueError(f"analyst_verdict must be 'true_positive' or 'false_positive', got {analyst_verdict!r}")

    # BEGIN IMMEDIATE so the read-then-write on rule_stats can't race with
    # another concurrent feedback submission — writers wait (busy_timeout)
    # rather than failing with SQLITE_BUSY.
    with contextlib.closing(connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT rule_id, target, analyst_verdict FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                conn.rollback()
                return False
            rule_id = row["rule_id"]
            target = row["target"]
            previous = row["analyst_verdict"]

            conn.execute(
                "UPDATE alerts SET analyst_verdict = ?, decided_at = ?, analyst_user = ? WHERE id = ?",
                (analyst_verdict, _now(), actor, alert_id),
            )

            if rule_id:
                conn.execute(
                    "INSERT OR IGNORE INTO rule_stats (rule_id, total, fp) VALUES (?,0,0)",
                    (rule_id,),
                )
                _adjust_stats(conn, "rule_stats", "rule_id = ?", (rule_id,), previous, analyst_verdict)

                if target:
                    conn.execute(
                        "INSERT OR IGNORE INTO rule_target_stats (rule_id, target, total, fp) VALUES (?,?,0,0)",
                        (rule_id, target),
                    )
                    _adjust_stats(
                        conn, "rule_target_stats", "rule_id = ? AND target = ?",
                        (rule_id, target), previous, analyst_verdict,
                    )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    log_event(alert_id, f"feedback_{analyst_verdict}", old_value=previous, new_value=analyst_verdict)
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


def list_cases(window_hours, min_alerts):
    """
    Group alerts that share a src_user, src_ip, or target within the last
    window_hours into "cases" — bursts of related activity worth triaging
    together. Returns a list of dicts: {dimension, value, count, latest,
    rollup_verdict, escalate_n, review_n, junk_n}, most severe and most
    recent first.
    """
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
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
                WHERE {column} IS NOT NULL AND {column} != '' AND received_at >= ?
                GROUP BY {column}
                HAVING COUNT(*) >= ?
                """,
                (cutoff, min_alerts),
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


def list_case_alerts(dimension, value, window_hours):
    """
    All alerts for one (dimension, value) case within window_hours, newest
    first. dimension is one of "user"/"ip"/"target", mapping to
    src_user/src_ip/target. Snoozed and already-decided alerts are included
    intentionally — a case is the recent history of related activity, not
    just the open queue.
    """
    column = {"user": "src_user", "ip": "src_ip", "target": "target"}.get(dimension)
    if column is None:
        return []
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
    with _db() as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts WHERE {column} = ? AND received_at >= ? ORDER BY id DESC",
            (value, cutoff),
        ).fetchall()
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

def _hash_password(password, salt=None):
    if salt is None:
        salt = _secrets.token_hex(32)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 260_000)
    return key.hex(), salt


def has_any_user():
    with _db() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0


def create_user(username, password, role="analyst"):
    phash, salt = _hash_password(password)
    with _db() as conn:
        conn.execute(
            "INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
            (username, phash, salt, role, _now()),
        )


def verify_user(username, password):
    with _db() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, salt, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if row is None:
        return None
    expected, _ = _hash_password(password, row["salt"])
    if not hmac.compare_digest(expected, row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def create_session(username):
    token = _secrets.token_urlsafe(32)
    csrf_token = _secrets.token_urlsafe(32)
    expires_at = (
        dt.datetime.now() + dt.timedelta(hours=config.SESSION_MAX_HOURS)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, csrf_token, expires_at) VALUES (?,?,?,?)",
            (token, username, csrf_token, expires_at),
        )
    return {"token": token, "csrf_token": csrf_token}


def get_session(token):
    if not token:
        return None
    now = _now()
    with _db() as conn:
        row = conn.execute(
            """SELECT s.username, s.csrf_token, u.role
               FROM sessions s JOIN users u ON s.username = u.username
               WHERE s.token = ? AND s.expires_at > ?""",
            (token, now),
        ).fetchone()
    return dict(row) if row else None


def delete_session(token):
    if not token:
        return
    with _db() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


def list_users():
    with _db() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def get_user(username):
    with _db() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def count_admins():
    with _db() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]


def update_user_role(username, role):
    if role not in ("admin", "analyst", "read_only"):
        raise ValueError(f"unknown role {role!r}")
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET role = ? WHERE username = ?", (role, username)
        )
        return cur.rowcount > 0


def update_user_password(username, new_password):
    phash, salt = _hash_password(new_password)
    with _db() as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ?, salt = ? WHERE username = ?",
            (phash, salt, username),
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
