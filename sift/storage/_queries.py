"""
Dialect-portable SQL shared by every storage backend.

These queries are written once with "?" placeholders and standard SQL that
behaves identically on SQLite and PostgreSQL. Each backend exposes them as its
own interface by re-importing (``from ._queries import ...``): the SQLite
backend runs them as-is; the Postgres backend runs them through a thin
connection wrapper that rewrites "?" to "%s" at execute time. Only the ~16
genuinely dialect-specific statements (DDL, PRAGMA/information_schema, GLOB,
instr, boolean sums, RETURNING, INSERT OR IGNORE, row-locking) live in the
backend modules themselves.

Invariant these functions must preserve so the Postgres wrapper's placeholder
translation stays safe: no literal "?" or bare "%" ever appears inside a SQL
string here — every "%" is a LIKE wildcard carried in a *parameter*, never in
the query text.
"""


# --- schema-migration bookkeeping -------------------------------------------
# The migrations themselves (DDL) are backend-specific; the ledger queries that
# track which have run are portable.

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


# --- saved filters -----------------------------------------------------------

def list_saved_filters(conn, owner_username):
    return conn.execute(
        "SELECT id, name, querystring FROM saved_filters WHERE owner_username = ? ORDER BY name",
        (owner_username,),
    ).fetchall()


def upsert_saved_filter(conn, owner_username, name, querystring, created_at):
    # Saving under a name that already exists updates it in place rather than
    # erroring or duplicating — re-saving a tweaked view is the common case.
    conn.execute(
        "INSERT INTO saved_filters (owner_username, name, querystring, created_at) VALUES (?,?,?,?)"
        " ON CONFLICT(owner_username, name) DO UPDATE SET querystring = excluded.querystring",
        (owner_username, name, querystring, created_at),
    )


def delete_saved_filter(conn, filter_id, owner_username):
    return conn.execute(
        "DELETE FROM saved_filters WHERE id = ? AND owner_username = ?",
        (filter_id, owner_username),
    ).rowcount > 0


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


def bump_analyst_decisions(conn, username):
    # Qualify the self-reference (analyst_stats.decisions): Postgres treats a
    # bare `decisions` in ON CONFLICT DO UPDATE as ambiguous vs. the excluded
    # row. SQLite accepts the qualified form too, so the query stays portable.
    conn.execute(
        "INSERT INTO analyst_stats (username, decisions) VALUES (?, 1)"
        " ON CONFLICT(username) DO UPDATE SET decisions = analyst_stats.decisions + 1",
        (username,),
    )


def bump_analyst_overturned(conn, username):
    conn.execute(
        "INSERT INTO analyst_stats (username, decisions, overturned) VALUES (?, 0, 1)"
        " ON CONFLICT(username) DO UPDATE SET overturned = analyst_stats.overturned + 1",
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


def snooze_alert(conn, alert_id, until_iso, reason=None):
    return conn.execute(
        "UPDATE alerts SET snoozed_until = ?, snooze_reason = ? WHERE id = ?",
        (until_iso, reason, alert_id),
    ).rowcount > 0


def bulk_snooze(conn, ids, until_iso, reason=None):
    marks = ",".join("?" * len(ids))
    conn.execute(
        f"UPDATE alerts SET snoozed_until = ?, snooze_reason = ? WHERE id IN ({marks})",
        (until_iso, reason, *ids),
    )


def unsnooze_alert(conn, alert_id):
    return conn.execute(
        "UPDATE alerts SET snoozed_until = NULL, snooze_reason = NULL WHERE id = ?", (alert_id,)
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

def list_case_alerts(conn, column, value, cutoff, scope_sql, scope_params):
    query = f"SELECT * FROM alerts WHERE {column} = ? AND received_at >= ?"
    params = [value, cutoff]
    if scope_sql:
        query += f" AND {scope_sql}"
        params += scope_params
    query += " ORDER BY id DESC"
    return conn.execute(query, params).fetchall()


# --- case entity (status/assignee/notes; membership itself stays virtual) ---
# upsert_case (create-on-first-touch) is dialect-divergent (INSERT OR IGNORE
# vs ON CONFLICT DO NOTHING) and lives per-backend, matching
# ensure_rule_stats_row's precedent.

def get_case(conn, dimension, value):
    return conn.execute(
        "SELECT * FROM cases WHERE dimension = ? AND value = ?", (dimension, value)
    ).fetchone()


def set_case_assigned(conn, dimension, value, username):
    conn.execute(
        "UPDATE cases SET assigned_to = ? WHERE dimension = ? AND value = ?",
        (username, dimension, value),
    )


def set_case_notes(conn, dimension, value, notes):
    return conn.execute(
        "UPDATE cases SET notes = ? WHERE dimension = ? AND value = ?",
        (notes, dimension, value),
    ).rowcount > 0


def close_case_row(conn, dimension, value, closed_at):
    conn.execute(
        "UPDATE cases SET status = 'closed', closed_at = ? WHERE dimension = ? AND value = ?",
        (closed_at, dimension, value),
    )


def reopen_case_row(conn, dimension, value):
    conn.execute(
        "UPDATE cases SET status = 'open', closed_at = NULL WHERE dimension = ? AND value = ?",
        (dimension, value),
    )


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
                 " extra_caps, denied_caps, email")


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


def update_user_email(conn, username, email):
    return conn.execute(
        "UPDATE users SET email = ? WHERE username = ?", (email, username)
    ).rowcount > 0


# --- digest email ------------------------------------------------------------

def get_digest_state(conn):
    return conn.execute("SELECT last_sent_at FROM digest_state WHERE id = 1").fetchone()


def set_digest_last_sent(conn, sent_at):
    conn.execute("UPDATE digest_state SET last_sent_at = ? WHERE id = 1", (sent_at,))


def list_notification_recipients(conn):
    """Active users with an email address set — who the digest goes to."""
    return conn.execute(
        "SELECT username, email FROM users WHERE is_active = 1 AND email IS NOT NULL AND email != ''"
    ).fetchall()


# --- demo reset --------------------------------------------------------------

_DEMO_TABLES = ("alerts", "rule_stats", "rule_target_stats", "alert_events", "enrich_cache")


def clear_demo_tables(conn):
    """Delete every row from the demo-data tables (behind `cli reset-demo`).
    Users, sessions, scopes, and the migration ledger are left untouched."""
    for table in _DEMO_TABLES:
        conn.execute(f"DELETE FROM {table}")
