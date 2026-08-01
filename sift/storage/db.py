"""
Storage façade for sift — business logic over a pluggable backend.

All SQL lives in the active backend module (sqlite_backend by default, chosen
via SIFT_STORAGE); this module owns the policy around it: trust/Wilson math,
verdict and overturn semantics, time-window computation, JSON marshaling, and
the audit-must-never-break-ingest rule.

The main tables:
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


# Ordered schema history, kept as a module attribute for backward-compat
# access (tests, tooling). Bound to sqlite_backend.MIGRATIONS since SQLite is
# always available; run_migrations() itself resolves the *active* backend's
# list dynamically, so a future Postgres backend's own dialect-specific DDL
# (SERIAL vs AUTOINCREMENT, etc.) slots in without changing this function.
MIGRATIONS = sqlite_backend.MIGRATIONS


def run_migrations(conn):
    """Apply every migration whose version isn't recorded yet, in order, each
    committed on its own. Safe to call repeatedly and on a DB created before
    this framework existed (its already-present schema converges as no-ops)."""
    backend = get_backend()
    backend.ensure_migrations_table(conn)
    applied = backend.applied_migration_versions(conn)
    for version, migrate in backend.MIGRATIONS:
        if version in applied:
            continue
        try:
            migrate(conn)
            backend.record_migration(conn, version, _now())
            conn.commit()
        except Exception:
            conn.rollback()
            raise


def schema_version(conn):
    """Highest applied migration version, or 0 if none have run."""
    return get_backend().schema_version(conn)


def init_db():
    conn = connect()
    try:
        run_migrations(conn)
        get_backend().startup_hygiene(conn)
    finally:
        conn.close()


def reset_demo_data():
    """Delete all alert/stat/cache rows so `cli reset-demo` can reload the
    samples. Leaves users, sessions, and scopes intact. Assumes the schema
    already exists (callers run init_db() first)."""
    with _db() as conn:
        get_backend().clear_demo_tables(conn)


def _now():
    return dt.datetime.now().isoformat(timespec="seconds")


# --- audit log ------------------------------------------------------------

def log_event(alert_id, event_type, actor=None, old_value=None, new_value=None):
    """Append a row to alert_events. Never raises — audit failures must not break ingestion."""
    try:
        with _db() as conn:
            get_backend().insert_alert_event(conn, alert_id, event_type, actor, old_value, new_value, _now())
    except Exception:
        pass


def get_alert_events(alert_id):
    with _db() as conn:
        rows = get_backend().get_alert_events(conn, alert_id)
    return [dict(r) for r in rows]


def list_events(limit=50, offset=0, actor=None, action=None):
    """All audit events newest-first, optionally filtered. alert_id=0 rows
    are system/auth events; alert_id>0 rows link back to their alert."""
    with _db() as conn:
        return [dict(r) for r in get_backend().list_events(conn, limit, offset, actor, action)]


def purge_old_events(days):
    """Delete audit rows older than `days` days; 0 disables. Returns rows deleted."""
    if not days:
        return 0
    cutoff = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
    with _db() as conn:
        return get_backend().purge_old_events(conn, cutoff)


# --- alerts ---------------------------------------------------------------

def insert_alert(alert, score, verdict, receipt):
    with _db() as conn:
        alert_id = get_backend().insert_alert(
            conn, _now(), alert.get("source"), alert.get("rule_id"), alert.get("rule_desc"),
            alert.get("rule_level"), alert.get("src_ip"), alert.get("src_user"), alert.get("target"),
            alert.get("file_hash"), score, verdict, json.dumps(receipt),
            json.dumps(alert.get("raw", {})), json.dumps(alert.get("attack") or []),
        )
    log_event(alert_id, "alert_ingested", new_value=alert.get("source"))
    log_event(alert_id, "alert_scored", new_value=verdict)
    return alert_id


# Visibility-scope dimensions map onto these alert columns. Matching is
# case-insensitive substring, deliberately identical to CRITICAL_ASSETS
# matching in checks.py. A user with no scope rows sees everything.
_SCOPE_COLUMNS = {"source": "source", "target": "target", "rule": "rule_id"}


def _resolve_scopes(scopes):
    """Map scope rows to (column, lowercased pattern) pairs, dropping any
    with an unrecognized dimension."""
    resolved = []
    for s in scopes or []:
        column = _SCOPE_COLUMNS.get(s["dimension"])
        if column:
            resolved.append((column, s["pattern"].lower()))
    return resolved


def _scope_clause(scopes):
    """WHERE fragment + params restricting alerts to the given scope rows
    (OR across rows). Returns (None, []) when the user is unscoped."""
    return get_backend().scope_clause(_resolve_scopes(scopes))


def get_alert(alert_id, scopes=None):
    scope_sql, scope_params = _scope_clause(scopes)
    with _db() as conn:
        row = get_backend().get_alert(conn, alert_id, scope_sql, scope_params)
        return dict(row) if row else None


def _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes=None, assigned=None):
    """WHERE clauses + params shared by list_alerts and list_alert_ids."""
    now = _now()
    scope_sql, scope_params = _scope_clause(scopes)
    min_age_cutoff = None
    if min_age_hours is not None:
        min_age_cutoff = (dt.datetime.now() - dt.timedelta(hours=min_age_hours)).isoformat(timespec="seconds")
    return get_backend().alert_filters(now, verdict_filter, q, snoozed, min_age_cutoff, assigned,
                                       scope_sql, scope_params)


def list_alerts(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200, offset=0,
                scopes=None, assigned=None):
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes, assigned)
    with _db() as conn:
        return [dict(r) for r in get_backend().list_alerts(conn, clauses, params, limit, offset)]


def list_alert_ids(verdict_filter=None, q=None, snoozed=False, min_age_hours=None, limit=200,
                   scopes=None, assigned=None):
    """Ordered alert ids for the same filter as list_alerts — used for prev/next navigation."""
    clauses, params = _alert_filters(verdict_filter, q, snoozed, min_age_hours, scopes, assigned)
    with _db() as conn:
        return [r["id"] for r in get_backend().list_alert_ids(conn, clauses, params, limit)]


# --- assignment -------------------------------------------------------------

def assign_alert(alert_id, username):
    """Soft-claim an alert. Returns the previous owner ('' if none) or None
    when the alert doesn't exist. Takeovers are allowed by design — a dead
    browser tab must never strand an alert."""
    backend = get_backend()
    with _db() as conn:
        row = backend.get_assigned_to(conn, alert_id)
        if row is None:
            return None
        backend.set_assigned_to(conn, alert_id, username, _now())
    return row["assigned_to"] or ""


def unassign_alert(alert_id):
    with _db() as conn:
        return get_backend().clear_assigned_to(conn, alert_id)


def bulk_reassign(ids, username, scopes=None):
    """Reassign every visible id in one UPDATE; out-of-scope ids are silently
    dropped (same visibility check as bulk-feedback: get_alert per id)."""
    backend = get_backend()
    scope_sql, scope_params = _scope_clause(scopes)
    with _db() as conn:
        visible = [i for i in ids if backend.get_alert(conn, i, scope_sql, scope_params)]
        if visible:
            backend.bulk_assign(conn, visible, username, _now())
    return visible


_CASE_DIMENSION_COLUMNS = {"user": "src_user", "ip": "src_ip", "target": "target"}


def _case_member_ids(dimension, value, window_hours):
    """Every current member id, unscoped — callers that must respect
    visibility scopes (assign_case, close_case) filter afterward via
    bulk_reassign/bulk_apply_feedback, the same way bulk actions elsewhere do."""
    column = _CASE_DIMENSION_COLUMNS.get(dimension)
    if column is None:
        return []
    cutoff = (dt.datetime.now() - dt.timedelta(hours=window_hours)).isoformat(timespec="seconds")
    with _db() as conn:
        return [r["id"] for r in get_backend().alerts_in_window(conn, column, value, cutoff)]


# --- case entity (status/assignee/notes; membership stays virtual/query-time) -

def get_or_create_case(dimension, value):
    """Lazily create the case row on first interaction or view, so notes,
    assignee, and status always have somewhere to persist. Case membership
    itself is never stored here — it's still computed live from alerts, same
    as before; this row only holds the case's own collaborative state."""
    backend = get_backend()
    with _db() as conn:
        backend.upsert_case(conn, dimension, value, _now())
        row = backend.get_case(conn, dimension, value)
    return dict(row) if row else None


def assign_case(dimension, value, username, window_hours, scopes=None):
    """Case-level claim: assign the case itself and every current, visible
    member alert in one UPDATE. Scoped the same way bulk_reassign is — a
    scoped user claims only the members they can see, never the whole
    bucket. A point-in-time claim, not a guarantee about alerts that arrive
    into this bucket later — matches per-alert claim semantics."""
    get_or_create_case(dimension, value)
    ids = _case_member_ids(dimension, value, window_hours)
    reassigned = bulk_reassign(ids, username, scopes=scopes)
    with _db() as conn:
        get_backend().set_case_assigned(conn, dimension, value, username)
    return reassigned


def update_case_notes(dimension, value, notes):
    get_or_create_case(dimension, value)
    with _db() as conn:
        return get_backend().set_case_notes(conn, dimension, value, notes)


def close_case(dimension, value, verdict, actor, window_hours, scopes=None):
    """Close the case and apply verdict to every current, visible member — a
    snapshot decision. An alert that lands in this (dimension, value) bucket
    afterward keeps its own scorer-assigned verdict; it never silently
    inherits a closed case's decision (see get_case_alerts / the "reopen"
    banner logic in the case handler for the staleness this implies)."""
    get_or_create_case(dimension, value)
    ids = _case_member_ids(dimension, value, window_hours)
    decided = bulk_apply_feedback(ids, verdict, actor=actor, scopes=scopes)
    with _db() as conn:
        get_backend().close_case_row(conn, dimension, value, _now())
    return decided


def reopen_case(dimension, value, actor=None):
    with _db() as conn:
        get_backend().reopen_case_row(conn, dimension, value)
    log_event(0, "case_reopened", actor=actor, old_value=f"{dimension}:{value}")


def list_my_queue(username, scopes=None):
    """The user's open claimed alerts: assigned to them, no verdict yet, not
    snoozed, oldest first — the personal work queue behind /me."""
    scope_sql, scope_params = _scope_clause(scopes)
    with _db() as conn:
        rows = get_backend().list_my_queue(conn, username, _now(), scope_sql, scope_params)
        return [dict(r) for r in rows]


def count_my_open(username):
    with _db() as conn:
        return get_backend().count_my_open(conn, username, _now())


# --- visibility scopes ------------------------------------------------------

def list_scopes(username):
    with _db() as conn:
        rows = get_backend().list_scopes(conn, username)
    return [dict(r) for r in rows]


def add_scope(username, dimension, pattern):
    if dimension not in _SCOPE_COLUMNS:
        raise ValueError(f"unknown scope dimension {dimension!r}")
    with _db() as conn:
        get_backend().add_scope(conn, username, dimension, pattern)


def delete_scope(scope_id):
    with _db() as conn:
        return get_backend().delete_scope(conn, scope_id)


# --- saved filters ------------------------------------------------------------

def list_saved_filters(owner_username):
    """A user's own saved dashboard views — never another user's, no
    capability beyond being logged in (same visibility model as /account)."""
    with _db() as conn:
        rows = get_backend().list_saved_filters(conn, owner_username)
        return [dict(r) for r in rows]


def save_filter(owner_username, name, querystring):
    with _db() as conn:
        get_backend().upsert_saved_filter(conn, owner_username, name, querystring, _now())


def delete_saved_filter(filter_id, owner_username):
    with _db() as conn:
        return get_backend().delete_saved_filter(conn, filter_id, owner_username)


# --- analyst stats ----------------------------------------------------------

def list_analyst_stats():
    """Decisions, overturns, and current trust weight per analyst — for the
    admin section on /users and each analyst's own number on /me."""
    with _db() as conn:
        rows = get_backend().list_analyst_stats(conn)
        return [
            {**dict(r), "weight": _analyst_weight(conn, r["username"])}
            for r in rows
        ]


def get_analyst_stat(username):
    if not username:
        return None
    with _db() as conn:
        row = get_backend().get_analyst_stat_row(conn, username)
        if row is None:
            return None
        return {**dict(row), "weight": _analyst_weight(conn, username)}


def verdict_counts():
    """Counts for the chips — excludes alerts currently snoozed out of the queue."""
    with _db() as conn:
        rows = get_backend().verdict_counts(conn, _now())
    counts = {"ESCALATE": 0, "REVIEW": 0, "JUNK": 0}
    for r in rows:
        counts[r["verdict"]] = r["n"]
    return counts


# --- snooze -----------------------------------------------------------------

def snoozed_count():
    with _db() as conn:
        row = get_backend().snoozed_count(conn, _now())
    return row["n"]


def snooze_alert(alert_id, until_iso, reason=None):
    with _db() as conn:
        ok = get_backend().snooze_alert(conn, alert_id, until_iso, reason)
    if ok:
        log_event(alert_id, "snoozed", new_value=f"{until_iso} — {reason}" if reason else until_iso)
    return ok


def bulk_snooze(ids, hours, reason=None, scopes=None):
    """Snooze every visible id in one UPDATE; out-of-scope ids are silently
    dropped (same visibility check as bulk-feedback: get_alert per id)."""
    backend = get_backend()
    until = (dt.datetime.now() + dt.timedelta(hours=hours)).isoformat(timespec="seconds")
    scope_sql, scope_params = _scope_clause(scopes)
    with _db() as conn:
        visible = [i for i in ids if backend.get_alert(conn, i, scope_sql, scope_params)]
        if visible:
            backend.bulk_snooze(conn, visible, until, reason)
    return visible


def unsnooze_alert(alert_id):
    with _db() as conn:
        ok = get_backend().unsnooze_alert(conn, alert_id)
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
        row = get_backend().count_recent_duplicates(conn, rule_id, src_ip, cutoff)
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
        rows = get_backend().recent_distinct_source_ips(conn, src_user, cutoff)
    return {r["src_ip"] for r in rows}


def recent_source_ip_events(src_user, window_hours):
    """
    (src_ip, received_at) pairs for this user within window_hours, oldest
    first — feeds the refined impossible-travel min-time-gap signal.
    """
    if not src_user:
        return []
    cutoff = (
        dt.datetime.now() - dt.timedelta(hours=window_hours)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        rows = get_backend().recent_source_ip_events(conn, src_user, cutoff)
    return [(r["src_ip"], r["received_at"]) for r in rows]


def user_source_history(src_user, src_ip):
    """
    How many prior alerts mention this user, and has this user + source IP
    combination been seen before? Used by the "unfamiliar source" signal.
    """
    if not src_user:
        return {"total": 0, "seen_this_ip": False}
    with _db() as conn:
        total, seen_this_ip = get_backend().user_source_history(conn, src_user, src_ip)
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
    row = get_backend().get_analyst_record(conn, username)
    if row is None or row["decisions"] < config.ANALYST_TRUST_MIN_DECISIONS:
        return 1.0
    if not row["overturned"]:
        return 1.0
    reliability = _wilson_lower_bound(
        row["decisions"] - row["overturned"], row["decisions"], config.ANALYST_TRUST_Z
    )
    return min(1.0, max(config.ANALYST_TRUST_FLOOR, reliability))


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
    backend = get_backend()
    with contextlib.closing(connect()) as conn:
        backend.begin_write_transaction(conn)
        try:
            row = backend.get_alert_for_feedback(conn, alert_id)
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
                backend.bump_analyst_decisions(conn, actor)
            if (previous is not None and previous != analyst_verdict
                    and previous_user and previous_user != actor):
                backend.bump_analyst_overturned(conn, previous_user)
                overturned_user = previous_user

            new_weight = _analyst_weight(conn, actor)

            assign_to = assigned_at = None
            if config.AUTO_ASSIGN_ON_VERDICT and actor and not row["assigned_to"]:
                assign_to, assigned_at = actor, _now()
            backend.apply_feedback_verdict(conn, alert_id, analyst_verdict, _now(), actor,
                                           new_weight, assign_to, assigned_at)

            if rule_id:
                backend.ensure_rule_stats_row(conn, rule_id)
                backend.adjust_rule_stats(conn, rule_id, previous, analyst_verdict,
                                          prev_weight, new_weight)

                if target:
                    backend.ensure_rule_target_stats_row(conn, rule_id, target)
                    backend.adjust_rule_target_stats(conn, rule_id, target, previous,
                                                     analyst_verdict, prev_weight, new_weight)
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


def bulk_apply_feedback(ids, verdict, actor=None, scopes=None):
    """Apply verdict to every visible id; returns the ids actually decided.
    Shared by bulk-feedback and case-close so both filter-then-decide the
    same way instead of duplicating the loop."""
    decided = []
    for i in ids:
        if get_alert(i, scopes=scopes) is not None and record_feedback(i, verdict, actor=actor):
            decided.append(i)
    return decided


def get_rule_stats(rule_id):
    if not rule_id:
        return None
    with _db() as conn:
        row = get_backend().get_rule_stats(conn, rule_id)
    return dict(row) if row else None


def get_rule_target_stats(rule_id, target):
    """Per-asset track record for this rule — feeds per-asset noisy-rule tuning."""
    if not rule_id or not target:
        return None
    with _db() as conn:
        row = get_backend().get_rule_target_stats(conn, rule_id, target)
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
        row = get_backend().rule_activity_stats(conn, rule_id, cutoff)
    if row["total"] == 0:
        return None
    return {"total": row["total"], "first_seen": row["first_seen"], "recent": row["recent"]}


# --- case correlation ------------------------------------------------------

_VERDICT_RANK = {"ESCALATE": 0, "REVIEW": 1, "JUNK": 2}
_RANK_VERDICT = {v: k for k, v in _VERDICT_RANK.items()}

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
    cases = []
    backend = get_backend()
    with _db() as conn:
        for dimension, column in _CASE_DIMENSIONS:
            rows = backend.case_groups(conn, column, cutoff, min_alerts, scope_sql, scope_params)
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
    with _db() as conn:
        rows = get_backend().list_case_alerts(conn, column, value, cutoff, scope_sql, scope_params)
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
        rows = get_backend().daily_verdict_counts(conn, cutoff)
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
        rows = get_backend().noisiest_rules(conn, limit)
    return [dict(r) for r in rows]


def feedback_trend(days=30):
    """
    Per-day analyst decisions and how many were false alarms, oldest first.
    Only days with at least one decision appear.
    """
    cutoff = (dt.date.today() - dt.timedelta(days=days - 1)).isoformat()
    with _db() as conn:
        rows = get_backend().feedback_trend(conn, cutoff)
    return [dict(r) for r in rows]


def metrics_summary():
    """All-time headline numbers for the metrics page."""
    with _db() as conn:
        row = get_backend().metrics_summary(conn)
    out = {k: (row[k] or 0) for k in row.keys()}
    out["fp_rate"] = (out["fp"] / out["decided"]) if out["decided"] else None
    return out


def top_attack_techniques(days=30, limit=10):
    """Most-seen MITRE ATT&CK techniques over the last `days` days."""
    cutoff = (dt.date.today() - dt.timedelta(days=days - 1)).isoformat()
    counts = {}
    names = {}
    with _db() as conn:
        rows = get_backend().attack_json_since(conn, cutoff)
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
    cutoff = None
    if max_age_hours is not None:
        cutoff = (dt.datetime.now() - dt.timedelta(hours=max_age_hours)).isoformat(timespec="seconds")
    with _db() as conn:
        row = get_backend().cache_get(conn, key, cutoff)
    return json.loads(row["value_json"]) if row else None


def update_alert_score(alert_id, score, verdict, receipt):
    """Update score/verdict/receipt after background enrichment re-scores the alert."""
    with _db() as conn:
        get_backend().update_alert_score(conn, alert_id, score, verdict, json.dumps(receipt))


# --- durable enrichment queue ---------------------------------------------
# Ingest enqueues a row here instead of spawning a fire-and-forget thread, so a
# crash mid-enrichment leaves the row for the next startup to retry rather than
# silently losing the rescore. A single background worker drains it.

def enqueue_enrichment(alert_id, initial_verdict):
    """Queue an alert for background enrichment, due immediately. Re-enqueuing
    the same alert resets its attempt count (idempotent by alert_id)."""
    with _db() as conn:
        get_backend().enqueue_enrichment(conn, alert_id, initial_verdict, _now())


def claim_due_enrichments(limit, now=None):
    """Pending rows whose next_attempt_at has arrived, oldest first."""
    now = now or _now()
    with _db() as conn:
        return [dict(r) for r in get_backend().claim_due_enrichments(conn, limit, now)]


def delete_pending_enrichment(alert_id):
    with _db() as conn:
        get_backend().delete_pending_enrichment(conn, alert_id)


def reschedule_enrichment(alert_id, next_attempt_at):
    """Bump the attempt count and defer the next try (failure backoff)."""
    with _db() as conn:
        get_backend().reschedule_enrichment(conn, alert_id, next_attempt_at)


def count_pending_enrichments():
    with _db() as conn:
        return get_backend().count_pending_enrichments(conn)


def cache_set(key, value):
    with _db() as conn:
        get_backend().cache_set(conn, key, json.dumps(value), _now())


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
        return get_backend().count_users(conn) > 0


def create_user(username, password, role="analyst"):
    with _db() as conn:
        get_backend().insert_user(conn, username, _hash_password(password), "", role, _now())


def verify_user(username, password):
    """Check credentials. Returns the user dict, or None for a bad password
    or a deactivated account (same answer on purpose — no enumeration oracle).
    A legacy or differently-costed hash is upgraded in place on success."""
    with _db() as conn:
        row = get_backend().get_user_auth_row(conn, username)
    if row is None:
        return None
    ok, needs_rehash = _verify_password(password, row["password_hash"], row["salt"])
    if not ok or not row["is_active"]:
        return None
    if needs_rehash:
        with _db() as conn:
            get_backend().update_password_hash(conn, username, _hash_password(password))
    return {"id": row["id"], "username": row["username"], "role": row["role"]}


def is_user_locked(username):
    """Return the locked_until timestamp if the account is currently locked, else None."""
    with _db() as conn:
        row = get_backend().get_locked_until(conn, username)
    if row and row["locked_until"] and row["locked_until"] > _now():
        return row["locked_until"]
    return None


def record_user_login_failure(username):
    """Bump the account's failure counter; at the lockout threshold and beyond,
    set locked_until with exponential backoff (60s doubling, capped). Returns
    the new locked_until, or None. No-op for unknown usernames."""
    backend = get_backend()
    with _db() as conn:
        row = backend.get_failed_count(conn, username)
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
        backend.set_login_failure(conn, username, failed, locked_until)
    return locked_until


def clear_user_login_failures(username):
    """Reset the failure counter and lockout — on success and on admin reset."""
    with _db() as conn:
        get_backend().clear_login_failures(conn, username)


def create_session(username):
    token = _secrets.token_urlsafe(32)
    csrf_token = _secrets.token_urlsafe(32)
    now = _now()
    expires_at = (
        dt.datetime.now() + dt.timedelta(hours=config.SESSION_MAX_HOURS)
    ).isoformat(timespec="seconds")
    with _db() as conn:
        get_backend().insert_session(conn, _hash_token(token), username, csrf_token, expires_at, now)
    return {"token": token, "csrf_token": csrf_token}


def get_session(token):
    if not token:
        return None
    now = _now()
    thash = _hash_token(token)
    backend = get_backend()
    with _db() as conn:
        row = backend.get_session_row(conn, thash, now)
        if row is None:
            return None
        if config.SESSION_IDLE_HOURS > 0:
            idle_cutoff = (
                dt.datetime.now() - dt.timedelta(hours=config.SESSION_IDLE_HOURS)
            ).isoformat(timespec="seconds")
            if (row["last_seen"] or "") < idle_cutoff:
                backend.delete_session_by_hash(conn, thash)
                return None
        if (row["last_seen"] or "") < now:  # refresh at most once per second
            backend.touch_session(conn, thash, now)
    return {"username": row["username"], "csrf_token": row["csrf_token"], "role": row["role"]}


def delete_session(token):
    if not token:
        return
    with _db() as conn:
        get_backend().delete_session_by_hash(conn, _hash_token(token))


def list_users():
    with _db() as conn:
        rows = get_backend().list_users(conn)
    return [dict(r) for r in rows]


def get_user(username):
    with _db() as conn:
        row = get_backend().get_user_row(conn, username)
    return dict(row) if row else None


def count_admins():
    """Active admins only — deactivated accounts can't stop a demotion."""
    with _db() as conn:
        return get_backend().count_admins(conn)


def set_user_active(username, active):
    """Deactivate (lock out) or reactivate an account. Deactivation ends all
    of the user's sessions; reactivation clears any login lockout."""
    backend = get_backend()
    with _db() as conn:
        ok = backend.set_user_active_flag(conn, username, active)
        if active:
            backend.clear_login_failures(conn, username)
        else:
            backend.delete_sessions_for_user(conn, username)
        return ok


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
        return get_backend().update_user_role(conn, username, role)


def update_user_password(username, new_password):
    with _db() as conn:
        return get_backend().update_password_hash(conn, username, _hash_password(new_password))


def update_user_email(username, email):
    with _db() as conn:
        return get_backend().update_user_email(conn, username, email or None)


def set_user_caps(username, extra_caps=None, denied_caps=None):
    """Set the per-user capability overrides (lists, stored as JSON; None clears)."""
    with _db() as conn:
        return get_backend().set_user_caps(
            conn, username,
            json.dumps(extra_caps) if extra_caps else None,
            json.dumps(denied_caps) if denied_caps else None,
        )


def delete_user(username):
    """Remove a user and every session they hold."""
    backend = get_backend()
    with _db() as conn:
        ok = backend.delete_user(conn, username)
        backend.delete_sessions_for_user(conn, username)
        return ok


def delete_sessions_for(username):
    """Log a user out everywhere — used after password/role changes."""
    with _db() as conn:
        get_backend().delete_sessions_for_user(conn, username)


# --- digest email -------------------------------------------------------------

def digest_due(interval_hours):
    """True if enough time has passed since the last digest — or none has
    ever been sent, so a fresh install sends on its first poll rather than
    waiting a full interval."""
    with _db() as conn:
        row = get_backend().get_digest_state(conn)
    last_sent_at = row["last_sent_at"] if row else None
    if not last_sent_at:
        return True
    try:
        last = dt.datetime.fromisoformat(last_sent_at)
    except ValueError:
        return True
    return dt.datetime.now() >= last + dt.timedelta(hours=interval_hours)


def mark_digest_sent():
    with _db() as conn:
        get_backend().set_digest_last_sent(conn, _now())


def digest_last_sent_at():
    with _db() as conn:
        row = get_backend().get_digest_state(conn)
    return row["last_sent_at"] if row else None


def list_notification_recipients():
    """Active users with an email address set — who the digest goes to."""
    with _db() as conn:
        rows = get_backend().list_notification_recipients(conn)
    return [dict(r) for r in rows]
