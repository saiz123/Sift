"""GET route handlers: triage queue, alert detail, cases, /me."""

import urllib.parse

import config
from ..core.checks import _wilson_lower_bound
from ..storage import db
from ..ui import views
from ._utils import _parse_filter, _filter_qs, _neighbor_ids, _resolve_assigned


PAGE_SIZE = 50


def _active_users():
    return [u for u in db.list_users() if u["is_active"]]


def handle_dashboard(h, parsed, sess):
    params = urllib.parse.parse_qs(parsed.query)
    verdict, q, snoozed, age_hours, assigned = _parse_filter(params)
    try:
        page_n = max(1, int(params.get("page", ["1"])[0]))
    except ValueError:
        page_n = 1
    # Fetch one extra row to learn whether an older page exists.
    alerts = db.list_alerts(
        verdict_filter=verdict, q=q, snoozed=snoozed, min_age_hours=age_hours,
        limit=PAGE_SIZE + 1, offset=(page_n - 1) * PAGE_SIZE,
        scopes=sess["scopes"], assigned=_resolve_assigned(assigned, sess),
    )
    has_next = len(alerts) > PAGE_SIZE
    alerts = alerts[:PAGE_SIZE]
    can_bulk_assign = {"bulk", "assign"} <= sess["caps"]
    can_bulk_snooze = {"bulk", "snooze"} <= sess["caps"]
    h._send(200, views.render_dashboard(
        alerts, db.verdict_counts(), verdict, q,
        snoozed=snoozed, age=age_hours, snoozed_n=db.snoozed_count(),
        username=sess["username"], csrf_token=sess["csrf_token"],
        is_admin=(sess["role"] == "admin"),
        page_n=page_n, has_next=has_next,
        assigned=assigned,
        my_open_n=db.count_my_open(sess["username"]) if sess["username"] else 0,
        saved_filters=db.list_saved_filters(sess["username"]) if sess["username"] else [],
        active_users=_active_users() if can_bulk_assign else None,
        can_bulk_assign=can_bulk_assign, can_bulk_snooze=can_bulk_snooze,
    ))


def handle_me(h, parsed, sess):
    if not sess["username"]:
        return h._redirect("/")
    alerts = db.list_my_queue(sess["username"], scopes=sess["scopes"])
    stat = db.get_analyst_stat(sess["username"])
    h._send(200, views.render_me(
        alerts, username=sess["username"], csrf_token=sess["csrf_token"],
        is_admin=(sess["role"] == "admin"), analyst_stat=stat,
    ))


def handle_alert_detail(h, parsed, alert_id, sess):
    alert = db.get_alert(alert_id, scopes=sess["scopes"])
    if not alert:
        return h._send(404, views.page("Not found", "<p>No such alert.</p>"))
    params = urllib.parse.parse_qs(parsed.query)
    verdict, q, snoozed, age_hours, assigned = _parse_filter(params)
    filter_qs = _filter_qs(verdict, q, snoozed, age_hours, assigned)
    prev_id, next_id = _neighbor_ids(alert_id, verdict, q, snoozed, age_hours,
                                     scopes=sess["scopes"],
                                     assigned=_resolve_assigned(assigned, sess))
    can_assign = "assign" in sess["caps"]
    h._send(200, views.render_detail(
        alert, filter_qs=filter_qs, prev_id=prev_id, next_id=next_id,
        username=sess["username"], csrf_token=sess["csrf_token"],
        events=db.get_alert_events(alert_id),
        can_assign=can_assign,
        active_users=_active_users() if can_assign else None,
    ))


def handle_cases(h, sess):
    cases = db.list_cases(config.CASE_WINDOW_HOURS, config.CASE_MIN_ALERTS,
                          scopes=sess["scopes"])
    h._send(200, views.render_cases(
        cases, username=sess["username"], is_admin=(sess["role"] == "admin"),
    ))


def handle_metrics(h, sess):
    noisy = db.noisiest_rules(limit=10)
    for r in noisy:
        confidence = _wilson_lower_bound(r["fp"], r["total"], config.NOISY_RULE_CONFIDENCE_Z)
        r["penalty"] = round(config.WEIGHTS["noisy_rule_max_penalty"] * confidence)
        # Trust-weighted tallies are REAL; show them as whole decisions.
        r["total"] = round(r["total"], 1)
        r["fp"] = round(r["fp"], 1)
    h._send(200, views.render_metrics(
        db.metrics_summary(),
        db.daily_verdict_counts(days=14),
        noisy,
        db.feedback_trend(days=30),
        db.top_attack_techniques(days=30, limit=10),
        username=sess["username"], is_admin=(sess["role"] == "admin"),
    ))


def handle_api_counts(h, sess):
    """Backs the sidebar's async badge counts — same aggregates the dashboard
    chips already show, just as JSON so every page (not only '/') can render
    them without threading counts through every render_* call."""
    counts = db.verdict_counts()
    h._send_json(200, {
        "escalate": counts["ESCALATE"], "review": counts["REVIEW"], "junk": counts["JUNK"],
        "snoozed": db.snoozed_count(),
        "mine": db.count_my_open(sess["username"]) if sess["username"] else 0,
    })


def handle_api_search(h, parsed, sess):
    """Backs the command palette's alert search. Scoped exactly like the
    queue — a read-only user only ever sees ids they could already reach."""
    params = urllib.parse.parse_qs(parsed.query)
    q = (params.get("q", [""])[0] or "").strip()
    if not q:
        return h._send_json(200, {"results": []})
    alerts = db.list_alerts(q=q, scopes=sess["scopes"], limit=8)
    h._send_json(200, {"results": [
        {
            "id": a["id"], "time": a["received_at"], "source": a.get("source") or "",
            "rule_id": a["rule_id"] or "", "rule_desc": a["rule_desc"] or "",
            "target": a["target"] or "", "src_ip": a["src_ip"] or "",
            "score": a["score"], "verdict": a["verdict"],
        }
        for a in alerts
    ]})


def handle_case(h, dimension, value, sess):
    alerts = db.list_case_alerts(dimension, value, config.CASE_WINDOW_HOURS,
                                 scopes=sess["scopes"])
    if not alerts:
        return h._send(404, views.page("Not found", "<p>No such case.</p>"))
    case = db.get_or_create_case(dimension, value)
    can_assign = "assign" in sess["caps"]
    can_bulk_assign = {"bulk", "assign"} <= sess["caps"]
    can_bulk_snooze = {"bulk", "snooze"} <= sess["caps"]
    active_users = _active_users() if (can_assign or can_bulk_assign) else None
    h._send(200, views.render_case(
        dimension, value, alerts,
        username=sess["username"], csrf_token=sess["csrf_token"],
        is_admin=(sess["role"] == "admin"),
        can_assign=can_assign,
        can_close=("triage" in sess["caps"]),
        case=case,
        active_users=active_users,
        can_bulk_assign=can_bulk_assign, can_bulk_snooze=can_bulk_snooze,
    ))
