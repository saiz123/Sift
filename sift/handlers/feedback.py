"""POST action handlers: login, logout, feedback, snooze, claim, bulk-feedback."""

import datetime as dt
import urllib.parse

import config
from ..storage import db
from ..ui import views
from .. import ratelimit
from ._utils import _parse_filter, _filter_qs, _neighbor_ids, _resolve_assigned


def _cookie_attrs(token, max_age):
    base = f"sift_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    if config.SIFT_COOKIE_SECURE:
        base += "; Secure"
    return base


_GENERIC_LOGIN_ERROR = "Invalid username or password."


def handle_login(h):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})

    client_ip = h.client_address[0]
    if not ratelimit.check_login(client_ip):
        db.log_event(0, "login_rate_limited", actor=client_ip)
        return h._send(429, views.render_login(error="Too many failed attempts. Please wait before trying again."))

    form = urllib.parse.parse_qs(body.decode("utf-8"))
    username = form.get("username", [""])[0].strip()
    password = form.get("password", [""])[0]

    # Per-account lockout — same generic error as a bad password, so the
    # response never reveals whether the account exists or is locked.
    if db.is_user_locked(username):
        db.log_event(0, "login_locked_out", actor=client_ip, new_value=username)
        return h._send(200, views.render_login(error=_GENERIC_LOGIN_ERROR))

    user = db.verify_user(username, password)
    if user is None:
        ratelimit.record_login_failure(client_ip)
        locked_until = db.record_user_login_failure(username)
        if locked_until:
            db.log_event(0, "account_locked", actor=client_ip,
                         new_value=f"{username} until {locked_until}")
        db.log_event(0, "login_failed", actor=client_ip, new_value=username)
        return h._send(200, views.render_login(error=_GENERIC_LOGIN_ERROR))

    db.clear_user_login_failures(username)
    db.log_event(0, "login_success", actor=username)
    sess = db.create_session(user["username"])
    max_age = config.SESSION_MAX_HOURS * 3600
    h.send_response(303)
    h.send_header("Location", "/")
    h.send_header("Set-Cookie", _cookie_attrs(sess["token"], max_age))
    h.end_headers()


def handle_logout(h):
    from ..routes import _parse_session_cookie
    token = _parse_session_cookie(h.headers)
    db.delete_session(token)
    h.send_response(303)
    h.send_header("Location", "/login")
    h.send_header("Set-Cookie", _cookie_attrs("", 0))
    h.end_headers()


def handle_feedback(h, alert_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("triage")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    verdict = form.get("verdict", [""])[0]
    if verdict not in ("true_positive", "false_positive"):
        return h._send_json(400, {"error": "verdict must be true_positive or false_positive"})
    # The scoped fetch is the learning-loop integrity gate: an out-of-scope
    # alert id answers 404 before any rule stat can move.
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    if not db.record_feedback(alert_id, verdict, actor=sess["username"]):
        return h._send_json(404, {"error": "no such alert"})
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    fverdict, fq, fsnoozed, fage, fassigned = _parse_filter(urllib.parse.parse_qs(from_qs))
    _, next_id = _neighbor_ids(alert_id, fverdict, fq, fsnoozed, fage,
                               scopes=sess["scopes"], assigned=_resolve_assigned(fassigned, sess))
    if next_id:
        return h._redirect(f"/alert/{next_id}{suffix}")
    h._redirect(f"/{suffix}")


def handle_snooze(h, alert_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("snooze")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    try:
        hours = float(form.get("hours", [""])[0])
    except ValueError:
        return h._send_json(400, {"error": "hours must be a number"})
    if hours <= 0:
        return h._send_json(400, {"error": "hours must be positive"})
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    until = (dt.datetime.now() + dt.timedelta(hours=hours)).isoformat(timespec="seconds")
    reason = form.get("reason", [""])[0].strip() or None
    if not db.snooze_alert(alert_id, until, reason):
        return h._send_json(404, {"error": "no such alert"})
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    h._redirect(f"/alert/{alert_id}{suffix}")


def handle_unsnooze(h, alert_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("snooze")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    if not db.unsnooze_alert(alert_id):
        return h._send_json(404, {"error": "no such alert"})
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    h._redirect(f"/alert/{alert_id}{suffix}")


def handle_claim(h, alert_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if not sess["username"]:
        return h._send_json(400, {"error": "no account in dev no-auth mode"})
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    previous = db.assign_alert(alert_id, sess["username"])
    if previous is None:
        return h._send_json(404, {"error": "no such alert"})
    if previous and previous != sess["username"]:
        # Soft takeover: allowed, but the audit trail names both owners.
        db.log_event(alert_id, "reassigned", actor=sess["username"],
                     old_value=previous, new_value=sess["username"])
    else:
        db.log_event(alert_id, "claimed", actor=sess["username"])
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    h._redirect(f"/alert/{alert_id}{suffix}")


def handle_unclaim(h, alert_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    if not db.unassign_alert(alert_id):
        return h._send_json(404, {"error": "no such alert"})
    db.log_event(alert_id, "unclaimed", actor=sess["username"])
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    h._redirect(f"/alert/{alert_id}{suffix}")


def handle_alert_assign(h, alert_id):
    """Assign a single alert to any active user — unlike /claim, which only
    ever assigns to the acting analyst themselves."""
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    target = form.get("username", [""])[0].strip()
    target_user = db.get_user(target)
    if not target or target_user is None or not target_user["is_active"]:
        return h._send_json(400, {"error": "unknown or inactive username"})
    if db.get_alert(alert_id, scopes=sess["scopes"]) is None:
        return h._send_json(404, {"error": "no such alert"})
    previous = db.assign_alert(alert_id, target)
    if previous is None:
        return h._send_json(404, {"error": "no such alert"})
    db.log_event(alert_id, "reassigned", actor=sess["username"], old_value=previous, new_value=target)
    from_qs = form.get("from", [""])[0]
    suffix = f"?{from_qs}" if from_qs else ""
    h._redirect(f"/alert/{alert_id}{suffix}")


def handle_case_claim(h, dimension, value):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if not sess["username"]:
        return h._send_json(400, {"error": "no account in dev no-auth mode"})
    # A scoped user claims only the members they can see (assign_case filters
    # the same way bulk_reassign does).
    members = db.list_case_alerts(dimension, value, config.CASE_WINDOW_HOURS,
                                  scopes=sess["scopes"])
    if not members:
        return h._send_json(404, {"error": "no such case"})
    claimed = db.assign_case(dimension, value, sess["username"], config.CASE_WINDOW_HOURS,
                             scopes=sess["scopes"])
    db.log_event(0, "case_claimed", actor=sess["username"],
                 old_value=f"{dimension}:{value}",
                 new_value=",".join(str(i) for i in claimed))
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    h._redirect(f"/case/{case_path}")


def handle_case_assign(h, dimension, value):
    """Assign the case (and its current members) to any active user — unlike
    /claim, which only ever assigns to the acting analyst themselves."""
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    target = form.get("username", [""])[0].strip()
    target_user = db.get_user(target)
    if not target or target_user is None or not target_user["is_active"]:
        return h._send_json(400, {"error": "unknown or inactive username"})
    members = db.list_case_alerts(dimension, value, config.CASE_WINDOW_HOURS,
                                  scopes=sess["scopes"])
    if not members:
        return h._send_json(404, {"error": "no such case"})
    assigned = db.assign_case(dimension, value, target, config.CASE_WINDOW_HOURS,
                              scopes=sess["scopes"])
    db.log_event(0, "case_assigned", actor=sess["username"],
                 old_value=f"{dimension}:{value}",
                 new_value=f"{target}: " + ",".join(str(i) for i in assigned))
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    h._redirect(f"/case/{case_path}")


def handle_case_notes(h, dimension, value):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    notes = form.get("notes", [""])[0]
    db.update_case_notes(dimension, value, notes)
    db.log_event(0, "case_notes_updated", actor=sess["username"], old_value=f"{dimension}:{value}")
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    h._redirect(f"/case/{case_path}")


def handle_case_close(h, dimension, value):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if "triage" not in sess["caps"]:
        return h._send(403, views.page("Forbidden", "<p>Your account does not have permission for this action.</p>"))
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    verdict = form.get("analyst_verdict", [""])[0]
    if verdict not in ("true_positive", "false_positive"):
        return h._send_json(400, {"error": "analyst_verdict must be true_positive or false_positive"})
    db.close_case(dimension, value, verdict, sess["username"], config.CASE_WINDOW_HOURS,
                 scopes=sess["scopes"])
    db.log_event(0, "case_closed", actor=sess["username"],
                 old_value=f"{dimension}:{value}", new_value=verdict)
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    h._redirect(f"/case/{case_path}")


def handle_case_reopen(h, dimension, value):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("assign")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    db.reopen_case(dimension, value, actor=sess["username"])
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    h._redirect(f"/case/{case_path}")


def handle_bulk_feedback(h):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("bulk")
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    verdict = form.get("analyst_verdict", [""])[0]
    if verdict not in ("true_positive", "false_positive"):
        return h._send_json(400, {"error": "analyst_verdict must be true_positive or false_positive"})
    ids = [int(raw_id) for raw_id in form.get("ids", []) if raw_id.isdigit()]
    db.bulk_apply_feedback(ids, verdict, actor=sess["username"], scopes=sess["scopes"])
    _bulk_redirect(h, form)


def _bulk_redirect(h, form):
    """Back to the case page a bulk action was taken from (the hidden `case`
    field), or back to the dashboard with the current filter preserved."""
    case_path = form.get("case", [""])[0]
    if case_path:
        return h._redirect(f"/case/{case_path}")
    keep = [(k, form[k][0]) for k in ("verdict", "q", "snoozed", "age", "assigned") if form.get(k, [""])[0]]
    h._redirect("/?" + urllib.parse.urlencode(keep) if keep else "/")


def handle_bulk_assign(h):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("bulk")
    if sess is None:
        return
    if "assign" not in sess["caps"]:
        return h._send(403, views.page("Forbidden", "<p>Your account does not have permission for this action.</p>"))
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    target = form.get("username", [""])[0].strip()
    target_user = db.get_user(target)
    if not target or target_user is None or not target_user["is_active"]:
        return h._send_json(400, {"error": "unknown or inactive username"})
    ids = [int(raw_id) for raw_id in form.get("ids", []) if raw_id.isdigit()]
    reassigned = db.bulk_reassign(ids, target, scopes=sess["scopes"])
    if reassigned:
        db.log_event(0, "bulk_reassigned", actor=sess["username"],
                     new_value=f"{target}: " + ",".join(str(i) for i in reassigned))
    _bulk_redirect(h, form)


def handle_bulk_snooze(h):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_cap("bulk")
    if sess is None:
        return
    if "snooze" not in sess["caps"]:
        return h._send(403, views.page("Forbidden", "<p>Your account does not have permission for this action.</p>"))
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    try:
        hours = float(form.get("hours", [""])[0])
    except ValueError:
        return h._send_json(400, {"error": "hours must be a number"})
    if hours <= 0:
        return h._send_json(400, {"error": "hours must be positive"})
    reason = form.get("reason", [""])[0].strip() or None
    ids = [int(raw_id) for raw_id in form.get("ids", []) if raw_id.isdigit()]
    snoozed = db.bulk_snooze(ids, hours, reason=reason, scopes=sess["scopes"])
    if snoozed:
        db.log_event(0, "bulk_snoozed", actor=sess["username"],
                     new_value=(f"{hours}h" + (f" — {reason}" if reason else "") + ": "
                                + ",".join(str(i) for i in snoozed)))
    _bulk_redirect(h, form)
