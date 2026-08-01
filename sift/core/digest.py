"""
Digest email — a periodic roundup of new ESCALATE/REVIEW alerts, mailed to
every active user with an email address set on /account. Distinct from
notify.py's per-event channels (chat/TheHive/ServiceNow fire once per
ESCALATE); this is a batched summary on a timer, off by default
(config.DIGEST_ENABLED).

Runs as a background worker with the same drain-on-a-timer shape as
sift.core.enrichment: run_cycle() does one pass (check due, send, mark
sent); run_worker()/start_worker() loop it on a stop_event.
"""

import datetime as dt
import smtplib
import threading
from email.message import EmailMessage

import config
from ..storage import db
from ..log import get_logger

log = get_logger("digest")

_DIGEST_VERDICTS = ("ESCALATE", "REVIEW")
# Recent-first alerts fetched per recipient before filtering to "since the
# last send" — generous enough to cover a busy day without a second query.
_FETCH_LIMIT = 1000


def build_digest_for_recipient(username, since):
    """New ESCALATE/REVIEW alerts since `since`, scoped the same way this
    user's dashboard already is (list_scopes). Reuses list_alerts and
    filters client-side rather than adding a new since-cutoff query."""
    scopes = db.list_scopes(username)
    alerts = db.list_alerts(limit=_FETCH_LIMIT, scopes=scopes)
    return [a for a in alerts if a["verdict"] in _DIGEST_VERDICTS and a["received_at"] >= since]


def render_digest_text(alerts):
    if not alerts:
        return "No new ESCALATE or REVIEW alerts since the last digest."
    lines = [f"{len(alerts)} new alert(s) since the last digest:", ""]
    for a in alerts:
        lines.append(
            f"[{a['verdict']}] #{a['id']}  score {a['score']}  "
            f"{a.get('rule_desc') or a.get('rule_id') or 'alert'}"
        )
        lines.append(
            f"    target: {a.get('target') or '-'}   source: {a.get('src_ip') or '-'}"
            f"   received: {a['received_at']}"
        )
    lines.append("")
    lines.append(f"Open sift: http://{config.HOST}:{config.PORT}/")
    return "\n".join(lines)


def send_digest_email(to, subject, body):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config.SMTP_FROM
    msg["To"] = to
    msg.set_content(body)
    if config.SMTP_USE_TLS:
        with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as server:
            server.starttls()
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(msg)
    else:
        with smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=10) as server:
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASSWORD)
            server.send_message(msg)


def run_cycle():
    """One digest pass: skip if unconfigured or not due yet; otherwise build
    and send one email per recipient, then mark the digest sent regardless
    of how many recipients there were, so an unconfigured mailbox list
    doesn't retrigger the check every poll."""
    if not config.SMTP_HOST:
        return
    if not db.digest_due(config.DIGEST_INTERVAL_HOURS):
        return
    since = db.digest_last_sent_at()
    if not since:
        since = (dt.datetime.now() - dt.timedelta(hours=config.DIGEST_INTERVAL_HOURS)).isoformat(timespec="seconds")
    for r in db.list_notification_recipients():
        alerts = build_digest_for_recipient(r["username"], since)
        body = render_digest_text(alerts)
        try:
            send_digest_email(r["email"], f"sift digest — {len(alerts)} new alert(s)", body)
        except Exception as exc:
            log.warning("digest to %s failed: %r", r["email"], exc)
    db.mark_digest_sent()


def run_worker(stop_event, poll_interval=60.0):
    """Check every poll_interval whether a digest is due until stop_event is
    set. Coarser than enrichment's 1s poll — digest timing is hours-scale,
    not latency-sensitive. Any unexpected error is logged and the loop
    continues."""
    while not stop_event.is_set():
        try:
            run_cycle()
        except Exception as exc:
            log.error("digest cycle failed: %r", exc)
        stop_event.wait(poll_interval)


def start_worker(poll_interval=60.0):
    """Spawn the background worker thread. Returns (thread, stop_event); call
    stop_event.set() to stop it."""
    stop_event = threading.Event()
    thread = threading.Thread(
        target=run_worker, args=(stop_event, poll_interval),
        daemon=True, name="digest-worker",
    )
    thread.start()
    return thread, stop_event
