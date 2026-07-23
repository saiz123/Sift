"""
Durable background enrichment.

On ingest, sift scores an alert with local context and returns immediately;
threat-intel enrichment (AbuseIPDB, VirusTotal, IP feeds) then runs in the
background and may re-score the alert higher. That used to be a fire-and-forget
daemon thread per request, so a crash between ingest and enrichment silently
lost the rescore.

Here it's a durable queue instead: ingest writes a ``pending_enrichments`` row,
and a single worker thread drains it — reconstructing each alert from its stored
source + raw payload, re-scoring, deleting the row on success, and backing off
on failure. Leftover rows from a previous run are picked up on the next startup,
so the rescore survives a crash. Still standard library only.
"""

import datetime as dt
import sys
import threading

from ..storage import db
from . import normalize
from . import scorer

# After this many failed attempts, drop the row rather than retry forever.
MAX_ATTEMPTS = 5
# Exponential backoff between attempts: 30s, 60s, 120s, 240s, ...
_BACKOFF_BASE_SECONDS = 30
_DEFAULT_BATCH = 100


def _backoff_next_attempt(attempts):
    delay = _BACKOFF_BASE_SECONDS * (2 ** attempts)
    return (dt.datetime.now() + dt.timedelta(seconds=delay)).isoformat(timespec="seconds")


def process_one(row):
    """Enrich and re-score a single queued alert. Returns True if the row was
    resolved (success, or nothing to do), False if it was rescheduled to retry."""
    alert_id = row["alert_id"]
    alert_row = db.get_alert(alert_id)
    if alert_row is None:
        # Alert deleted before enrichment ran — drop the orphaned queue row.
        db.delete_pending_enrichment(alert_id)
        return True
    try:
        alert = normalize.reconstruct_alert(alert_row.get("source"), alert_row.get("raw_json"))
        if alert is None:
            # Source unknown or raw no longer normalises — nothing to enrich.
            db.delete_pending_enrichment(alert_id)
            return True
        scorer.enrich_and_rescore(alert_id, alert, row["initial_verdict"])
        db.delete_pending_enrichment(alert_id)
        return True
    except Exception as exc:
        attempts = row["attempts"] + 1
        if attempts >= MAX_ATTEMPTS:
            print(f"  [enrichment] alert #{alert_id} failed {attempts}x, giving up: {exc!r}",
                  file=sys.stderr)
            db.delete_pending_enrichment(alert_id)
        else:
            print(f"  [enrichment] alert #{alert_id} attempt {attempts} failed, "
                  f"will retry: {exc!r}", file=sys.stderr)
            db.reschedule_enrichment(alert_id, _backoff_next_attempt(row["attempts"]))
        return False


def drain_pending(limit=_DEFAULT_BATCH):
    """Process every currently-due queue row once. Returns how many were tried.
    Used both by the worker loop and on startup to recover leftover rows."""
    processed = 0
    for row in db.claim_due_enrichments(limit):
        process_one(row)
        processed += 1
    return processed


def run_worker(stop_event, poll_interval=1.0):
    """Drain the queue until stop_event is set, sleeping poll_interval between
    passes. Any unexpected error is logged and the loop continues."""
    while not stop_event.is_set():
        try:
            drain_pending()
        except Exception as exc:
            print(f"  [enrichment] worker pass failed: {exc!r}", file=sys.stderr)
        stop_event.wait(poll_interval)


def start_worker(poll_interval=1.0):
    """Spawn the background worker thread. Returns (thread, stop_event); call
    stop_event.set() to stop it."""
    stop_event = threading.Event()
    thread = threading.Thread(
        target=run_worker, args=(stop_event, poll_interval),
        daemon=True, name="enrichment-worker",
    )
    thread.start()
    return thread, stop_event
