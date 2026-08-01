"""
Capture real screenshots for the README with headless Chrome.

Seeds a scratch database with the sample alerts (spread over two weeks, with
analyst decisions so the metrics page has something to say), serves sift on a
local port, and drives Chrome's --headless --screenshot mode over the four
pages the README shows.

    python docs/capture_screenshots.py

Writes docs/screenshots/{dashboard,alert-detail,cases,metrics}.png.
Requires Chrome; no Python dependencies.
"""

import datetime as dt
import glob
import json
import os
import random
import shutil
import sqlite3  # dev-only screenshot tool: talks to the SQLite file directly
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
OUT_DIR = os.path.join(ROOT, "docs", "screenshots")

CHROME_CANDIDATES = [
    os.environ.get("CHROME", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
]

PAGES = [
    ("/",             "dashboard.png",    "1360,900"),
    (None,            "alert-detail.png", "1360,1150"),   # /alert/<id> chosen after seeding
    ("/cases",        "cases.png",        "1360,700"),
    ("/metrics",      "metrics.png",      "1360,1500"),
]


def _find_chrome():
    for path in CHROME_CANDIDATES:
        if path and os.path.exists(path):
            return path
    sys.exit("error: Chrome not found — set the CHROME environment variable")


def _seed(db_path):
    """Sample alerts x4 passes, scattered over 14 days, with analyst calls."""
    import config as cfg
    cfg.DB_PATH = db_path
    from cli import _guess_endpoint
    from sift.storage import db
    from sift.core.scorer import score_alert
    from sift.handlers.webhooks import WEBHOOK_NORMALIZERS

    db.init_db()
    rng = random.Random(1861)
    samples = sorted(glob.glob(os.path.join(ROOT, "sample_alerts", "*.json")))

    for round_n in range(4):
        for fpath in samples:
            with open(fpath, encoding="utf-8") as fh:
                raw = json.load(fh)
            alert = WEBHOOK_NORMALIZERS[_guess_endpoint(raw)](raw)
            if alert is None:
                continue
            score, verdict, receipt = score_alert(alert)
            db.insert_alert(alert, score, verdict, receipt)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT id, rule_id, verdict FROM alerts ORDER BY id").fetchall()

    # Scatter arrival times over the last two weeks, denser near today.
    now = dt.datetime.now()
    for row in rows:
        days_ago = min(rng.expovariate(0.35), 13)
        received = now - dt.timedelta(days=days_ago, minutes=rng.randrange(600))
        conn.execute("UPDATE alerts SET received_at = ? WHERE id = ?",
                     (received.isoformat(timespec="seconds"), row["id"]))

    # Keep one correlated burst inside the case window so /cases has cases:
    # the alerts sharing the campaign IP / the dc01 target land within ~3h.
    cluster = [r[0] for r in conn.execute(
        "SELECT id FROM alerts WHERE src_ip = '45.146.165.37'"
        " OR target LIKE 'dc01%' ORDER BY id DESC LIMIT 6").fetchall()]
    for i, aid in enumerate(cluster):
        received = now - dt.timedelta(minutes=12 + i * 27)
        conn.execute("UPDATE alerts SET received_at = ? WHERE id = ?",
                     (received.isoformat(timespec="seconds"), aid))
    conn.commit()
    conn.close()

    # Analyst decisions: the 404-burst rule is confirmed noise over and over
    # (feeds the noisy-rules table); a couple of real threats are confirmed.
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    noisy = [r["id"] for r in conn.execute(
        "SELECT id FROM alerts WHERE rule_id = '5710'").fetchall()]
    threats = [r["id"] for r in conn.execute(
        "SELECT id FROM alerts WHERE verdict = 'ESCALATE' ORDER BY id LIMIT 3").fetchall()]
    junky = [r["id"] for r in conn.execute(
        "SELECT id FROM alerts WHERE verdict = 'JUNK' ORDER BY id LIMIT 4").fetchall()]
    conn.close()

    for aid in noisy + junky:
        db.record_feedback(aid, "false_positive", actor="dana")
    for aid in threats:
        db.record_feedback(aid, "true_positive", actor="dana")

    # Scatter decision times so the false-alarm trend has a line to draw.
    conn = sqlite3.connect(db_path)
    decided = conn.execute(
        "SELECT id FROM alerts WHERE analyst_verdict IS NOT NULL").fetchall()
    for i, (aid,) in enumerate(decided):
        when = now - dt.timedelta(days=(i * 3) % 12, hours=rng.randrange(8))
        conn.execute("UPDATE alerts SET decided_at = ? WHERE id = ?",
                     (when.isoformat(timespec="seconds"), aid))

    # Keep the audit timeline consistent with the scattered times.
    conn.execute(
        "UPDATE alert_events SET created_at ="
        " (SELECT received_at FROM alerts WHERE alerts.id = alert_events.alert_id)"
        " WHERE event_type IN ('alert_ingested', 'alert_scored')"
        " AND alert_id IN (SELECT id FROM alerts)"
    )
    conn.execute(
        "UPDATE alert_events SET created_at ="
        " (SELECT decided_at FROM alerts WHERE alerts.id = alert_events.alert_id)"
        " WHERE event_type LIKE 'feedback_%'"
        " AND alert_id IN (SELECT id FROM alerts WHERE decided_at IS NOT NULL)"
    )
    conn.commit()

    # The detail shot: an undecided ESCALATE with ATT&CK tags, so the receipt,
    # the tags, the feedback buttons, and the history timeline all show.
    row = conn.execute(
        "SELECT id FROM alerts WHERE analyst_verdict IS NULL"
        " AND attack_json != '[]' AND verdict = 'ESCALATE' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    detail_id = row[0] if row else 1
    conn.close()
    return detail_id


def _serve(db_path, port):
    import config as cfg
    cfg.DB_PATH = db_path
    cfg.SIFT_DEV_NO_AUTH = True
    from http.server import ThreadingHTTPServer
    from sift.routes import Handler
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1)
            return server
        except Exception:
            time.sleep(0.1)
    sys.exit("error: server did not come up")


def main():
    chrome = _find_chrome()
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    try:
        detail_id = _seed(tmp.name)
        server = _serve(tmp.name, 8461)
        for path, fname, size in PAGES:
            url = f"http://127.0.0.1:8461{path or f'/alert/{detail_id}'}"
            out = os.path.join(OUT_DIR, fname)
            subprocess.run(
                [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                 f"--screenshot={out}", f"--window-size={size}",
                 "--virtual-time-budget=2500", url],
                check=True, capture_output=True, timeout=60,
            )
            print(f"  captured {fname}  ({size})")
        server.shutdown()
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(tmp.name + suffix)
            except OSError:
                pass


if __name__ == "__main__":
    main()
