"""
sift CLI — convenience wrapper for common operations.

    python cli.py serve              start the sift server
    python cli.py send <file.json>   POST an alert file to a running sift
    python cli.py init-db            initialise / migrate the database
    python cli.py reset-password U   reset user U's password (ends their sessions)
    python cli.py export             dump all alerts as JSON lines to stdout
    python cli.py reset-demo         clear the DB and load all sample_alerts/

send auto-detects the source type (same logic as send_sample.py).
"""

import argparse
import getpass
import glob
import json
import os
import sys
import urllib.error
import urllib.request


def _guess_endpoint(raw):
    if not isinstance(raw, dict):
        return "/webhook/wazuh"
    event = raw.get("event") if isinstance(raw.get("event"), dict) else {}
    if event.get("EventType") == "DetectionSummaryEvent":
        return "/webhook/crowdstrike"
    if "name" in raw and "columns" in raw:
        return "/webhook/osquery"
    if "class_uid" in raw and "severity_id" in raw:
        return "/webhook/ocsf"
    if raw.get("schemaId") == "azureMonitorCommonAlertSchema":
        return "/webhook/azure_monitor"
    if raw.get("type") == "RULE_DETECTION" and "detection" in raw:
        return "/webhook/google_secops"
    if "note" in raw and "id.orig_h" in raw:
        return "/webhook/zeek"
    if "EventID" in raw and "Image" in raw:
        return "/webhook/sysmon"
    if raw.get("type") == "THREAT":
        return "/webhook/paloalto"
    if "devid" in raw and "logdesc" in raw:
        return "/webhook/fortinet"
    if "schemaVersion" in raw and "type" in raw and "severity" in raw:
        return "/webhook/guardduty"
    if "vendorInformation" in raw or "azureTenantId" in raw:
        return "/webhook/m365"
    if raw.get("event_type") == "alert" and "alert" in raw:
        return "/webhook/suricata"
    if "rule" in raw and "agent" in raw:
        return "/webhook/wazuh"
    if "@timestamp" in raw:
        return "/webhook/elastic"
    return "/webhook/generic"


def cmd_serve(args):
    from sift.server import main
    main()


def cmd_send(args):
    base = args.url.rstrip("/")
    with open(args.file, "rb") as fh:
        body = fh.read()
    raw = json.loads(body.decode("utf-8"))
    endpoint = args.endpoint or _guess_endpoint(raw)
    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["X-Sift-Webhook-Token"] = args.token
    req = urllib.request.Request(
        base + endpoint, data=body, headers=headers, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        print(f"  error: could not reach sift at {base} — is it running? ({exc})")
        sys.exit(1)

    if result.get("status") == "skipped":
        print("  skipped (normalizer returned None for this payload)")
        return

    sign = lambda p: f"+{p}" if p >= 0 else str(p)
    print(f"\n  verdict : {result['verdict']}   score: {result['score']}   (alert #{result['id']})")
    print("  receipt :")
    for item in result.get("receipt", []):
        if "_enrich_meta" in item:
            continue
        print(f"    {sign(item['points']):>5}  {item['label']}  —  {item['detail']}")
    tags = result.get("attack") or []
    if tags:
        pretty = ", ".join(f"{t['id']} {t['name']}".strip() for t in tags)
        print(f"  att&ck  : {pretty}")
    print(f"\n  view at : {base}/alert/{result['id']}\n")


def cmd_init_user(args):
    import config as cfg
    from sift.storage import db
    db.init_db()

    username = input("  Username: ").strip()
    if not username:
        print("  error: username cannot be empty.", file=sys.stderr)
        sys.exit(1)
    password = getpass.getpass("  Password: ")
    if len(password) < 8:
        print("  error: password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)
    role = args.role
    try:
        db.create_user(username, password, role)
        print(f"  user '{username}' created with role '{role}'.")
        print(f"  visit http://{cfg.HOST}:{cfg.PORT}/login to sign in.")
    except Exception as exc:
        print(f"  error: {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_reset_password(args):
    from sift.storage import db
    db.init_db()
    if not db.get_user(args.username):
        print(f"  error: no such user '{args.username}'.", file=sys.stderr)
        sys.exit(1)
    password = args.password or getpass.getpass("  New password: ")
    if len(password) < 8:
        print("  error: password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)
    db.update_user_password(args.username, password)
    db.clear_user_login_failures(args.username)
    db.delete_sessions_for(args.username)
    if args.activate:
        db.set_user_active(args.username, True)
    db.log_event(0, "user_password_reset", actor="cli", new_value=args.username)
    print(f"  password for '{args.username}' reset; sessions ended"
          + ("; account reactivated." if args.activate else "."))


def cmd_init_db(args):
    from sift.storage import db
    db.init_db()
    print("  database initialised / migrated.")


def cmd_export(args):
    from sift.storage import db
    alerts = db.list_alerts(limit=999999)
    for alert in alerts:
        # receipt_json and raw_json are stored as strings; decode for clean output
        alert["receipt"] = json.loads(alert.pop("receipt_json", "[]"))
        alert["raw"] = json.loads(alert.pop("raw_json", "{}"))
        print(json.dumps(alert))


def cmd_reset_demo(args):
    import config
    from sift.storage import db

    confirm = input("  This will DELETE all alerts and reload sample data. Type 'yes' to continue: ")
    if confirm.strip().lower() != "yes":
        print("  aborted.")
        return

    db.init_db()  # a fresh install has no tables to clear yet

    import sqlite3, contextlib
    with contextlib.closing(sqlite3.connect(config.DB_PATH)) as conn:
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM rule_stats")
        conn.execute("DELETE FROM rule_target_stats")
        conn.execute("DELETE FROM alert_events")
        conn.execute("DELETE FROM enrich_cache")
        conn.commit()
    print("  database cleared.")

    # Reload sample alerts via send_sample logic
    sample_dir = os.path.join(os.path.dirname(__file__), "sample_alerts")
    files = sorted(glob.glob(os.path.join(sample_dir, "*.json")))
    if not files:
        print("  no sample_alerts/*.json found — done.")
        return

    # Insert directly (no running server needed), routing each sample through
    # the same source detection `send` uses — trying normalizers in a fixed
    # order would misparse, since the wazuh normalizer accepts any dict.
    from sift.core.scorer import score_alert
    from sift.handlers.webhooks import WEBHOOK_NORMALIZERS

    loaded = 0
    for fpath in files:
        with open(fpath, encoding="utf-8") as fh:
            raw = json.load(fh)
        normalize_fn = WEBHOOK_NORMALIZERS[_guess_endpoint(raw)]
        try:
            alert = normalize_fn(raw)
        except Exception:
            alert = None
        if alert is not None:
            score, verdict, receipt = score_alert(alert)
            db.insert_alert(alert, score, verdict, receipt)
            loaded += 1

    print(f"  loaded {loaded}/{len(files)} sample alerts — visit http://127.0.0.1:{config.PORT}/")


def cmd_eval(args):
    import tempfile
    import config as cfg

    # Score against a scratch database — evaluation must neither touch nor be
    # influenced by the real one.
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    cfg.DB_PATH = tmp.name

    from sift.storage import db
    from sift.core import evaluate as ev
    from sift.core.scorer import score_alert
    from sift.handlers.webhooks import WEBHOOK_NORMALIZERS
    db.init_db()

    rows = []
    with open(args.file, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows.append(json.loads(line))

    def normalize(raw):
        return WEBHOOK_NORMALIZERS[_guess_endpoint(raw)](raw)

    try:
        report = ev.evaluate(rows, normalize, score_alert, db.insert_alert)
    except ValueError as exc:
        print(f"  error: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(tmp.name + suffix)
            except OSError:
                pass

    if args.json:
        out = dict(report)
        out.pop("results", None) if args.summary_only else None
        print(json.dumps(out, indent=2))
    else:
        print(ev.format_report(report))

    # CI precision/recall gate. "triage" (ESCALATE or REVIEW) is the more
    # actionable operating point -- what a human will eventually see -- so
    # it's the one gated on, matching the README's own framing of silent
    # misses as the number that matters most. A None recall (too few
    # malicious examples to compute it) has nothing to gate on, so it passes
    # rather than failing the build on an underspecified dataset.
    recall = report["triage"]["recall"]
    if args.min_triage_recall is not None and recall is not None and recall < args.min_triage_recall:
        print(
            f"  FAIL: triage recall {recall:.1%} is below the "
            f"--min-triage-recall threshold of {args.min_triage_recall:.1%}",
            file=sys.stderr,
        )
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        prog="python cli.py",
        description="sift command-line interface",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="start the sift server")

    p_send = sub.add_parser("send", help="POST an alert file to a running sift")
    p_send.add_argument("file", help="path to a JSON alert file")
    p_send.add_argument("--url", default="http://127.0.0.1:8000", help="sift base URL")
    p_send.add_argument("--endpoint", default="", help="override /webhook/<source>")
    p_send.add_argument("--token", default=os.environ.get("SIFT_WEBHOOK_TOKEN", ""),
                        help="X-Sift-Webhook-Token (reads $SIFT_WEBHOOK_TOKEN by default)")

    sub.add_parser("init-db", help="initialise or migrate the database")

    p_user = sub.add_parser("init-user", help="create a user account")
    p_user.add_argument("--role", default="admin",
                        choices=["admin", "analyst", "read_only"],
                        help="role for the new user (default: admin)")

    p_reset = sub.add_parser("reset-password",
                             help="reset a user's password (ends their sessions, clears any lockout)")
    p_reset.add_argument("username")
    p_reset.add_argument("--password", default="",
                        help="set non-interactively (visible in shell history — prefer the prompt)")
    p_reset.add_argument("--activate", action="store_true",
                        help="also reactivate a deactivated account")

    p_export = sub.add_parser("export", help="dump all alerts as JSON lines")
    p_export  # no extra args

    sub.add_parser("reset-demo", help="clear DB and reload sample_alerts/")

    p_eval = sub.add_parser("eval", help="score a labeled dataset, report precision/recall")
    p_eval.add_argument("file", help="JSON-lines file: {\"raw\": {...}, \"label\": \"malicious\"|\"benign\"}")
    p_eval.add_argument("--json", action="store_true", help="machine-readable report")
    p_eval.add_argument("--summary-only", action="store_true",
                        help="with --json, omit the per-alert results array")
    p_eval.add_argument("--min-triage-recall", type=float, default=None,
                        help="exit 1 if triage (ESCALATE+REVIEW) recall falls below this "
                             "(e.g. 0.8) -- for CI. A None/undefined recall never fails.")

    args = parser.parse_args()
    {
        "serve": cmd_serve,
        "send": cmd_send,
        "init-db": cmd_init_db,
        "init-user": cmd_init_user,
        "reset-password": cmd_reset_password,
        "export": cmd_export,
        "reset-demo": cmd_reset_demo,
        "eval": cmd_eval,
    }[args.command](args)


if __name__ == "__main__":
    main()
