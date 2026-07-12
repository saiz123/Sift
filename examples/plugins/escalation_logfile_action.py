"""
Example action plugin: append every ESCALATE verdict to a local JSON-lines
file — a zero-infrastructure audit trail you can tail, ship, or diff.

Copy into plugins/ to activate. An action receives every ESCALATE after the
built-in notifications (Slack/TheHive/ServiceNow) have been dispatched. This
one only touches the local disk, so it runs inline; anything slower (network
calls) should spawn a daemon thread with a short timeout, like notify.py.
"""

import datetime
import json

LOG_PATH = "sift_escalations.jsonl"


def log_escalation(alert_id, alert, score, receipt):
    entry = {
        "at": datetime.datetime.now().isoformat(timespec="seconds"),
        "alert_id": alert_id,
        "score": score,
        "rule_id": alert.get("rule_id"),
        "rule_desc": alert.get("rule_desc"),
        "target": alert.get("target"),
        "src_ip": alert.get("src_ip"),
        "signals": [line["label"] for line in receipt if "label" in line],
    }
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def register(sift):
    sift.add_action(log_escalation)
