"""Webhook ingest handler and normalizer route table."""

import json

import config
import notify
from ..storage import db
from ..log import get_logger
from ..core.scorer import score_alert

log = get_logger("ingest")
from ..core.normalize import (
    normalize_azure_monitor,
    normalize_crowdstrike,
    normalize_elastic,
    normalize_generic,
    normalize_google_secops,
    normalize_guardduty,
    normalize_m365,
    normalize_ocsf,
    normalize_fortinet,
    normalize_osquery,
    normalize_paloalto,
    normalize_suricata,
    normalize_sysmon,
    normalize_wazuh,
    normalize_zeek,
)

WEBHOOK_NORMALIZERS = {
    "/webhook/wazuh":        normalize_wazuh,
    "/webhook/suricata":     normalize_suricata,
    "/webhook/elastic":      normalize_elastic,
    "/webhook/guardduty":    normalize_guardduty,
    "/webhook/m365":         normalize_m365,
    "/webhook/crowdstrike":  normalize_crowdstrike,
    "/webhook/osquery":      normalize_osquery,
    "/webhook/ocsf":         normalize_ocsf,
    "/webhook/azure_monitor": normalize_azure_monitor,
    "/webhook/google_secops": normalize_google_secops,
    "/webhook/zeek":         normalize_zeek,
    "/webhook/sysmon":       normalize_sysmon,
    "/webhook/paloalto":     normalize_paloalto,
    "/webhook/fortinet":     normalize_fortinet,
    "/webhook/generic":      normalize_generic,
}


def handle_ingest(h, normalize_fn):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    try:
        raw = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return h._send_json(400, {"error": "body must be valid JSON"})

    try:
        alert = normalize_fn(raw)
        if alert is None:
            return h._send_json(200, {"status": "skipped"})
        score, verdict, receipt = score_alert(alert)
        alert_id = db.insert_alert(alert, score, verdict, receipt)
    except Exception as exc:
        log.error("normalize/score/insert failed: %r", exc)
        return h._send_json(500, {"error": "ingest failed"})

    if verdict == "ESCALATE":
        notify.notify_escalation(alert_id, alert, score, receipt)

    # Queue threat-intel enrichment for the background worker to pick up. Durable
    # by design: if we crash before it runs, the row is retried on next startup.
    db.enqueue_enrichment(alert_id, verdict)

    h._send_json(200, {
        "id": alert_id, "score": score, "verdict": verdict, "receipt": receipt,
        "attack": alert.get("attack") or [],
    })
