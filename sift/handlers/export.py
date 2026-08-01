"""GET /export.csv — CSV export of the current filtered queue."""
import csv
import io
import urllib.parse

import config
from ..storage import db
from ._utils import _parse_filter, _resolve_assigned

# raw_json/receipt_json excluded — they're large and already served by the
# alert detail page and the webhook response; decision_reason is dead code
# (never read/written); stat_weight is internal learning-loop state.
_COLUMNS = [
    "id", "received_at", "source", "rule_id", "rule_desc", "rule_level",
    "src_ip", "src_user", "target", "file_hash", "score", "verdict",
    "analyst_verdict", "analyst_user", "decided_at",
    "assigned_to", "assigned_at", "snoozed_until", "snooze_reason", "attack_json",
]


def handle_export_csv(h, parsed, sess):
    params = urllib.parse.parse_qs(parsed.query)
    verdict, q, snoozed, age_hours, assigned = _parse_filter(params)
    alerts = db.list_alerts(
        verdict_filter=verdict, q=q, snoozed=snoozed, min_age_hours=age_hours,
        limit=config.EXPORT_MAX_ROWS, offset=0,
        scopes=sess["scopes"], assigned=_resolve_assigned(assigned, sess),
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_COLUMNS)
    for a in alerts:
        writer.writerow([a.get(c, "") for c in _COLUMNS])
    h._send(200, buf.getvalue(), content_type="text/csv; charset=utf-8",
            extra_headers={"Content-Disposition": 'attachment; filename="sift-alerts.csv"'})
