"""GET /audit — the admin-only audit trail across all events."""

import urllib.parse

from ..storage import db
from ..ui import views


PAGE_SIZE = 50


def handle_audit_page(h, parsed, sess):
    if "view_audit" not in sess["caps"]:
        db.log_event(0, "access_denied", actor=sess["username"],
                     new_value="view_audit: GET /audit")
        return h._send(403, views.page("Forbidden", "<p>Admin access required.</p>"))
    params = urllib.parse.parse_qs(parsed.query)
    try:
        page_n = max(1, int(params.get("page", ["1"])[0]))
    except ValueError:
        page_n = 1
    actor = (params.get("actor", [""])[0] or "").strip()
    action = (params.get("action", [""])[0] or "").strip()
    # Fetch one extra row to learn whether an older page exists.
    events = db.list_events(
        limit=PAGE_SIZE + 1, offset=(page_n - 1) * PAGE_SIZE,
        actor=actor or None, action=action or None,
    )
    has_next = len(events) > PAGE_SIZE
    events = events[:PAGE_SIZE]
    h._send(200, views.render_audit(
        events, page_n=page_n, has_next=has_next,
        actor=actor, action=action,
        username=sess["username"],
    ))
