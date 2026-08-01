"""POST handlers for saved dashboard filters (named views a user can reapply)."""

import urllib.parse

from ..storage import db
from ..ui import views
from ._utils import _parse_filter, _filter_qs

MAX_NAME_LEN = 60


def handle_save_filter(h):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_auth()
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if not sess["username"]:
        return h._send_json(400, {"error": "no account in dev no-auth mode"})
    name = form.get("name", [""])[0].strip()
    if not name:
        return h._send_json(400, {"error": "name is required"})
    if len(name) > MAX_NAME_LEN:
        return h._send_json(400, {"error": f"name must be {MAX_NAME_LEN} characters or fewer"})
    verdict, q, snoozed, age_hours, assigned = _parse_filter(form)
    querystring = _filter_qs(verdict, q, snoozed, age_hours, assigned)
    db.save_filter(sess["username"], name, querystring)
    suffix = f"?{querystring}" if querystring else ""
    h._redirect(f"/{suffix}")


def handle_delete_filter(h, filter_id):
    body = h._read_body()
    if body is None:
        return h._send_json(413, {"error": "request body too large"})
    form = urllib.parse.parse_qs(body.decode("utf-8"))
    sess = h._require_auth()
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if not sess["username"]:
        return h._send_json(400, {"error": "no account in dev no-auth mode"})
    if not db.delete_saved_filter(filter_id, sess["username"]):
        return h._send_json(404, {"error": "no such saved filter"})
    h._redirect("/")
