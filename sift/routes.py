"""HTTP handler: routing, auth helpers, and tiny response primitives."""

import hmac
import json
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler

import config
from .storage import db
from .ui import views
from . import ratelimit
from .handlers.dashboard import handle_dashboard, handle_alert_detail, handle_cases, handle_case, handle_metrics
from .handlers.webhooks import WEBHOOK_NORMALIZERS, handle_ingest
from .handlers.feedback import (
    handle_login, handle_logout,
    handle_feedback, handle_snooze, handle_unsnooze, handle_bulk_feedback,
)
from .handlers.users import (
    handle_users_page, handle_account_page,
    handle_user_create, handle_user_role, handle_user_password,
    handle_user_delete, handle_account_password,
)


def _parse_session_cookie(headers):
    for part in headers.get("Cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name.strip() == "sift_session":
            return value.strip()
    return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "sift/1.0"

    # --- tiny response helpers --------------------------------------------
    def _send(self, status, body, content_type="text/html; charset=utf-8"):
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _send_json(self, status, obj):
        self._send(status, json.dumps(obj, indent=2), "application/json; charset=utf-8")

    def _redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.end_headers()

    # How much of an oversized body we're willing to swallow before giving up
    # on a graceful rejection and just closing the connection.
    _MAX_DRAIN_BYTES = 16 * config.MAX_BODY_BYTES

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > config.MAX_BODY_BYTES:
            # Drain the request (bounded) before rejecting, so the client
            # finishes its upload and reads our 413 — closing mid-upload
            # gives real webhook senders a broken pipe instead of an answer.
            remaining = min(length, self._MAX_DRAIN_BYTES)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            return None
        return self.rfile.read(length) if length else b""

    # --- auth helpers -----------------------------------------------------
    def _require_auth(self):
        if not db.has_any_user() and config.SIFT_DEV_NO_AUTH:
            return {"username": None, "role": "admin", "csrf_token": ""}
        if not db.has_any_user() and not config.SIFT_DEV_NO_AUTH:
            # No users yet and dev mode is off — redirect to login to create first account.
            self._redirect("/login")
            return None
        token = _parse_session_cookie(self.headers)
        sess = db.get_session(token)
        if sess is None:
            self._redirect("/login")
            return None
        return sess

    def _require_write(self):
        sess = self._require_auth()
        if sess is None:
            return None
        if sess["role"] == "read_only":
            self._send(403, views.page("Forbidden", "<p>Your account is read-only.</p>"))
            return None
        return sess

    def _check_csrf(self, form, sess):
        if not sess["csrf_token"]:
            return True
        token = form.get("csrf_token", [""])[0]
        if not token:
            return False
        return hmac.compare_digest(token, sess["csrf_token"])

    # --- routing ----------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/healthz":
            return self._send_json(200, {"status": "ok"})

        if path == "/login":
            no_users = not db.has_any_user()
            if not no_users:
                token = _parse_session_cookie(self.headers)
                if db.get_session(token):
                    return self._redirect("/")
            return self._send(200, views.render_login(no_users=no_users))

        sess = self._require_auth()
        if sess is None:
            return

        if path == "/":
            return handle_dashboard(self, parsed, sess)

        m = re.fullmatch(r"/alert/(\d+)", path)
        if m:
            return handle_alert_detail(self, parsed, int(m.group(1)), sess)

        if path == "/cases":
            return handle_cases(self, sess)

        if path == "/metrics":
            return handle_metrics(self, sess)

        if path == "/users":
            return handle_users_page(self, parsed, sess)

        if path == "/account":
            return handle_account_page(self, parsed, sess)

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)", path)
        if m:
            dimension = m.group(1)
            value = urllib.parse.unquote(m.group(2))
            return handle_case(self, dimension, value, sess)

        return self._send(404, views.page("Not found", "<p>Not found.</p>"))

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path

        if path == "/login":
            return handle_login(self)

        if path == "/logout":
            return handle_logout(self)

        normalize_fn = WEBHOOK_NORMALIZERS.get(path)
        if normalize_fn:
            if config.SIFT_WEBHOOK_TOKEN:
                incoming = self.headers.get("X-Sift-Webhook-Token", "")
                if not hmac.compare_digest(incoming, config.SIFT_WEBHOOK_TOKEN):
                    return self._send_json(401, {"error": "invalid or missing X-Sift-Webhook-Token"})
            client_ip = self.client_address[0]
            if not ratelimit.check_webhook(client_ip):
                db.log_event(0, "webhook_rate_limited", actor=client_ip)
                return self._send_json(429, {"error": "rate limit exceeded — slow down webhook requests"})
            return handle_ingest(self, normalize_fn)

        m = re.fullmatch(r"/alert/(\d+)/feedback", path)
        if m:
            return handle_feedback(self, int(m.group(1)))

        m = re.fullmatch(r"/alert/(\d+)/snooze", path)
        if m:
            return handle_snooze(self, int(m.group(1)))

        m = re.fullmatch(r"/alert/(\d+)/unsnooze", path)
        if m:
            return handle_unsnooze(self, int(m.group(1)))

        if path == "/bulk-feedback":
            return handle_bulk_feedback(self)

        if path == "/users/create":
            return handle_user_create(self)

        if path == "/users/role":
            return handle_user_role(self)

        if path == "/users/password":
            return handle_user_password(self)

        if path == "/users/delete":
            return handle_user_delete(self)

        if path == "/account/password":
            return handle_account_password(self)

        return self._send_json(404, {"error": "not found"})

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        print(f"  {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")
