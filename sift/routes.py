"""HTTP handler: routing, auth helpers, and tiny response primitives."""

import hmac
import ipaddress
import json
import re
import secrets as _secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

import config
from .storage import db
from .ui import views
from . import ratelimit
from .handlers.dashboard import (
    handle_dashboard, handle_alert_detail, handle_cases, handle_case,
    handle_metrics, handle_me, handle_api_counts, handle_api_search,
)
from .handlers.webhooks import WEBHOOK_NORMALIZERS, handle_ingest
from .handlers.feedback import (
    handle_login, handle_logout,
    handle_feedback, handle_snooze, handle_unsnooze, handle_bulk_feedback,
    handle_claim, handle_unclaim, handle_alert_assign, handle_case_claim, handle_case_assign,
    handle_bulk_assign, handle_bulk_snooze,
    handle_case_notes, handle_case_close, handle_case_reopen,
)
from .handlers.export import handle_export_csv
from .handlers.users import (
    handle_users_page, handle_account_page,
    handle_user_create, handle_user_role, handle_user_password,
    handle_user_delete, handle_account_password, handle_account_email,
    handle_user_deactivate, handle_user_reactivate,
    handle_scope_add, handle_scope_delete,
)
from .handlers.audit import handle_audit_page
from .handlers.saved_filters import handle_save_filter, handle_delete_filter


def _parse_session_cookie(headers):
    for part in headers.get("Cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name.strip() == "sift_session":
            return value.strip()
    return ""


_proxy_networks = None  # parsed lazily so tests can mutate config and reset


def _client_in_trusted_proxies(client_ip):
    global _proxy_networks
    if _proxy_networks is None:
        _proxy_networks = [
            ipaddress.ip_network(c, strict=False) for c in config.TRUSTED_PROXY_IPS
        ]
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    return any(addr in net for net in _proxy_networks)


class Handler(BaseHTTPRequestHandler):
    server_version = "sift/1.0"

    # --- tiny response helpers --------------------------------------------
    def _send(self, status, body, content_type="text/html; charset=utf-8", extra_headers=None):
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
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
    def _proxy_auth(self):
        """Header auth from a trusted reverse proxy. Returns a sess dict or
        None. The header is ignored entirely unless the direct client IP is
        inside TRUSTED_PROXY_IPS — that refusal is the whole security model."""
        if not config.TRUSTED_PROXY_HEADER or not config.TRUSTED_PROXY_IPS:
            return None
        if not _client_in_trusted_proxies(self.client_address[0]):
            return None
        username = self.headers.get(config.TRUSTED_PROXY_HEADER, "").strip()
        if not username or len(username) > 64:
            return None
        user = db.get_user(username)
        if user is None and config.PROXY_AUTO_CREATE:
            # Unusable random password by construction — the proxy is the
            # only way in for auto-provisioned identities.
            db.create_user(username, _secrets.token_urlsafe(32), role="read_only")
            db.log_event(0, "proxy_user_created", actor=self.client_address[0], new_value=username)
            user = db.get_user(username)
        if user is None or not user["is_active"]:
            return None
        return {"username": user["username"], "role": user["role"], "csrf_token": ""}

    def _require_auth(self):
        if not db.has_any_user() and config.SIFT_DEV_NO_AUTH:
            return {"username": None, "role": "admin", "csrf_token": "",
                    "caps": db.user_capabilities(None, "admin"), "scopes": []}
        if not db.has_any_user() and not config.SIFT_DEV_NO_AUTH:
            # No users yet and dev mode is off — redirect to login to create first account.
            self._redirect("/login")
            return None
        token = _parse_session_cookie(self.headers)
        sess = db.get_session(token)
        if sess is None:
            sess = self._proxy_auth()
        if sess is None:
            self._redirect("/login")
            return None
        user = db.get_user(sess["username"])
        sess["caps"] = db.user_capabilities(
            sess["username"], sess["role"],
            (user or {}).get("extra_caps"), (user or {}).get("denied_caps"),
        )
        sess["scopes"] = db.list_scopes(sess["username"])
        return sess

    def _require_cap(self, cap):
        """Auth + capability gate. Roles are just named capability bundles;
        this is the only permission check route handlers use."""
        sess = self._require_auth()
        if sess is None:
            return None
        if cap not in sess["caps"]:
            db.log_event(0, "access_denied", actor=sess["username"],
                         new_value=f"{cap}: {self.command} {self.path}")
            self._send(403, views.page(
                "Forbidden", "<p>Your account does not have permission for this action.</p>"))
            return None
        return sess

    def _require_write(self):
        return self._require_cap("triage")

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
            # A lightweight self-observability probe: the enrichment worker's
            # backlog plus the round-trip latency of the query that measured it,
            # as a sample of DB responsiveness. Both come from one cheap read.
            started = time.monotonic()
            try:
                pending = db.count_pending_enrichments()
                db_ok = True
            except Exception:
                pending = None
                db_ok = False
            db_query_ms = round((time.monotonic() - started) * 1000, 2)
            return self._send_json(200 if db_ok else 503, {
                "status": "ok" if db_ok else "degraded",
                "pending_enrichments": pending,
                "db_query_ms": db_query_ms,
            })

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

        if path == "/me":
            return handle_me(self, parsed, sess)

        if path == "/api/counts":
            return handle_api_counts(self, sess)

        if path == "/api/search":
            return handle_api_search(self, parsed, sess)

        m = re.fullmatch(r"/alert/(\d+)", path)
        if m:
            return handle_alert_detail(self, parsed, int(m.group(1)), sess)

        if path == "/cases":
            return handle_cases(self, sess)

        if path == "/metrics":
            return handle_metrics(self, sess)

        if path == "/users":
            return handle_users_page(self, parsed, sess)

        if path == "/audit":
            return handle_audit_page(self, parsed, sess)

        if path == "/export.csv":
            return handle_export_csv(self, parsed, sess)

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

        m = re.fullmatch(r"/alert/(\d+)/claim", path)
        if m:
            return handle_claim(self, int(m.group(1)))

        m = re.fullmatch(r"/alert/(\d+)/unclaim", path)
        if m:
            return handle_unclaim(self, int(m.group(1)))

        m = re.fullmatch(r"/alert/(\d+)/assign", path)
        if m:
            return handle_alert_assign(self, int(m.group(1)))

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)/claim", path)
        if m:
            return handle_case_claim(self, m.group(1), urllib.parse.unquote(m.group(2)))

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)/assign", path)
        if m:
            return handle_case_assign(self, m.group(1), urllib.parse.unquote(m.group(2)))

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)/notes", path)
        if m:
            return handle_case_notes(self, m.group(1), urllib.parse.unquote(m.group(2)))

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)/close", path)
        if m:
            return handle_case_close(self, m.group(1), urllib.parse.unquote(m.group(2)))

        m = re.fullmatch(r"/case/(user|ip|target)/([^/]+)/reopen", path)
        if m:
            return handle_case_reopen(self, m.group(1), urllib.parse.unquote(m.group(2)))

        if path == "/bulk-feedback":
            return handle_bulk_feedback(self)

        if path == "/bulk-assign":
            return handle_bulk_assign(self)

        if path == "/bulk-snooze":
            return handle_bulk_snooze(self)

        if path == "/saved-filters":
            return handle_save_filter(self)

        m = re.fullmatch(r"/saved-filters/(\d+)/delete", path)
        if m:
            return handle_delete_filter(self, int(m.group(1)))

        if path == "/users/create":
            return handle_user_create(self)

        if path == "/users/role":
            return handle_user_role(self)

        if path == "/users/password":
            return handle_user_password(self)

        if path == "/users/deactivate":
            return handle_user_deactivate(self)

        if path == "/users/reactivate":
            return handle_user_reactivate(self)

        if path == "/users/delete":
            return handle_user_delete(self)

        if path == "/users/scope-add":
            return handle_scope_add(self)

        if path == "/users/scope-delete":
            return handle_scope_delete(self)

        if path == "/account/password":
            return handle_account_password(self)

        if path == "/account/email":
            return handle_account_email(self)

        return self._send_json(404, {"error": "not found"})

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        print(f"  {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")
