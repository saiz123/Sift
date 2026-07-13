"""User management: admin /users pages and the self-service /account page.

Guard rails the handlers enforce (the DB layer stays policy-free):
  - only admins reach /users and its POST actions
  - the last admin can't be demoted or deleted (no locked-out installs)
  - you can't delete yourself
  - a password reset signs that user out everywhere
"""

import urllib.parse

from ..storage import db
from ..ui import views

_VALID_ROLES = ("admin", "analyst", "read_only")
MIN_PASSWORD_LEN = 8


def _read_form(h):
    body = h._read_body()
    if body is None:
        h._send_json(413, {"error": "request body too large"})
        return None
    return urllib.parse.parse_qs(body.decode("utf-8"))


def _require_admin_post(h, form):
    """Auth + role + CSRF for the /users/* POST actions."""
    sess = h._require_auth()
    if sess is None:
        return None
    if sess["role"] != "admin":
        h._send(403, views.page("Forbidden", "<p>Admin access required.</p>"))
        return None
    if not h._check_csrf(form, sess):
        h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
        return None
    return sess


def _redirect_msg(h, path, error=None, notice=None):
    pairs = [(k, v) for k, v in (("error", error), ("notice", notice)) if v]
    h._redirect(path + ("?" + urllib.parse.urlencode(pairs) if pairs else ""))


# --- pages ------------------------------------------------------------------

def handle_users_page(h, parsed, sess):
    if sess["role"] != "admin":
        return h._send(403, views.page("Forbidden", "<p>Admin access required.</p>"))
    params = urllib.parse.parse_qs(parsed.query)
    h._send(200, views.render_users(
        db.list_users(), sess["username"],
        csrf_token=sess["csrf_token"],
        error=params.get("error", [None])[0],
        notice=params.get("notice", [None])[0],
    ))


def handle_account_page(h, parsed, sess):
    params = urllib.parse.parse_qs(parsed.query)
    h._send(200, views.render_account(
        sess["username"], sess["role"],
        csrf_token=sess["csrf_token"],
        error=params.get("error", [None])[0],
        notice=params.get("notice", [None])[0],
    ))


# --- admin actions ----------------------------------------------------------

def handle_user_create(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    username = form.get("username", [""])[0].strip()
    password = form.get("password", [""])[0]
    role = form.get("role", [""])[0]
    if not username or len(username) > 64:
        return _redirect_msg(h, "/users", error="Username must be 1-64 characters.")
    if len(password) < MIN_PASSWORD_LEN:
        return _redirect_msg(h, "/users", error=f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if role not in _VALID_ROLES:
        return _redirect_msg(h, "/users", error="Unknown role.")
    if db.get_user(username):
        return _redirect_msg(h, "/users", error=f"User '{username}' already exists.")
    db.create_user(username, password, role)
    db.log_event(0, "user_created", actor=sess["username"], new_value=f"{username} ({role})")
    _redirect_msg(h, "/users", notice=f"User '{username}' created with role '{role}'.")


def handle_user_role(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    username = form.get("username", [""])[0]
    role = form.get("role", [""])[0]
    target = db.get_user(username)
    if not target:
        return _redirect_msg(h, "/users", error="No such user.")
    if role not in _VALID_ROLES:
        return _redirect_msg(h, "/users", error="Unknown role.")
    if target["role"] == "admin" and role != "admin" and db.count_admins() <= 1:
        return _redirect_msg(h, "/users", error="Cannot demote the last admin.")
    if target["role"] != role:
        db.update_user_role(username, role)
        db.log_event(0, "user_role_changed", actor=sess["username"],
                     old_value=f"{username}: {target['role']}", new_value=f"{username}: {role}")
    _redirect_msg(h, "/users", notice=f"'{username}' is now '{role}'.")


def handle_user_password(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    username = form.get("username", [""])[0]
    password = form.get("password", [""])[0]
    if not db.get_user(username):
        return _redirect_msg(h, "/users", error="No such user.")
    if len(password) < MIN_PASSWORD_LEN:
        return _redirect_msg(h, "/users", error=f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    db.update_user_password(username, password)
    db.delete_sessions_for(username)
    db.log_event(0, "user_password_reset", actor=sess["username"], new_value=username)
    if username == sess["username"]:
        # We just invalidated our own session — back through the login page.
        return h._redirect("/login")
    _redirect_msg(h, "/users", notice=f"Password for '{username}' reset; their sessions were ended.")


def handle_user_delete(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    username = form.get("username", [""])[0]
    target = db.get_user(username)
    if not target:
        return _redirect_msg(h, "/users", error="No such user.")
    if username == sess["username"]:
        return _redirect_msg(h, "/users", error="You cannot delete your own account.")
    if target["role"] == "admin" and db.count_admins() <= 1:
        return _redirect_msg(h, "/users", error="Cannot delete the last admin.")
    db.delete_user(username)
    db.log_event(0, "user_deleted", actor=sess["username"], old_value=username)
    _redirect_msg(h, "/users", notice=f"User '{username}' deleted.")


# --- self-service -----------------------------------------------------------

def handle_account_password(h):
    form = _read_form(h)
    if form is None:
        return
    sess = h._require_auth()
    if sess is None:
        return
    if not h._check_csrf(form, sess):
        return h._send(403, views.page("Forbidden", "<p>CSRF token invalid. Please reload the page.</p>"))
    if not sess["username"]:
        return _redirect_msg(h, "/account", error="No account in dev no-auth mode.")
    current = form.get("current", [""])[0]
    new = form.get("new", [""])[0]
    confirm = form.get("confirm", [""])[0]
    if db.verify_user(sess["username"], current) is None:
        return _redirect_msg(h, "/account", error="Current password is incorrect.")
    if len(new) < MIN_PASSWORD_LEN:
        return _redirect_msg(h, "/account", error=f"New password must be at least {MIN_PASSWORD_LEN} characters.")
    if new != confirm:
        return _redirect_msg(h, "/account", error="New passwords do not match.")
    db.update_user_password(sess["username"], new)
    db.delete_sessions_for(sess["username"])
    db.log_event(0, "user_password_changed", actor=sess["username"])
    h._redirect("/login")
