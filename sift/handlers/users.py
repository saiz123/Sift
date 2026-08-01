"""User management: admin /users pages and the self-service /account page.

Guard rails the handlers enforce (the DB layer stays policy-free):
  - only holders of the manage_users capability reach /users and its POSTs
  - the last active admin can't be demoted, deactivated, or deleted
  - you can't deactivate or delete yourself
  - accounts are deactivated first, deleted second — deactivation is the
    normal way to retire an account, so audit history never changes hands;
    hard delete is only offered on already-deactivated accounts
  - a password reset signs that user out everywhere and clears any lockout
"""

import urllib.parse

from ..storage import db
from ..ui import views

_VALID_ROLES = ("admin", "analyst", "read_only")
_VALID_SCOPE_DIMENSIONS = ("source", "target", "rule")
MIN_PASSWORD_LEN = 8


def _read_form(h):
    body = h._read_body()
    if body is None:
        h._send_json(413, {"error": "request body too large"})
        return None
    return urllib.parse.parse_qs(body.decode("utf-8"))


def _require_admin_post(h, form):
    """Auth + capability + CSRF for the /users/* POST actions."""
    sess = h._require_cap("manage_users")
    if sess is None:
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
    if "manage_users" not in sess["caps"]:
        db.log_event(0, "access_denied", actor=sess["username"],
                     new_value="manage_users: GET /users")
        return h._send(403, views.page("Forbidden", "<p>Admin access required.</p>"))
    params = urllib.parse.parse_qs(parsed.query)
    users = db.list_users()
    scopes = {u["username"]: db.list_scopes(u["username"]) for u in users}
    h._send(200, views.render_users(
        users, sess["username"],
        csrf_token=sess["csrf_token"],
        scopes=scopes,
        analyst_stats=db.list_analyst_stats(),
        error=params.get("error", [None])[0],
        notice=params.get("notice", [None])[0],
    ))


def handle_account_page(h, parsed, sess):
    params = urllib.parse.parse_qs(parsed.query)
    user = db.get_user(sess["username"]) if sess["username"] else None
    h._send(200, views.render_account(
        sess["username"], sess["role"],
        csrf_token=sess["csrf_token"],
        error=params.get("error", [None])[0],
        notice=params.get("notice", [None])[0],
        email=(user or {}).get("email") or "",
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
    if (target["role"] == "admin" and role != "admin"
            and target["is_active"] and db.count_admins() <= 1):
        return _redirect_msg(h, "/users", error="Cannot demote the last active admin.")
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
    db.clear_user_login_failures(username)
    db.delete_sessions_for(username)
    db.log_event(0, "user_password_reset", actor=sess["username"], new_value=username)
    if username == sess["username"]:
        # We just invalidated our own session — back through the login page.
        return h._redirect("/login")
    _redirect_msg(h, "/users", notice=f"Password for '{username}' reset; their sessions were ended.")


def handle_user_deactivate(h):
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
        return _redirect_msg(h, "/users", error="You cannot deactivate your own account.")
    if not target["is_active"]:
        return _redirect_msg(h, "/users", error=f"'{username}' is already deactivated.")
    if target["role"] == "admin" and db.count_admins() <= 1:
        return _redirect_msg(h, "/users", error="Cannot deactivate the last active admin.")
    db.set_user_active(username, False)
    db.log_event(0, "user_deactivated", actor=sess["username"], old_value=username)
    _redirect_msg(h, "/users", notice=f"User '{username}' deactivated; their sessions were ended.")


def handle_user_reactivate(h):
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
    if target["is_active"]:
        return _redirect_msg(h, "/users", error=f"'{username}' is already active.")
    db.set_user_active(username, True)
    db.log_event(0, "user_reactivated", actor=sess["username"], new_value=username)
    _redirect_msg(h, "/users", notice=f"User '{username}' reactivated.")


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
    if target["is_active"]:
        # Two-step retirement: audit rows reference usernames as plain text,
        # so a casual delete-and-recreate would hand an old identity to a new
        # person. Deactivation is the normal path; delete stays as an escape
        # hatch for genuinely mistaken accounts.
        return _redirect_msg(h, "/users", error="Deactivate the account first, then delete.")
    db.delete_user(username)
    db.log_event(0, "user_deleted", actor=sess["username"], old_value=username)
    _redirect_msg(h, "/users", notice=f"User '{username}' deleted.")


# --- visibility scopes ------------------------------------------------------

def handle_scope_add(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    username = form.get("username", [""])[0]
    dimension = form.get("dimension", [""])[0]
    pattern = form.get("pattern", [""])[0].strip()
    if not db.get_user(username):
        return _redirect_msg(h, "/users", error="No such user.")
    if dimension not in _VALID_SCOPE_DIMENSIONS:
        return _redirect_msg(h, "/users", error="Scope dimension must be source, target, or rule.")
    if not pattern or len(pattern) > 128:
        return _redirect_msg(h, "/users", error="Scope pattern must be 1-128 characters.")
    db.add_scope(username, dimension, pattern)
    db.log_event(0, "scope_added", actor=sess["username"],
                 new_value=f"{username}: {dimension}~{pattern}")
    _redirect_msg(h, "/users", notice=f"Scope added for '{username}'.")


def handle_scope_delete(h):
    form = _read_form(h)
    if form is None:
        return
    sess = _require_admin_post(h, form)
    if sess is None:
        return
    raw_id = form.get("scope_id", [""])[0]
    if not raw_id.isdigit() or not db.delete_scope(int(raw_id)):
        return _redirect_msg(h, "/users", error="No such scope.")
    db.log_event(0, "scope_removed", actor=sess["username"], old_value=raw_id)
    _redirect_msg(h, "/users", notice="Scope removed.")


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


def handle_account_email(h):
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
    email = form.get("email", [""])[0].strip()
    if email and ("@" not in email or " " in email or len(email) > 254):
        return _redirect_msg(h, "/account", error="That doesn't look like a valid email address.")
    db.update_user_email(sess["username"], email)
    db.log_event(0, "user_email_changed", actor=sess["username"])
    _redirect_msg(h, "/account", notice="Email saved.")
