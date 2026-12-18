"""Web side of sign-in: the /login, /logout, /setup, /account and /users pages,
plus the checks that run before every request.

Before every request (in this order):
  1. CSRF: a POST (or PUT/PATCH/DELETE) must carry an Origin header equal to
     this app's own scheme and host, or it gets 403.
  2. /api/... is left to api.py, which needs an API key and answers 401 JSON.
  3. No users yet: every page goes to /setup to create the first admin.
  4. Pages need a valid session cookie, or they redirect to /login?next=...
     Any JSON route outside /api/ answers 401 JSON instead.
Admin-only pages answer 403 for analysts.
"""

import hmac
import ipaddress
import os
from functools import wraps
from urllib.parse import urlsplit

from flask import (Blueprint, abort, current_app, g, jsonify, redirect, render_template,
                   request, url_for)
from werkzeug.exceptions import HTTPException

import auth
import config

bp = Blueprint("auth", __name__)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_ENDPOINTS = {"auth.login", "auth.setup", "static"}

# Short fixed messages for redirects after a change (?ok=<code>).
OK_MESSAGES = {
    "added": "User added.",
    "deleted": "User deleted.",
    "reset": "Password reset. That user's other sessions have been signed out.",
    "changed": "Password changed. Your other sessions have been signed out.",
}


# ---------------------------------------------------------------- helpers
def store():
    return current_app.extensions["vcx_users"]


def lockout():
    return current_app.extensions["vcx_lockout"]


def secret():
    return current_app.extensions["vcx_secret"]


def set_session_cookie(response, user):
    response.set_cookie(
        config.SESSION_COOKIE, auth.make_token(user, secret()),
        max_age=config.SESSION_HOURS * 3600, path="/",
        httponly=True, samesite="Strict", secure=request.is_secure)
    return response


def clear_session_cookie(response):
    response.delete_cookie(config.SESSION_COOKIE, path="/", httponly=True,
                           samesite="Strict", secure=request.is_secure)
    return response


def safe_next(target):
    """Only allow a ?next= that is a path of this app, such as /cves?band=HIGH.
    Anything else (another site, //evil.com, javascript:, an unknown path) gives /."""
    if not target or len(target) > 2000 or not target.startswith("/") \
            or target.startswith("//") or "\\" in target \
            or any(ord(ch) < 32 for ch in target):
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return "/"
    if parts.path in ("/login", "/logout", "/setup"):
        return "/"
    try:
        current_app.url_map.bind("localhost").match(parts.path, method="GET")
    except HTTPException:
        return "/"
    return target


def wants_json():
    return request.path.startswith("/api/") or (
        request.accept_mimetypes.best == "application/json")


def same_origin():
    origin = request.headers.get("Origin")
    if not origin:
        return False
    return origin.rstrip("/") == f"{request.scheme}://{request.host}"


def is_local_request():
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.get("user") or g.user["role"] != "admin":
            if wants_json():
                return jsonify({"error": {"code": "forbidden",
                                          "message": "Admin role required."}}), 403
            return render_template("403.html"), 403
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- every request
def before_request():
    g.user = None

    # 1. CSRF. Skip when routing already failed (404/405): no view will run.
    if request.method not in SAFE_METHODS and request.routing_exception is None:
        if not same_origin():
            if wants_json():
                return jsonify({"error": {"code": "bad_origin",
                                          "message": "Cross-site request refused."}}), 403
            abort(403)

    if request.endpoint == "static":
        return None

    # 2. The REST API has its own key check (api.py) and answers 401 JSON.
    if request.path.startswith("/api/"):
        return None

    # 3. First run: nothing works until the first admin exists.
    if store().count() == 0:
        if request.endpoint == "auth.setup":
            return None
        return redirect(url_for("auth.setup"))

    # 4. Signed in?
    g.user = auth.read_token(request.cookies.get(config.SESSION_COOKIE), secret(), store())
    if g.user or request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if wants_json():
        return jsonify({"error": {"code": "not_signed_in",
                                  "message": "Sign in first."}}), 401
    nxt = request.full_path if request.query_string else request.path
    resp = redirect(url_for("auth.login", next=safe_next(nxt)))
    if request.cookies.get(config.SESSION_COOKIE):
        clear_session_cookie(resp)      # expired or revoked: drop it
    return resp


# ---------------------------------------------------------------- pages
@bp.route("/login", methods=["GET", "POST"])
def login():
    nxt = safe_next(request.values.get("next", ""))
    if g.user:
        return redirect(nxt)
    error = None
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        try:
            user = auth.check_login(store(), lockout(), username, request.form.get("password", ""))
        except auth.LoginError as exc:
            error = str(exc)
        else:
            return set_session_cookie(redirect(nxt), user)
    return render_template("login.html", error=error, username=username, next=nxt), \
        (401 if error else 200)


@bp.route("/logout", methods=["POST"])
def logout():
    return clear_session_cookie(redirect(url_for("auth.login")))


@bp.route("/setup", methods=["GET", "POST"])
def setup():
    if store().count() > 0:
        return redirect(url_for("auth.login"))
    # The first visitor becomes admin, so on a server other people can reach
    # (Render, the lab network) setup also needs VULNCHRONIX_SETUP_TOKEN.
    token = os.environ.get("VULNCHRONIX_SETUP_TOKEN", "")
    need_token = not is_local_request()
    blocked = need_token and not token
    error = None
    username = ""
    if request.method == "POST" and not blocked:
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if need_token and not hmac.compare_digest(
                request.form.get("setup_token", "").encode(), token.encode()):
            error = "Wrong setup token."
        elif password != request.form.get("confirm", ""):
            error = "The two passwords don't match."
        else:
            try:
                user = store().create_first_admin(username, password)
            except auth.AuthError as exc:
                error = str(exc)
            else:
                return set_session_cookie(redirect(url_for("dashboard")), user)
    return render_template("setup.html", error=error, username=username,
                           need_token=need_token, blocked=blocked), (400 if error else 200)


@bp.route("/account", methods=["GET", "POST"])
def account():
    error = None
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        if not auth.verify_password(current, g.user["hash"]):
            error = "Your current password is wrong."
        elif new != request.form.get("confirm", ""):
            error = "The two new passwords don't match."
        else:
            try:
                user = store().set_password(g.user["username"], new)
            except auth.AuthError as exc:
                error = str(exc)
            else:
                # This browser gets a fresh token with the new pwv; all others end.
                return set_session_cookie(redirect(url_for("auth.account", ok="changed")), user)
    return render_template("account.html", error=error,
                           ok=OK_MESSAGES.get(request.args.get("ok"))), (400 if error else 200)


@bp.route("/users")
@admin_required
def users():
    return render_template("users.html", users=store().all(), roles=auth.ROLES,
                           error=None, ok=OK_MESSAGES.get(request.args.get("ok")))


def _users_error(message):
    return render_template("users.html", users=store().all(), roles=auth.ROLES,
                           error=message, ok=None), 400


@bp.route("/users/add", methods=["POST"])
@admin_required
def users_add():
    try:
        store().create(request.form.get("username", ""), request.form.get("password", ""),
                       request.form.get("role", ""))
    except auth.AuthError as exc:
        return _users_error(str(exc))
    return redirect(url_for("auth.users", ok="added"))


@bp.route("/users/<username>/delete", methods=["POST"])
@admin_required
def users_delete(username):
    try:
        store().delete(username, acting_user=g.user["username"])
    except auth.AuthError as exc:
        return _users_error(str(exc))
    return redirect(url_for("auth.users", ok="deleted"))


@bp.route("/users/<username>/reset", methods=["POST"])
@admin_required
def users_reset(username):
    try:
        user = store().set_password(username, request.form.get("password", ""))
    except auth.AuthError as exc:
        return _users_error(str(exc))
    resp = redirect(url_for("auth.users", ok="reset"))
    if user["username"] == g.user["username"]:
        set_session_cookie(resp, user)      # keep the admin's own session alive
    return resp


# ---------------------------------------------------------------- wiring
def init_app(app, users_path=None, secret_path=None):
    app.extensions["vcx_users"] = auth.UserStore(users_path or config.USERS_PATH)
    # Render's free plan wipes data/ on every deploy: bring the admin back.
    auth.restore_admin_from_env(app.extensions["vcx_users"])
    app.extensions["vcx_lockout"] = auth.Lockout()
    app.extensions["vcx_secret"] = auth.load_secret(secret_path or config.SECRET_PATH)
    app.register_blueprint(bp)
    app.before_request(before_request)

    @app.errorhandler(403)
    def forbidden(_e):
        if wants_json():
            return jsonify({"error": {"code": "forbidden", "message": "Not allowed."}}), 403
        return render_template("403.html"), 403

    @app.context_processor
    def inject_user():
        return {"current_user": g.get("user")}
