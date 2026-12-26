"""Session-based authentication with role-based access control.

Roles: admin (everything + user management + delete scans), analyst (scan + read), viewer (read-only).
The first account ever registered becomes admin."""
import logging
import re
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend import database as db
from backend.security import ApiError, rate_limit

ROLES = ("admin", "analyst", "viewer")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD = 10
_DUMMY_HASH = generate_password_hash("timing-equaliser-not-a-real-password")

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")
admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


def public_user(u):
    return {k: u.get(k) for k in ("id", "username", "role", "active", "created_at", "last_login")} if u else None


def current_user():
    if "user" in g:
        return g.user
    uid = session.get("uid")
    user = db.get_user(user_id=uid) if uid else None
    if user and not user["active"]:
        session.clear()
        user = None
    g.user = user
    return user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            raise ApiError("Authentication required", 401, "unauthenticated")
        return fn(*args, **kwargs)
    return wrapper


def roles_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user()["role"] not in roles:
                raise ApiError("You do not have permission to perform this action", 403, "forbidden")
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def validate_credentials(username, password):
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise ApiError("Username must be 3-32 characters: letters, digits, '.', '_' or '-'", 400, "invalid_username")
    validate_password(password)


def validate_password(password):
    if not isinstance(password, str) or len(password) < MIN_PASSWORD or len(password) > 128:
        raise ApiError(f"Password must be {MIN_PASSWORD}-128 characters long", 400, "weak_password")
    if password.isdigit() or password.isalpha():
        raise ApiError("Password must mix letters with digits or symbols", 400, "weak_password")


def create_user(username, password, role):
    if role not in ROLES:
        raise ApiError("Invalid role", 400, "invalid_role")
    validate_credentials(username, password)
    try:
        return db.create_user(username, generate_password_hash(password), role)
    except sqlite3.IntegrityError:
        raise ApiError("That username is already taken", 409, "username_taken")


def _start_session(user_id):
    session.clear()  # prevents session fixation
    session.permanent = True
    session["uid"] = user_id
    db.update_user(user_id, last_login=datetime.now().strftime("%Y-%m-%d %H:%M:%S"))


def _body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Expected a JSON object body", 400, "invalid_json")
    return data


@auth_bp.get("/me")
def me():
    n = db.count_users()
    return jsonify(authenticated=bool(current_user()), user=public_user(current_user()),
                   registration_open=current_app.config["ALLOW_REGISTRATION"] or n == 0, first_user=n == 0)


@auth_bp.post("/register")
@rate_limit("register", "RATE_LIMIT_LOGIN_PER_MINUTE")
def register():
    data = _body()
    first = db.count_users() == 0
    if not first and not current_app.config["ALLOW_REGISTRATION"]:
        raise ApiError("Self-registration is disabled. Ask an administrator for an account.", 403, "registration_closed")
    default_role = current_app.config["DEFAULT_ROLE"] if current_app.config["DEFAULT_ROLE"] in ("analyst", "viewer") \
        else "analyst"
    uid = create_user(data.get("username"), data.get("password"), "admin" if first else default_role)
    _start_session(uid)
    return jsonify(user=public_user(db.get_user(user_id=uid))), 201


@auth_bp.post("/login")
@rate_limit("login", "RATE_LIMIT_LOGIN_PER_MINUTE")
def login():
    data = _body()
    username, password = str(data.get("username", ""))[:64], str(data.get("password", ""))[:128]
    user = db.get_user(username=username) if username else None
    ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)  # constant work either way
    if not user or not ok or not user["active"]:
        _log("login_failed")
        raise ApiError("Invalid username or password", 401, "invalid_credentials")
    _start_session(user["id"])
    _log("login", user["username"])
    return jsonify(user=public_user(db.get_user(user_id=user["id"])))


@auth_bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@auth_bp.post("/password")
@login_required
def change_password():
    data = _body()
    user = current_user()
    if not check_password_hash(user["password_hash"], str(data.get("current_password", ""))):
        raise ApiError("Current password is incorrect", 400, "invalid_credentials")
    validate_password(data.get("new_password"))
    db.update_user(user["id"], password_hash=generate_password_hash(data["new_password"]))
    return jsonify(ok=True)


@admin_bp.get("/users")
@roles_required("admin")
def users():
    return jsonify([public_user(u) for u in db.list_users()])


@admin_bp.post("/users")
@roles_required("admin")
def add_user():
    data = _body()
    uid = create_user(data.get("username"), data.get("password"), data.get("role", "analyst"))
    return jsonify(public_user(db.get_user(user_id=uid))), 201


@admin_bp.patch("/users/<int:user_id>")
@roles_required("admin")
def edit_user(user_id):
    data = _body()
    target = db.get_user(user_id=user_id)
    if not target:
        raise ApiError("User not found", 404, "not_found")
    fields = {}
    if "role" in data:
        if data["role"] not in ROLES:
            raise ApiError("Invalid role", 400, "invalid_role")
        fields["role"] = data["role"]
    if "active" in data:
        fields["active"] = 1 if data["active"] else 0
    demotes_admin = target["role"] == "admin" and target["active"] and (
        fields.get("role", "admin") != "admin" or fields.get("active", 1) == 0)
    if demotes_admin and db.count_admins() <= 1:
        raise ApiError("At least one active administrator is required", 400, "last_admin")
    db.update_user(user_id, **fields)
    return jsonify(public_user(db.get_user(user_id=user_id)))


def _log(event, user=None):
    logging.getLogger("trojanscan").info(event, extra={"event": event, "user": user})


def init_auth(app):
    app.permanent_session_lifetime = timedelta(hours=app.config["SESSION_LIFETIME_HOURS"])
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
