from tests.conftest import ADMIN, CSRF, login, register


def test_first_user_is_admin_then_analyst(app):
    a, b = app.test_client(), app.test_client()
    assert register(a, **ADMIN).get_json()["user"]["role"] == "admin"
    assert register(b, "second.user", "Second-Pass-1").get_json()["user"]["role"] == "analyst"


def test_me_reports_session(client):
    me = client.get("/api/auth/me").get_json()
    assert me["authenticated"] is False and me["first_user"] is True and me["registration_open"] is True
    register(client, **ADMIN)
    me = client.get("/api/auth/me").get_json()
    assert me["authenticated"] and me["user"]["username"] == ADMIN["username"] and "password_hash" not in me["user"]


def test_password_and_username_policy(client):
    assert register(client, "ab", "Valid-Pass-1").status_code == 400
    assert register(client, "bad name!", "Valid-Pass-1").status_code == 400
    assert register(client, "gooduser", "short1").get_json()["code"] == "weak_password"
    assert register(client, "gooduser", "onlyletterslong").get_json()["code"] == "weak_password"
    assert register(client, "gooduser", "Valid-Pass-1").status_code == 201


def test_duplicate_username(app):
    register(app.test_client(), **ADMIN)
    r = register(app.test_client(), ADMIN["username"].upper(), "Other-Pass-1")
    assert r.status_code == 409


def test_login_logout_and_generic_errors(app):
    register(app.test_client(), **ADMIN)
    c = app.test_client()
    bad_user = login(c, "ghost", "whatever-123").get_json()
    bad_pass = login(c, ADMIN["username"], "wrong-pass-123").get_json()
    assert bad_user["error"] == bad_pass["error"] == "Invalid username or password"
    assert login(c, **ADMIN).status_code == 200
    assert c.get("/api/scans").status_code == 200
    assert c.post("/api/auth/logout", headers=CSRF).status_code == 200
    assert c.get("/api/scans").status_code == 401


def test_session_cookie_flags(client):
    r = register(client, **ADMIN)
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_registration_can_be_closed(make_app):
    app = make_app(ALLOW_REGISTRATION=False)
    assert register(app.test_client(), **ADMIN).status_code == 201   # bootstrap admin still allowed
    r = register(app.test_client(), "late.user", "Late-Pass-12")
    assert r.status_code == 403 and r.get_json()["code"] == "registration_closed"


def test_change_password(admin_client, app):
    r = admin_client.post("/api/auth/password", json={"current_password": "wrong", "new_password": "New-Pass-123"}, headers=CSRF)
    assert r.status_code == 400
    r = admin_client.post("/api/auth/password", json={"current_password": ADMIN["password"], "new_password": "New-Pass-123"}, headers=CSRF)
    assert r.status_code == 200
    assert login(app.test_client(), ADMIN["username"], "New-Pass-123").status_code == 200


def test_admin_user_management(admin_client, app):
    r = admin_client.post("/api/admin/users", json={"username": "ops.analyst", "password": "Ops-Pass-123", "role": "viewer"}, headers=CSRF)
    assert r.status_code == 201
    uid = r.get_json()["id"]
    assert admin_client.patch(f"/api/admin/users/{uid}", json={"role": "analyst"}, headers=CSRF).get_json()["role"] == "analyst"
    assert admin_client.patch(f"/api/admin/users/{uid}", json={"role": "root"}, headers=CSRF).status_code == 400
    admin_client.patch(f"/api/admin/users/{uid}", json={"active": False}, headers=CSRF)
    assert login(app.test_client(), "ops.analyst", "Ops-Pass-123").status_code == 401   # disabled account
    assert len(admin_client.get("/api/admin/users").get_json()) == 2


def test_last_admin_cannot_be_removed(admin_client):
    me = admin_client.get("/api/auth/me").get_json()["user"]
    r = admin_client.patch(f"/api/admin/users/{me['id']}", json={"role": "viewer"}, headers=CSRF)
    assert r.status_code == 400 and r.get_json()["code"] == "last_admin"


def test_non_admin_cannot_manage_users(app):
    register(app.test_client(), **ADMIN)
    analyst = app.test_client()
    register(analyst, "plain.analyst", "Plain-Pass-12")
    assert analyst.get("/api/admin/users").status_code == 403


def test_invalid_json_body(client):
    r = client.post("/api/auth/login", data="not json", headers={**CSRF, "Content-Type": "application/json"})
    assert r.status_code == 400 and r.get_json()["code"] == "invalid_json"
