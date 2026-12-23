import pyotp

from tests.conftest import GOOD


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def register_login(client, name="alice"):
    assert client.post("/register", json={"username": name, "password": GOOD}).status_code == 201
    return client.post("/login", json={"username": name, "password": GOOD}).json()["token"]


def test_health_and_security_headers(client):
    response = client.get("/health")
    assert response.json() == {"status": "healthy"}
    assert response.headers["Cache-Control"] == "no-store" and response.headers["X-Content-Type-Options"] == "nosniff"


def test_registration_errors(client):
    assert client.post("/register", json={"username": "alice", "password": "short"}).status_code == 400
    assert client.post("/register", json={"username": "a b", "password": GOOD}).status_code == 400
    assert client.post("/register", json={"username": "alice"}).status_code == 422
    assert client.post("/register", json={"username": "alice", "password": "x" * 300}).status_code == 422
    register_login(client)
    assert client.post("/register", json={"username": "alice", "password": GOOD}).status_code == 409


def test_login_errors_are_uniform(client):
    register_login(client)
    bad = [client.post("/login", json={"username": u, "password": p}) for u, p in
           [("alice", "wrong-password-123"), ("nobody", GOOD)]]
    assert [r.status_code for r in bad] == [401, 401] and bad[0].json() == bad[1].json()


def test_lockout_returns_429_with_retry_after(client):
    register_login(client)
    for _ in range(5):
        client.post("/login", json={"username": "alice", "password": "wrong-password-123"})
    response = client.post("/login", json={"username": "alice", "password": GOOD})
    assert response.status_code == 429 and "Retry-After" in response.headers


def test_protected_routes_require_a_valid_token(client):
    for method, path in [("get", "/me"), ("post", "/logout"), ("post", "/mfa/setup"), ("get", "/audit")]:
        assert getattr(client, method)(path).status_code == 401
        assert getattr(client, method)(path, headers=auth("bogus")).status_code == 401


def test_full_mfa_flow(client, clock):
    token = register_login(client)
    assert client.get("/me", headers=auth(token)).json() == {"username": "alice", "mfa_enabled": False, "mfa_verified": False}
    setup = client.post("/mfa/setup", headers=auth(token)).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    enabled = client.post("/mfa/enable", json={"code": pyotp.TOTP(setup["secret"]).at(clock())}, headers=auth(token)).json()
    assert len(enabled["recovery_codes"]) == 8
    challenge = client.post("/login", json={"username": "alice", "password": GOOD}).json()
    assert challenge["status"] == "mfa_required" and "token" not in challenge
    clock.advance(30)
    done = client.post("/login/mfa", json={"mfa_token": challenge["mfa_token"],
                                           "code": pyotp.TOTP(setup["secret"]).at(clock())}).json()
    assert client.get("/me", headers=auth(done["token"])).json()["mfa_verified"] is True
    assert client.post("/login/mfa", json={"mfa_token": challenge["mfa_token"], "code": "000000"}).status_code == 401
    assert client.post("/mfa/disable", json={"password": GOOD, "code": enabled["recovery_codes"][0]},
                       headers=auth(done["token"])).json() == {"status": "disabled"}
    assert client.post("/login", json={"username": "alice", "password": GOOD}).json()["status"] == "ok"


def test_logout_password_change_and_audit(client):
    token = register_login(client)
    assert client.get("/audit", headers=auth(token)).json()["events"][0]["event"] == "login_success"
    assert client.post("/password/change", json={"current_password": GOOD, "new_password": "another-Strong-pass-77"},
                       headers=auth(token)).status_code == 200
    assert client.get("/me", headers=auth(token)).status_code == 401
    token = client.post("/login", json={"username": "alice", "password": "another-Strong-pass-77"}).json()["token"]
    assert client.post("/logout", headers=auth(token)).status_code == 200
    assert client.get("/me", headers=auth(token)).status_code == 401


def test_password_tools(client):
    assert client.post("/password/check", json={"password": "password1234"}).json()["ok"] is False
    assert client.post("/password/check", json={"password": GOOD, "username": "bob"}).json()["ok"] is True
    generated = client.get("/password/generate?length=24").json()["password"]
    assert len(generated) == 24
    assert client.get("/password/generate?length=5").status_code == 422
