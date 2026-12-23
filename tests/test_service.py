import sqlite3

import pyotp
import pytest

from app.service import (CHALLENGE_SECONDS, LOCK_SECONDS, MAX_FAILURES, SESSION_SECONDS, AuthError,
                         ConflictError, LockedError, ValidationError)
from tests.conftest import GOOD


def make_user(service, name="alice", password=GOOD):
    service.register(name, password)
    return service.login(name, password)["token"]


def enroll(service, clock, name="alice"):
    """Register, log in and enable MFA. Returns (secret, recovery_codes, session_token)."""
    token = make_user(service, name)
    user = service.session_user(token)
    secret = service.setup_mfa(user["id"])["secret"]
    codes = service.enable_mfa(user["id"], _code(secret, clock), token)
    return secret, codes, token


def _code(secret, clock, offset=0):
    return pyotp.TOTP(secret).at(clock() + offset * 30)


def test_register_validation_and_duplicates(service):
    for bad in (None, "", "ab", "has space", "x" * 33, "bad/slash"):
        with pytest.raises(ValidationError):
            service.register(bad, GOOD)
    with pytest.raises(ValidationError):
        service.register("alice", "password1234")
    with pytest.raises(ValidationError):
        service.register("alice", "alice-Secret-9999")
    service.register("Alice", GOOD)
    with pytest.raises(ConflictError):
        service.register("alice", GOOD)


def test_password_is_hashed_with_argon2id(service):
    service.register("alice", GOOD)
    row = sqlite3.connect(service.db_path).execute("SELECT password_hash FROM users").fetchone()[0]
    assert row.startswith("$argon2id$") and GOOD not in row


def test_login_success_and_uniform_failures(service):
    service.register("alice", GOOD)
    assert service.login("alice", GOOD)["status"] == "ok"
    messages = set()
    for name, pw in [("alice", "wrong-password-123"), ("nobody", GOOD), ("alice", None), (None, GOOD)]:
        with pytest.raises(AuthError) as caught:
            service.login(name, pw)
        messages.add(str(caught.value))
    assert messages == {"Invalid credentials."}


def test_lockout_and_expiry(service, clock):
    service.register("alice", GOOD)
    for _ in range(MAX_FAILURES):
        with pytest.raises(AuthError):
            service.login("alice", "wrong-password-123")
    with pytest.raises(LockedError):
        service.login("alice", GOOD)  # correct password is refused while locked
    clock.advance(LOCK_SECONDS + 1)
    assert service.login("alice", GOOD)["status"] == "ok"
    events = [e["event"] for e in service.audit_events(1)]
    assert "account_locked" in events


def test_success_resets_failure_counter(service):
    service.register("alice", GOOD)
    for _ in range(MAX_FAILURES - 1):
        with pytest.raises(AuthError):
            service.login("alice", "wrong-password-123")
    service.login("alice", GOOD)
    for _ in range(MAX_FAILURES - 1):
        with pytest.raises(AuthError):
            service.login("alice", "wrong-password-123")
    assert service.login("alice", GOOD)["status"] == "ok"


def test_session_expiry_and_logout(service, clock):
    token = make_user(service)
    assert service.session_user(token)["username"] == "alice"
    assert service.session_user("not-a-token") is None and service.session_user(None) is None
    service.logout(token)
    assert service.session_user(token) is None
    token = service.login("alice", GOOD)["token"]
    clock.advance(SESSION_SECONDS + 1)
    assert service.session_user(token) is None


def test_mfa_setup_enable_and_login_flow(service, clock):
    secret, codes, token = enroll(service, clock)
    assert len(codes) == 8 and all(len(c) == 13 and c[6] == "-" for c in codes)
    assert service.session_user(token)["mfa_verified"] is True
    challenge = service.login("alice", GOOD)
    assert challenge["status"] == "mfa_required" and "token" not in challenge
    clock.advance(31)
    result = service.verify_mfa(challenge["mfa_token"], _code(secret, clock))
    assert result["status"] == "ok" and service.session_user(result["token"])["mfa_verified"] is True


def test_secret_encrypted_and_recovery_codes_hashed_at_rest(service, clock):
    secret, codes, _ = enroll(service, clock)
    raw = sqlite3.connect(service.db_path)
    stored = raw.execute("SELECT totp_secret_enc FROM users").fetchone()[0]
    assert secret not in stored
    dump = " ".join(str(r) for r in raw.execute("SELECT * FROM recovery_codes").fetchall())
    assert all(c.replace("-", "") not in dump for c in codes)


def test_wrong_enable_code_and_setup_conflicts(service, clock):
    token = make_user(service)
    user = service.session_user(token)
    with pytest.raises(ValidationError):
        service.enable_mfa(user["id"], "123456", token)
    secret = service.setup_mfa(user["id"])["secret"]
    with pytest.raises(AuthError):
        service.enable_mfa(user["id"], "000000" if _code(secret, clock) != "000000" else "111111", token)
    service.enable_mfa(user["id"], _code(secret, clock), token)
    with pytest.raises(ConflictError):
        service.setup_mfa(user["id"])


def test_totp_replay_and_wrong_codes_rejected(service, clock):
    secret, _, token = enroll(service, clock)
    clock.advance(30)
    code = _code(secret, clock)
    first = service.verify_mfa(service.login("alice", GOOD)["mfa_token"], code)
    assert first["status"] == "ok"
    with pytest.raises(AuthError):  # same code cannot be used twice
        service.verify_mfa(service.login("alice", GOOD)["mfa_token"], code)
    with pytest.raises(AuthError):
        service.verify_mfa(service.login("alice", GOOD)["mfa_token"], "abcdef")


def test_totp_clock_drift_window(service, clock):
    secret, _, _ = enroll(service, clock)
    clock.advance(61)
    assert service.verify_mfa(service.login("alice", GOOD)["mfa_token"], _code(secret, clock, -1))["status"] == "ok"


def test_totp_code_outside_window_rejected(service, clock):
    secret, _, _ = enroll(service, clock)
    clock.advance(130)
    with pytest.raises(AuthError):  # three steps old: newer than the last used step but outside the window
        service.verify_mfa(service.login("alice", GOOD)["mfa_token"], _code(secret, clock, -3))


def test_recovery_code_single_use(service, clock):
    _, codes, _ = enroll(service, clock)
    token = service.login("alice", GOOD)["mfa_token"]
    assert service.verify_mfa(token, codes[0].upper())["status"] == "ok"
    with pytest.raises(AuthError):
        service.verify_mfa(service.login("alice", GOOD)["mfa_token"], codes[0])
    assert service.verify_mfa(service.login("alice", GOOD)["mfa_token"], codes[1].replace("-", " "))["status"] == "ok"
    assert "recovery_code_used" in [e["event"] for e in service.audit_events(1)]


def test_challenge_expiry_attempts_and_single_use(service, clock):
    secret, _, _ = enroll(service, clock)
    expired = service.login("alice", GOOD)["mfa_token"]
    clock.advance(CHALLENGE_SECONDS + 1)
    with pytest.raises(AuthError):
        service.verify_mfa(expired, _code(secret, clock))
    token = service.login("alice", GOOD)["mfa_token"]
    for _ in range(MAX_FAILURES - 1):
        with pytest.raises(AuthError):
            service.verify_mfa(token, "000000")
    with pytest.raises((AuthError, LockedError)):
        service.verify_mfa(token, "000000")
    with pytest.raises((AuthError, LockedError)):
        service.verify_mfa(token, _code(secret, clock))  # challenge is gone or account locked
    for bad in (None, 5, ""):
        with pytest.raises(AuthError):
            service.verify_mfa(bad, "123456")


def test_password_success_does_not_reset_counter_when_mfa_enabled(service, clock):
    secret, _, _ = enroll(service, clock)
    for _ in range(MAX_FAILURES - 1):
        token = service.login("alice", GOOD)["mfa_token"]
        with pytest.raises(AuthError):
            service.verify_mfa(token, "000000")
    token = service.login("alice", GOOD)["mfa_token"]
    with pytest.raises(AuthError):
        service.verify_mfa(token, "000000")
    with pytest.raises(LockedError):
        service.login("alice", GOOD)


def test_enable_revokes_other_sessions(service, clock):
    other = make_user(service)
    token = service.login("alice", GOOD)["token"]
    user = service.session_user(token)
    secret = service.setup_mfa(user["id"])["secret"]
    service.enable_mfa(user["id"], _code(secret, clock), token)
    assert service.session_user(other) is None and service.session_user(token) is not None


def test_disable_mfa_needs_password_and_code(service, clock):
    secret, codes, token = enroll(service, clock)
    user = service.session_user(token)
    with pytest.raises(AuthError):
        service.disable_mfa(user["id"], "wrong-password-123", codes[0])
    with pytest.raises(AuthError):
        service.disable_mfa(user["id"], GOOD, "000000")
    service.disable_mfa(user["id"], GOOD, codes[0])
    assert service.session_user(token) is None
    assert service.login("alice", GOOD)["status"] == "ok"
    with pytest.raises(ValidationError):
        service.disable_mfa(user["id"], GOOD, codes[1])


def test_change_password_revokes_sessions(service):
    token = make_user(service)
    user = service.session_user(token)
    with pytest.raises(AuthError):
        service.change_password(user["id"], "wrong-password-123", "another-Strong-pass-77")
    with pytest.raises(ValidationError):
        service.change_password(user["id"], GOOD, "password1234")
    service.change_password(user["id"], GOOD, "another-Strong-pass-77")
    assert service.session_user(token) is None
    with pytest.raises(AuthError):
        service.login("alice", GOOD)
    assert service.login("alice", "another-Strong-pass-77")["status"] == "ok"


def test_audit_log_contents_are_safe(service, clock):
    secret, codes, token = enroll(service, clock)
    with pytest.raises(AuthError):
        service.login("alice", "wrong-password-123")
    text = " ".join(f"{e['event']} {e['detail']}" for e in service.audit_events(1, 200))
    assert {"registered", "login_success", "mfa_enabled", "login_failed"} <= set(e["event"] for e in service.audit_events(1, 200))
    assert GOOD not in text and secret not in text and "wrong-password" not in text
    with pytest.raises(AuthError):
        service.login("evil\nname; DROP TABLE users", GOOD)
    row = sqlite3.connect(service.db_path).execute("SELECT username, event FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert row == ("?", "login_failed")


def test_rehash_on_login_when_parameters_change(service):
    from argon2 import PasswordHasher
    service.register("alice", GOOD)
    service.hasher = PasswordHasher(time_cost=2, memory_cost=8, parallelism=1)
    service.login("alice", GOOD)
    stored = sqlite3.connect(service.db_path).execute("SELECT password_hash FROM users").fetchone()[0]
    assert "t=2" in stored
