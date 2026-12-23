"""Authentication service: Argon2id passwords, TOTP MFA, recovery codes, sessions, lockout, audit."""

import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import closing

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.db import connect
from app.passwords import check_password

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
MAX_FAILURES = 5
LOCK_SECONDS = 900
SESSION_SECONDS = 1800
CHALLENGE_SECONDS = 300
CHALLENGE_ATTEMPTS = 5
RECOVERY_CODE_COUNT = 8
TOTP_PERIOD = 30


class AuthError(Exception):
    """Authentication failed. The message is safe to show to the client."""


class LockedError(Exception):
    """Account temporarily locked after repeated failures."""


class ConflictError(Exception):
    pass


class ValidationError(ValueError):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _norm_recovery(code: str) -> str:
    return re.sub(r"[\s-]", "", code.lower())


class AuthService:
    def __init__(self, db_path, key: bytes, hasher: PasswordHasher | None = None,
                 clock=time.time, issuer: str = "MFA Login Demo"):
        self.db_path, self.clock, self.issuer = db_path, clock, issuer
        self.fernet = Fernet(key)
        self.hasher = hasher or PasswordHasher()  # argon2id with library defaults
        self._dummy_hash = self.hasher.hash("not-a-real-password-used-for-timing")

    # ---------- helpers ----------
    def _conn(self):
        return closing(connect(self.db_path))

    @staticmethod
    def _clean_name(username: object) -> str:
        return username.strip().lower() if isinstance(username, str) else ""

    def _audit(self, conn, user_id, username, event, detail=""):
        safe = username if USERNAME_RE.match(username or "") else "?"
        conn.execute("INSERT INTO audit (ts, user_id, username, event, detail) VALUES (?,?,?,?,?)",
                     (self.clock(), user_id, safe, event, detail[:200]))

    def _user(self, conn, username):
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def _register_failure(self, conn, user, event):
        failures = user["failed_count"] + 1
        if failures >= MAX_FAILURES:
            conn.execute("UPDATE users SET failed_count = 0, locked_until = ? WHERE id = ?",
                         (self.clock() + LOCK_SECONDS, user["id"]))
            self._audit(conn, user["id"], user["username"], event)
            self._audit(conn, user["id"], user["username"], "account_locked")
        else:
            conn.execute("UPDATE users SET failed_count = ? WHERE id = ?", (failures, user["id"]))
            self._audit(conn, user["id"], user["username"], event)

    def _new_session(self, conn, user_id, mfa_verified):
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO sessions (token_hash, user_id, expires_at, mfa_verified) VALUES (?,?,?,?)",
                     (_sha(token), user_id, self.clock() + SESSION_SECONDS, int(mfa_verified)))
        return token

    def _purge(self, conn):
        now = self.clock()
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        conn.execute("DELETE FROM challenges WHERE expires_at <= ?", (now,))

    def _verify_password(self, user, password) -> bool:
        try:
            self.hasher.verify(user["password_hash"], password)
            return True
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    def _verify_totp(self, secret: str, code: str, last_step: int):
        """Return the matched time step (greater than last_step) or None. Allows +/-1 step of clock drift."""
        totp, current = pyotp.TOTP(secret), int(self.clock() // TOTP_PERIOD)
        for step in (current - 1, current, current + 1):
            if step > last_step and hmac.compare_digest(totp.at(step * TOTP_PERIOD), code):
                return step
        return None

    def _second_factor(self, conn, user, code) -> bool:
        """Check a TOTP or recovery code, consuming it on success."""
        if not isinstance(code, str) or not user["totp_secret_enc"]:
            return False
        code = code.strip()
        if re.fullmatch(r"\d{6}", code):
            secret = self.fernet.decrypt(user["totp_secret_enc"].encode()).decode()
            step = self._verify_totp(secret, code, user["totp_last_step"])
            if step is None:
                return False
            conn.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user["id"]))
            return True
        normalized = _norm_recovery(code)
        if not re.fullmatch(r"[0-9a-f]{12}", normalized):
            return False
        for row in conn.execute("SELECT id, salt, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                                (user["id"],)).fetchall():
            if hmac.compare_digest(_sha(row["salt"] + normalized), row["code_hash"]):
                conn.execute("UPDATE recovery_codes SET used_at = ? WHERE id = ?", (self.clock(), row["id"]))
                self._audit(conn, user["id"], user["username"], "recovery_code_used")
                return True
        return False

    # ---------- registration and login ----------
    def register(self, username, password) -> None:
        name = self._clean_name(username)
        if not USERNAME_RE.match(name):
            raise ValidationError("Username must be 3-32 characters: letters, digits, dot, underscore or hyphen.")
        result = check_password(password, name)
        if not result["ok"]:
            raise ValidationError(" ".join(result["issues"]))
        password_hash = self.hasher.hash(password)
        try:
            with self._conn() as conn, conn:
                cursor = conn.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                                      (name, password_hash, self.clock()))
                self._audit(conn, cursor.lastrowid, name, "registered")
        except sqlite3.IntegrityError:
            raise ConflictError("Username is not available.")

    def login(self, username, password) -> dict:
        name = self._clean_name(username)
        if not isinstance(password, str):
            raise AuthError("Invalid credentials.")
        error = None
        with self._conn() as conn, conn:
            self._purge(conn)
            user = self._user(conn, name)
            if user is None:
                try:
                    self.hasher.verify(self._dummy_hash, password)  # equalise timing
                except (VerifyMismatchError, VerificationError, InvalidHashError):
                    pass
                self._audit(conn, None, name, "login_failed", "unknown user")
                error = AuthError("Invalid credentials.")
            elif user["locked_until"] > self.clock():
                raise LockedError()
            elif not self._verify_password(user, password):
                self._register_failure(conn, user, "login_failed")
                error = AuthError("Invalid credentials.")
            elif user["mfa_enabled"]:
                token = secrets.token_urlsafe(32)
                conn.execute("INSERT INTO challenges (token_hash, user_id, expires_at) VALUES (?,?,?)",
                             (_sha(token), user["id"], self.clock() + CHALLENGE_SECONDS))
                self._audit(conn, user["id"], name, "password_ok_mfa_required")
                return {"status": "mfa_required", "mfa_token": token, "expires_in": CHALLENGE_SECONDS}
            else:
                if self.hasher.check_needs_rehash(user["password_hash"]):
                    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                                 (self.hasher.hash(password), user["id"]))
                conn.execute("UPDATE users SET failed_count = 0 WHERE id = ?", (user["id"],))
                token = self._new_session(conn, user["id"], False)
                self._audit(conn, user["id"], name, "login_success")
                return {"status": "ok", "token": token, "mfa_enabled": False, "expires_in": SESSION_SECONDS}
        raise error

    def verify_mfa(self, mfa_token, code) -> dict:
        if not isinstance(mfa_token, str) or not isinstance(code, str):
            raise AuthError("Invalid or expired code.")
        error = None
        with self._conn() as conn, conn:
            self._purge(conn)
            challenge = conn.execute("SELECT * FROM challenges WHERE token_hash = ?", (_sha(mfa_token),)).fetchone()
            if challenge is None:
                raise AuthError("Invalid or expired code.")
            user = conn.execute("SELECT * FROM users WHERE id = ?", (challenge["user_id"],)).fetchone()
            if user["locked_until"] > self.clock():
                raise LockedError()
            if self._second_factor(conn, user, code):
                conn.execute("DELETE FROM challenges WHERE token_hash = ?", (challenge["token_hash"],))
                conn.execute("UPDATE users SET failed_count = 0 WHERE id = ?", (user["id"],))
                token = self._new_session(conn, user["id"], True)
                self._audit(conn, user["id"], user["username"], "login_success", "mfa")
                return {"status": "ok", "token": token, "mfa_enabled": True, "expires_in": SESSION_SECONDS}
            if challenge["attempts"] + 1 >= CHALLENGE_ATTEMPTS:
                conn.execute("DELETE FROM challenges WHERE token_hash = ?", (challenge["token_hash"],))
            else:
                conn.execute("UPDATE challenges SET attempts = attempts + 1 WHERE token_hash = ?",
                             (challenge["token_hash"],))
            self._register_failure(conn, user, "mfa_failed")
            error = AuthError("Invalid or expired code.")
        raise error

    def session_user(self, token) -> dict | None:
        if not isinstance(token, str) or not token:
            return None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT u.id, u.username, u.mfa_enabled, s.mfa_verified FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ? AND s.expires_at > ?", (_sha(token), self.clock())).fetchone()
        return {"id": row["id"], "username": row["username"], "mfa_enabled": bool(row["mfa_enabled"]),
                "mfa_verified": bool(row["mfa_verified"])} if row else None

    def logout(self, token) -> None:
        with self._conn() as conn, conn:
            row = conn.execute("SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id "
                               "WHERE s.token_hash = ?", (_sha(token),)).fetchone()
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_sha(token),))
            if row:
                self._audit(conn, row["id"], row["username"], "logout")

    # ---------- MFA management ----------
    def setup_mfa(self, user_id: int) -> dict:
        with self._conn() as conn, conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if user["mfa_enabled"]:
                raise ConflictError("MFA is already enabled.")
            secret = pyotp.random_base32()
            conn.execute("UPDATE users SET pending_secret_enc = ? WHERE id = ?",
                         (self.fernet.encrypt(secret.encode()).decode(), user_id))
            self._audit(conn, user_id, user["username"], "mfa_setup_started")
        uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name=self.issuer)
        return {"secret": secret, "otpauth_uri": uri}

    def enable_mfa(self, user_id: int, code, token: str) -> list[str]:
        error, codes = None, []
        with self._conn() as conn, conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user["pending_secret_enc"]:
                raise ValidationError("Start MFA setup first.")
            secret = self.fernet.decrypt(user["pending_secret_enc"].encode()).decode()
            step = self._verify_totp(secret, code, 0) if isinstance(code, str) and re.fullmatch(r"\d{6}", code.strip()) else None
            if step is None:
                self._register_failure(conn, user, "mfa_enable_failed")
                error = AuthError("Invalid code.")
            else:
                conn.execute("UPDATE users SET mfa_enabled = 1, totp_secret_enc = ?, pending_secret_enc = NULL, "
                             "totp_last_step = ?, failed_count = 0 WHERE id = ?",
                             (user["pending_secret_enc"], step, user_id))
                conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
                for _ in range(RECOVERY_CODE_COUNT):
                    raw, salt = secrets.token_hex(6), secrets.token_hex(8)
                    conn.execute("INSERT INTO recovery_codes (user_id, salt, code_hash) VALUES (?,?,?)",
                                 (user_id, salt, _sha(salt + raw)))
                    codes.append(f"{raw[:6]}-{raw[6:]}")
                conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, _sha(token)))
                conn.execute("UPDATE sessions SET mfa_verified = 1 WHERE token_hash = ?", (_sha(token),))
                self._audit(conn, user_id, user["username"], "mfa_enabled")
        if error:
            raise error
        return codes

    def disable_mfa(self, user_id: int, password, code) -> None:
        error = None
        with self._conn() as conn, conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not user["mfa_enabled"]:
                raise ValidationError("MFA is not enabled.")
            if not isinstance(password, str) or not self._verify_password(user, password) \
                    or not self._second_factor(conn, user, code):
                self._register_failure(conn, user, "mfa_disable_failed")
                error = AuthError("Invalid credentials.")
            else:
                conn.execute("UPDATE users SET mfa_enabled = 0, totp_secret_enc = NULL, pending_secret_enc = NULL, "
                             "totp_last_step = 0, failed_count = 0 WHERE id = ?", (user_id,))
                conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                self._audit(conn, user_id, user["username"], "mfa_disabled")
        if error:
            raise error

    def change_password(self, user_id: int, current, new) -> None:
        error = None
        with self._conn() as conn, conn:
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not isinstance(current, str) or not self._verify_password(user, current):
                self._register_failure(conn, user, "password_change_failed")
                error = AuthError("Invalid credentials.")
            else:
                result = check_password(new, user["username"])
                if not result["ok"]:
                    raise ValidationError(" ".join(result["issues"]))
                conn.execute("UPDATE users SET password_hash = ?, failed_count = 0 WHERE id = ?",
                             (self.hasher.hash(new), user_id))
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
                self._audit(conn, user_id, user["username"], "password_changed")
        if error:
            raise error

    def audit_events(self, user_id: int, limit: int = 50) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT ts, event, detail FROM audit WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                                (user_id, max(1, min(limit, 200)))).fetchall()
        return [dict(r) for r in rows]
