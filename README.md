# MFA Login System

[🚀 **Live Dashboard**](https://mfa-app-system-w3fyh8r6yrmhhtptahhrzc.streamlit.app)

[![MFA Login System CI](https://github.com/shivling-jangam/mfa-login-system/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/mfa-login-system/actions/workflows/ci.yml)

A security-engineering portfolio project: a login service with Argon2id password hashing, TOTP
multi-factor authentication, single-use recovery codes, account lockout, expiring sessions and an
audit log, plus a password strength checker and generator. It has a FastAPI service, SQLite storage
and a Streamlit demo. It is a learning project, not a certified or audited authentication product.

## Architecture
```text
register -> password policy -> Argon2id hash -> users table
login    -> verify password -> (MFA on?) -> challenge token -> TOTP or recovery code -> session token
sessions, challenges, recovery codes and the audit log live in SQLite; TOTP secrets are Fernet-encrypted
```

## Security design
| Area | What it does |
|---|---|
| Passwords | Argon2id (library defaults), min 12 and max 128 characters, common-password and sequence checks, no username inside; rehash on login if parameters change |
| TOTP | RFC 6238 (6 digits, 30 s) via `pyotp`; +/-1 step clock drift; a used step cannot be replayed |
| Secrets at rest | TOTP secrets encrypted with Fernet; recovery codes stored only as salted SHA-256 hashes |
| Recovery codes | 8 random 48-bit codes, shown once, each usable once |
| Sessions | Random 256-bit bearer tokens stored only as hashes; 30-minute expiry; revoked on password change, MFA enable or disable |
| Brute force | 5 consecutive failures (password or MFA) lock the account for 15 minutes; a correct password does not reset the counter while MFA is pending |
| Enumeration | Same error and a dummy hash check for unknown users; MFA challenge tokens expire in 5 minutes and allow 5 attempts |
| Logging | Audit log of events only; never passwords, codes or secrets; usernames sanitised |
| API | Generic errors, `Cache-Control: no-store`, input length limits, parameterised SQL |

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
uvicorn app.api:app --reload                    # API, docs at /docs
python -m streamlit run dashboard/app.py        # demo UI with QR enrolment
python -m app.cli generate --length 24          # password generator
```
First run creates `data/auth.db` and `data/secret.key` (owner-only permissions, git-ignored). For anything beyond local
practice set your own key instead: `export MFA_ENCRYPTION_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")`.
Losing the key makes stored TOTP secrets unreadable.

## API
| Method | Path | Purpose |
|---|---|---|
| POST | /register | `{"username", "password"}` |
| POST | /login | Returns a session token, or `mfa_required` with a short-lived `mfa_token` |
| POST | /login/mfa | `{"mfa_token", "code"}` with a 6-digit code or a recovery code |
| POST | /logout, GET /me, GET /audit | Session (Bearer token) |
| POST | /mfa/setup, /mfa/enable, /mfa/disable | Enrol with an authenticator app, confirm with a code, disable (needs password and code) |
| POST | /password/change | Needs the current password; signs out all sessions |
| POST | /password/check, GET /password/generate | Offline strength check and generator |

```bash
curl -s -X POST http://127.0.0.1:8000/register -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"correct-horse-Battery-9"}'
curl -s -X POST http://127.0.0.1:8000/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"correct-horse-Battery-9"}'
curl -s -X POST http://127.0.0.1:8000/mfa/setup -H "Authorization: Bearer TOKEN"
```

## Limitations
- No HTTPS in the app: run it behind a TLS-terminating proxy. Tokens sent over plain HTTP can be stolen.
- No per-IP rate limiting (only per-account lockout), so an attacker can lock a known user out (denial of service). Add IP throttling at a proxy.
- The lockout response (429) reveals that an account exists. Registration reveals taken usernames.
- No email verification, password reset, device trust, WebAuthn or admin role. Locked-out MFA users without recovery codes need manual database help.
- The strength score is a rough estimate. It does not check breach lists and overrates famous phrases such as "correct horse battery staple".
- The encryption key sits next to the database by default; use an environment variable or a secrets manager for real use.
- Single SQLite file with no migrations. Not load tested. Not independently audited.
- Verified on Linux with Python 3.12 only; not yet tested on macOS.

## Future improvements
WebAuthn/passkeys, IP rate limiting, password reset by email, breach-list checks (k-anonymity API), HTTPS reverse-proxy example, schema migrations.

## Dashboard Screenshots

### Dashboard Overview
![Dashboard overview](docs/images/dashboard-overview.png)

### Account and MFA
![Account and MFA](docs/images/mfa-account.png)

### Password Tools
![Password tools](docs/images/password-tools.png)


## 👨‍💻 Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [@shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)

Built as a hands-on cybersecurity portfolio project to demonstrate secure authentication, MFA implementation, and security engineering fundamentals.
