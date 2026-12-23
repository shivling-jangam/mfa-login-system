"""FastAPI service. Opaque bearer tokens; generic errors; no secrets in logs or responses beyond one-time setup."""

import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.deps import get_service
from app.passwords import check_password, generate_password
from app.service import (LOCK_SECONDS, AuthError, ConflictError, LockedError, ValidationError)

app = FastAPI(title="MFA Login System", version="1.0.0")
bearer = HTTPBearer(auto_error=False)


class Credentials(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256, repr=False)


class MfaLogin(BaseModel):
    mfa_token: str = Field(max_length=200)
    code: str = Field(max_length=32)


class CodeBody(BaseModel):
    code: str = Field(max_length=32)


class DisableMfa(BaseModel):
    password: str = Field(max_length=256, repr=False)
    code: str = Field(max_length=32)


class ChangePassword(BaseModel):
    current_password: str = Field(max_length=256, repr=False)
    new_password: str = Field(max_length=256, repr=False)


class PasswordCheck(BaseModel):
    password: str = Field(max_length=256, repr=False)
    username: str | None = Field(None, max_length=64)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.exception_handler(AuthError)
async def _auth(_, error):
    return JSONResponse({"detail": str(error)}, status_code=401, headers={"WWW-Authenticate": "Bearer"})


@app.exception_handler(LockedError)
async def _locked(_, error):
    return JSONResponse({"detail": "Too many failed attempts. Try again later."}, status_code=429,
                        headers={"Retry-After": str(LOCK_SECONDS)})


@app.exception_handler(ConflictError)
async def _conflict(_, error):
    return JSONResponse({"detail": str(error)}, status_code=409)


@app.exception_handler(ValidationError)
async def _validation(_, error):
    return JSONResponse({"detail": str(error)}, status_code=400)


@app.exception_handler(sqlite3.Error)
async def _storage(_, error):
    return JSONResponse({"detail": "Storage is unavailable."}, status_code=503)


def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    user = get_service().session_user(credentials.credentials if credentials else None)
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated.", headers={"WWW-Authenticate": "Bearer"})
    return {**user, "token": credentials.credentials}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/register", status_code=201)
def register(body: Credentials):
    get_service().register(body.username, body.password)
    return {"status": "registered"}


@app.post("/login")
def login(body: Credentials):
    return get_service().login(body.username, body.password)


@app.post("/login/mfa")
def login_mfa(body: MfaLogin):
    return get_service().verify_mfa(body.mfa_token, body.code)


@app.post("/logout")
def logout(user: dict = Depends(current_user)):
    get_service().logout(user["token"])
    return {"status": "logged_out"}


@app.get("/me")
def me(user: dict = Depends(current_user)):
    return {k: user[k] for k in ("username", "mfa_enabled", "mfa_verified")}


@app.post("/mfa/setup")
def mfa_setup(user: dict = Depends(current_user)):
    return get_service().setup_mfa(user["id"])


@app.post("/mfa/enable")
def mfa_enable(body: CodeBody, user: dict = Depends(current_user)):
    return {"status": "enabled", "recovery_codes": get_service().enable_mfa(user["id"], body.code, user["token"]),
            "note": "Store these recovery codes now. They are shown only once."}


@app.post("/mfa/disable")
def mfa_disable(body: DisableMfa, user: dict = Depends(current_user)):
    get_service().disable_mfa(user["id"], body.password, body.code)
    return {"status": "disabled"}


@app.post("/password/change")
def password_change(body: ChangePassword, user: dict = Depends(current_user)):
    get_service().change_password(user["id"], body.current_password, body.new_password)
    return {"status": "changed", "note": "All sessions were signed out."}


@app.get("/audit")
def audit(limit: int = Query(50, ge=1, le=200), user: dict = Depends(current_user)):
    return {"events": get_service().audit_events(user["id"], limit)}


@app.post("/password/check")
def password_check(body: PasswordCheck):
    return check_password(body.password, body.username)


@app.get("/password/generate")
def password_generate(length: int = Query(20, ge=12, le=128), symbols: bool = True, avoid_ambiguous: bool = False):
    return {"password": generate_password(length, symbols=symbols, avoid_ambiguous=avoid_ambiguous)}
