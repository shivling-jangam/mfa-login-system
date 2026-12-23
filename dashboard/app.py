"""Streamlit demo: python -m streamlit run dashboard/app.py
Uses the same service layer as the API. For learning; use the API behind HTTPS for real deployments."""

import io
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import segno  # noqa: E402
import streamlit as st  # noqa: E402

from app.deps import get_service  # noqa: E402
from app.passwords import check_password, generate_password  # noqa: E402
from app.service import AuthError, ConflictError, LockedError, ValidationError  # noqa: E402

st.set_page_config(page_title="MFA Login System", layout="wide")
st.title("MFA Login System")
st.caption("Argon2id passwords, TOTP multi-factor authentication, recovery codes, lockout and an audit log. Demo only.")
service = get_service()
state = st.session_state


def user():
    return service.session_user(state.get("token"))


def attempt(action, success_message=None):
    """Run a service call and show a safe message for expected failures."""
    try:
        result = action()
        if success_message:
            st.success(success_message)
        return result
    except (AuthError, ConflictError, ValidationError) as error:
        st.error(str(error))
    except LockedError:
        st.error("Too many failed attempts. Try again later.")


tab_login, tab_account, tab_tools = st.tabs(["Register and log in", "Account and MFA", "Password tools"])

with tab_login:
    left, right = st.columns(2)
    with left:
        st.subheader("Register")
        reg_user = st.text_input("Username", key="reg_user")
        reg_pass = st.text_input("Password (12+ characters)", type="password", key="reg_pass")
        if reg_pass:
            result = check_password(reg_pass, reg_user)
            st.progress((result["score"] + 1) / 5, text=f"Strength {result['score']}/4. " + " ".join(result["issues"]))
        if st.button("Register", key="reg_button"):
            attempt(lambda: service.register(reg_user, reg_pass), "Registered. You can log in now.")
    with right:
        st.subheader("Log in")
        log_user = st.text_input("Username", key="log_user")
        log_pass = st.text_input("Password", type="password", key="log_pass")
        if st.button("Log in", key="log_button"):
            result = attempt(lambda: service.login(log_user, log_pass))
            if result and result["status"] == "mfa_required":
                state["mfa_token"] = result["mfa_token"]
            elif result:
                state["token"] = result["token"]
                state.pop("mfa_token", None)
                st.success("Logged in. Open the Account tab.")
        if state.get("mfa_token"):
            code = st.text_input("Authenticator code or recovery code", key="mfa_code")
            if st.button("Verify", key="mfa_verify"):
                result = attempt(lambda: service.verify_mfa(state["mfa_token"], code))
                if result:
                    state["token"] = result["token"]
                    state.pop("mfa_token", None)
                    st.success("Logged in with MFA. Open the Account tab.")

with tab_account:
    me = user()
    if not me:
        st.info("Log in to manage your account.")
    else:
        st.write(f"Signed in as **{me['username']}**. MFA: **{'on' if me['mfa_enabled'] else 'off'}**.")
        if not me["mfa_enabled"]:
            if st.button("Start MFA setup", key="mfa_setup"):
                state["pending"] = attempt(lambda: service.setup_mfa(me["id"]))
            if state.get("pending"):
                buffer = io.BytesIO()
                segno.make(state["pending"]["otpauth_uri"]).save(buffer, kind="png", scale=5)
                st.image(buffer.getvalue(), caption="Scan with an authenticator app")
                st.code(state["pending"]["secret"])
                enable_code = st.text_input("Enter the 6-digit code to confirm", key="enable_code")
                if st.button("Enable MFA", key="mfa_enable"):
                    codes = attempt(lambda: service.enable_mfa(me["id"], enable_code, state["token"]))
                    if codes:
                        state["recovery"] = codes
                        state.pop("pending", None)
                        st.rerun()
        else:
            dis_pass = st.text_input("Password", type="password", key="dis_pass")
            dis_code = st.text_input("Authenticator or recovery code", key="dis_code")
            if st.button("Disable MFA", key="mfa_disable"):
                attempt(lambda: service.disable_mfa(me["id"], dis_pass, dis_code), "MFA disabled. Please log in again.")
        if state.get("recovery"):
            st.warning("Save these recovery codes now. Each works once and they are not shown again.")
            st.code("\n".join(state["recovery"]))
            if st.button("I saved them", key="recovery_saved"):
                state.pop("recovery")
                st.rerun()
        st.subheader("Recent activity")
        events = service.audit_events(me["id"], 20)
        st.dataframe(pd.DataFrame([{"time": datetime.fromtimestamp(e["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                                    "event": e["event"], "detail": e["detail"]} for e in events]),
                     use_container_width=True, hide_index=True)
        if st.button("Log out", key="logout"):
            service.logout(state.pop("token"))
            st.rerun()

with tab_tools:
    st.subheader("Strength checker")
    probe = st.text_input("Password to check", type="password", key="probe")
    if probe:
        result = check_password(probe)
        st.metric("Score (0-4)", result["score"], help="Rough estimate; patterns and known phrases are not fully detected.")
        st.write(result["issues"] or "No policy issues found.")
    st.subheader("Generator")
    length = st.slider("Length", 12, 64, 20, key="gen_len")
    symbols = st.checkbox("Include symbols", True, key="gen_symbols")
    if st.button("Generate", key="gen_button"):
        st.code(generate_password(length, symbols=symbols))
