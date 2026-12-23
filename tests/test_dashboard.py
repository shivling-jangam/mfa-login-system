from pathlib import Path

import pyotp
from streamlit.testing.v1 import AppTest

from tests.conftest import GOOD

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_register_login_enable_mfa_and_relogin(service, clock):
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    at.text_input(key="reg_user").set_value("alice")
    at.text_input(key="reg_pass").set_value("password1234").run()
    at.button(key="reg_button").click().run()
    assert "common" in at.error[0].value
    at.text_input(key="reg_pass").set_value(GOOD).run()
    at.button(key="reg_button").click().run()
    assert not at.exception and "Registered" in at.success[0].value

    at.text_input(key="log_user").set_value("alice")
    at.text_input(key="log_pass").set_value(GOOD).run()
    at.button(key="log_button").click().run()
    assert at.session_state["token"]
    at.button(key="mfa_setup").click().run()
    secret = at.session_state["pending"]["secret"]
    at.text_input(key="enable_code").set_value(pyotp.TOTP(secret).at(clock())).run()
    at.button(key="mfa_enable").click().run()
    assert not at.exception and len(at.session_state["recovery"]) == 8
    at.button(key="logout").click().run()
    assert not at.exception

    at.text_input(key="log_user").set_value("alice")
    at.text_input(key="log_pass").set_value(GOOD).run()
    at.button(key="log_button").click().run()
    assert at.session_state["mfa_token"]
    clock.advance(30)
    at.text_input(key="mfa_code").set_value(pyotp.TOTP(secret).at(clock())).run()
    at.button(key="mfa_verify").click().run()
    assert not at.exception and at.session_state["token"]


def test_wrong_login_shows_generic_error(service):
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.text_input(key="log_user").set_value("nobody")
    at.text_input(key="log_pass").set_value("whatever-pass-12345").run()
    at.button(key="log_button").click().run()
    assert at.error[0].value == "Invalid credentials."


def test_password_tools_tab(service):
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.text_input(key="probe").set_value("password1234").run()
    assert at.metric[0].value == "1"
    at.button(key="gen_button").click().run()
    assert not at.exception
