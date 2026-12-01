"""Direct sign-in with the configured password: no forced first-login password change.

Accounts here are created with create_user() only. They keep must_change_password set, exactly like accounts seeded
from Streamlit Secrets, and each must still reach its own workspace on the first sign-in. The password is not changed
first, so these tests prove the gate is gone rather than cleared.
"""
import pytest
from streamlit.testing.v1 import AppTest

from conftest import TEST_PASSWORD
from sieve.auth import auth
from pathlib import Path

APP = str(Path(__file__).resolve().parents[1] / "streamlit_app.py")

# role -> (username, marker that appears only on that role's landing page)
ROLE_LANDING = {
    "admin": ("direct.admin", "Create operational account"),          # Nexus
    "inspect": ("direct.inspect", "Check content before an AI reads it"),  # Prism
    "firewall": ("direct.firewall", "Agent firewall"),               # Aegis
    "evaluation": ("direct.evaluation", "sv-vantage-h1"),            # Vantage
}


def _text(at) -> str:
    return " ".join(str(m.value) for m in at.markdown)


def _sign_in(at, username, password):
    at.text_input[0].input(username)
    at.text_input[1].input(password)
    next(b for b in at.button if b.label == "Sign in").click().run()
    return at


@pytest.fixture
def fresh_app(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "direct-login.db"))
    auth.init_db()
    for role, (username, _) in ROLE_LANDING.items():
        auth.create_user(username, f"{role.title()} user", role, TEST_PASSWORD)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    return at


@pytest.mark.parametrize("role", list(ROLE_LANDING))
def test_each_role_signs_in_directly_with_the_configured_password(fresh_app, role):
    username, marker = ROLE_LANDING[role]
    at = _sign_in(fresh_app, username, TEST_PASSWORD)

    assert not at.exception, at.exception
    text = _text(at)
    assert "Set your new password" not in text
    assert marker in text, f"{role} should land on its own workspace"


@pytest.mark.parametrize("role", list(ROLE_LANDING))
def test_the_account_is_not_forced_to_change_its_password(fresh_app, role):
    """The flag is still stored, but it no longer blocks the workspace."""
    username, _ = ROLE_LANDING[role]
    at = _sign_in(fresh_app, username, TEST_PASSWORD)

    assert not at.exception, at.exception
    assert at.session_state["sieve_user"]["must_change_password"] is True
    assert at.session_state["sieve_user"]["role"] == role


@pytest.mark.parametrize("role", list(ROLE_LANDING))
def test_a_wrong_password_is_still_refused(fresh_app, role):
    username, marker = ROLE_LANDING[role]
    at = _sign_in(fresh_app, username, "the-wrong-password-1")

    assert not at.exception, at.exception
    assert "sieve_user" not in at.session_state
    assert marker not in _text(at)
    assert any("Incorrect username or password" in str(e.value) for e in at.error)


def test_a_role_only_sees_its_own_workspace(fresh_app):
    """Role permissions are unchanged: a Prism account does not get the Aegis or Nexus workspace."""
    username, _ = ROLE_LANDING["inspect"]
    at = _sign_in(fresh_app, username, TEST_PASSWORD)

    assert not at.exception, at.exception
    text = _text(at)
    assert "Check content before an AI reads it" in text
    assert "Agent firewall" not in text
    assert "Create operational account" not in text


def test_a_deactivated_account_still_cannot_sign_in(fresh_app):
    username, marker = ROLE_LANDING["firewall"]
    auth.set_user_active(username, False)
    at = _sign_in(fresh_app, username, TEST_PASSWORD)

    assert not at.exception, at.exception
    assert "sieve_user" not in at.session_state
    assert marker not in _text(at)
