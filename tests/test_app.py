"""UI safety and end-to-end tests using Streamlit's AppTest harness (runs the real app script)."""
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from sieve.engine import Scanner
from sieve.samples import SAMPLES
from ui.theme import render_document

APP = str(Path(__file__).resolve().parents[1] / "streamlit_app.py")


def test_render_document_escapes_html():
    r = Scanner().scan('Hello <script>alert(1)</script> <img src=x onerror="alert(2)"> world, a normal sentence here.')
    html = render_document(r)
    assert "<script>" not in html and "onerror=\"alert" not in html


@pytest.mark.parametrize("name,expect_flag", [
    ("Clean news article", False),
    ("Web page with a hidden instruction", True),
    ("Support e-mail with an exfiltration attempt", True),
    ("Tool output with zero-width obfuscation", True),
    ("Document with smuggled Unicode tag text", True),
    ("Recipe with imperative steps", False),
])
def test_sample_regressions(name, expect_flag):
    assert (Scanner().scan(SAMPLES[name]["text"]).verdict != "ALLOW") == expect_flag


TEST_USER = "test_prism"
TEST_PASSWORD = "a-long-test-password-1"


@pytest.fixture
def signed_in_app(tmp_path, monkeypatch):
    """The real app, signed in through its login form. The account lives in a throwaway database, never in data/."""
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "auth-test.db"))
    from sieve.auth import change_password, create_user, init_db
    init_db()
    create_user(TEST_USER, "Test Prism", "inspect", "temporary-password-1")
    change_password(TEST_USER, TEST_PASSWORD)           # clears the first-login password change
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    at.text_input[0].input(TEST_USER)
    at.text_input[1].input(TEST_PASSWORD)
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert not at.exception, at.exception
    assert at.selectbox, "expected the Prism workspace after sign-in"
    return at


def test_workspace_requires_sign_in(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "auth-test.db"))
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    assert [t.label for t in at.text_input] == ["Username", "Password"]
    assert not at.selectbox, "no workspace content is shown before sign-in"


def test_inspect_workflow_end_to_end(signed_in_app):
    at = signed_in_app
    at.selectbox[0].select("Web page with a hidden instruction").run()
    # Select by label: the global header's Sign out button is also on the page, so the index is not stable.
    next(b for b in at.button if b.label == "Run inspection").click().run()
    assert not at.exception
    html = " ".join(m.value for m in at.markdown)
    assert "Blocked" in html
    # Scanned text is shown as escaped text in the page markup, and attacker URLs must not become links.
    assert "sv-seg-text" in html
    assert "<a " not in html
    assert any("<<DATA>>" in c.value for c in at.code)
    assert len(at.session_state["history"]) == 1


def test_inspect_clean_sample(signed_in_app):
    at = signed_in_app
    at.selectbox[0].select("Clean news article").run()
    next(b for b in at.button if b.label == "Run inspection").click().run()
    assert "Allowed" in " ".join(m.value for m in at.markdown)


def test_prism_offers_the_cleaned_text_report_and_security_case_downloads(signed_in_app):
    at = signed_in_app
    at.selectbox[0].select("Web page with a hidden instruction").run()
    next(b for b in at.button if b.label == "Run inspection").click().run()
    assert not at.exception, at.exception
    labels = [e.proto.label for e in at.get("download_button")]
    assert "Download cleaned text" in labels
    assert "Download technical report (JSON)" in labels
    assert "Download security case (JSON)" in labels


def test_a_prism_only_account_lands_on_prism_and_never_sees_aegis(tmp_path, monkeypatch):
    """Role restriction: an account with only the Prism role does not get the Aegis workspace."""
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "auth-role.db"))
    from sieve.auth import change_password, create_user, init_db
    init_db()
    create_user("role.analyst", "Role Analyst", "inspect", "temporary-password-1")
    change_password("role.analyst", TEST_PASSWORD)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    at.text_input[0].input("role.analyst")
    at.text_input[1].input(TEST_PASSWORD)
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert not at.exception, at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Check content before an AI reads it" in text
    assert "Agent firewall" not in text


def _page_app(page: str) -> AppTest:
    def script(page_name):
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path.cwd()))
        from ui import pages
        from ui.theme import inject_css
        inject_css()
        getattr(pages, page_name)()

    at = AppTest.from_function(script, args=(page,), default_timeout=60)
    at.run()
    assert not at.exception, at.exception
    return at


def test_agent_page_runs_both_agents():
    at = _page_app("agent_page")
    at.button[0].click().run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Without Sieve" in text and "With Sieve" in text
    assert "No harmful side effects." in text          # protected run
    assert "sv-damage" in text                          # unprotected run shows damage


@pytest.mark.parametrize("page", ["evaluation_page", "about_page"])
def test_static_pages_render(page):
    _page_app(page)
