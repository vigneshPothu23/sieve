"""NEXUS renders only what it means to show. A bare expression statement in a Streamlit script is displayed by
Streamlit's magic (as st.write), so a call such as ``st.dataframe(...) if rows else st.caption(...)`` puts a
DeltaGenerator repr on the page. These tests stop that from coming back, here and in any other UI module."""
import ast
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
APP = str(ROOT / "streamlit_app.py")
UI_SOURCES = [ROOT / "streamlit_app.py", *sorted((ROOT / "ui").glob("*.py"))]


def _bare_expression_lines(path: Path) -> list[int]:
    """Line numbers of expression statements that are neither calls nor docstrings. Streamlit displays these."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and not isinstance(node.value, (ast.Call, ast.Constant, ast.Await)):
            lines.append(node.lineno)
    return lines


def test_no_bare_expression_statements_in_the_ui_sources():
    found = {str(p.relative_to(ROOT)): _bare_expression_lines(p) for p in UI_SOURCES}
    found = {name: lines for name, lines in found.items() if lines}
    assert not found, f"bare expression statements would be displayed by Streamlit: {found}"


def test_the_audit_table_is_a_statement_not_a_bare_expression():
    tree = ast.parse((ROOT / "streamlit_app.py").read_text(encoding="utf-8"))
    rendered = [n for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.IfExp)]
    assert rendered == [], "the audit table must be rendered with an if/else statement"


def test_nexus_shows_the_audit_table_without_a_stray_delta_generator(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "nexus-render.db"))
    from sieve.auth import change_password, create_user, init_db
    init_db()
    create_user("nexus.render", "Nexus Render", "admin", "temporary-password-1")
    change_password("nexus.render", "a-long-test-password-1")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    at.text_input[0].input("nexus.render")
    at.text_input[1].input("a-long-test-password-1")
    next(b for b in at.button if b.label == "Sign in").click().run()
    assert not at.exception, at.exception

    help_text = [h.value for h in at.get("help")]
    assert not any("DeltaGenerator" in str(v) for v in help_text), "a DeltaGenerator repr is shown on the page"
    assert not any("DeltaGenerator" in m.value for m in at.markdown)
    assert len(at.dataframe) >= 1, "the audit table is still shown"
