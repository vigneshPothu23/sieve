"""VANTAGE dashboard (approved simplified design): six sections, real recorded activity only, one labelled benchmark card.

The page reads sieve/activity.py. Each test uses a private SQLite file, so only the events it writes are counted.
"""
import json
import re
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from sieve import activity
from sieve.auth import create_user, init_db
from sieve.engine import Scanner
from sieve.samples import SAMPLES

REPORT = json.loads((Path(__file__).resolve().parents[1] / "reports" / "eval_results.json").read_text(encoding="utf-8"))
IND = REPORT["systems"]["sieve_flag"]["indirect"]
BENCHMARK_RECALL = f"{IND['recall']:.1%}"         # 86.3%, from the saved report
PASSWORD = "a-long-test-password-1"
TABS = ["Overview", "PRISM", "AEGIS", "Cases", "Trends", "Reference"]
# Figures used only in the approved mockups. They must never appear in the running application.
MOCKUP_NUMBERS = ("1,248", "1,684", "2 cases", "4.8%")


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEVE_AUTH_DB_PATH", str(tmp_path / "vantage.db"))
    init_db()
    create_user("vantage.viewer", "Vantage Viewer", "evaluation", PASSWORD)
    return tmp_path / "vantage.db"


def _text(at) -> str:
    return " ".join(m.value for m in at.markdown) + " " + " ".join(i.value for i in at.info) + " " + " ".join(
        c.value for c in at.caption)


def _vantage_app() -> AppTest:
    def script():
        import sys
        from pathlib import Path as P
        sys.path.insert(0, str(P.cwd()))
        from ui import pages
        from ui.theme import inject_css
        inject_css()
        pages.evaluation_page()

    at = AppTest.from_function(script, default_timeout=120)
    at.session_state["sieve_user"] = {"username": "vantage.viewer", "display_name": "Vantage Viewer",
                                      "role": "evaluation", "must_change_password": False, "is_active": True}
    at.run()
    assert not at.exception, at.exception
    return at


def _kpi(text: str, label: str) -> str | None:
    match = re.search(re.escape(label) + r'</div><div class="sv-kpi-value">([^<]*)</div>', text)
    return match.group(1) if match else None


# ------------------------------------------------------------ structure

def test_the_page_has_the_six_approved_sections_in_order(db):
    assert [t.label for t in _vantage_app().tabs] == TABS


def test_the_page_has_no_upload_and_no_live_evaluation(db):
    at = _vantage_app()
    text = _text(at)
    assert "Documents to evaluate" not in text and "Upload documents" not in text and "Your evaluation" not in text
    assert len(at.get("file_uploader")) == 0


def test_with_no_activity_every_section_says_so_and_shows_no_figures(db):
    at = _vantage_app()
    text = _text(at)
    assert "No activity recorded yet" in text
    for number in MOCKUP_NUMBERS:
        assert number not in text


# ------------------------------------------------------------ real recorded activity

def test_overview_counts_come_from_recorded_events(db):
    scanner = Scanner()
    activity.record_prism_scan("prism.analyst", SAMPLES["Clean news article"]["text"], "news",
                               scanner.scan(SAMPLES["Clean news article"]["text"], source="news"))
    activity.record_prism_scan("prism.analyst", SAMPLES["Web page with a hidden instruction"]["text"], "web",
                               scanner.scan(SAMPLES["Web page with a hidden instruction"]["text"], source="web"))
    html = "".join(m.value for m in _vantage_app().markdown)
    assert _kpi(html, "Prism scans") == "2"
    assert _kpi(html, "Cases") == "2"
    assert _kpi(html, "Aegis decisions") == "0"
    for number in MOCKUP_NUMBERS:
        assert number not in html


def test_prism_section_reports_the_recorded_verdicts(db):
    scanner = Scanner()
    text = SAMPLES["Web page with a hidden instruction"]["text"]
    res = scanner.scan(text, source="web")
    activity.record_prism_scan("prism.analyst", text, "web", res)
    html = "".join(m.value for m in _vantage_app().markdown)
    assert _kpi(html, "Scans") == "1"
    assert _kpi(html, "Blocked") == str(1 if res.verdict == "BLOCK" else 0)


def test_the_cases_section_links_by_hash_and_shows_no_document_text(db):
    text = SAMPLES["Clean news article"]["text"]
    activity.record_prism_scan("prism.analyst", text, "news", Scanner().scan(text, source="news"))
    at = _vantage_app()
    rendered = "\n".join(frame.value.to_csv() for frame in at.dataframe)
    assert activity.case_hash(text)[:12] in rendered
    assert text[:40] not in rendered


# ------------------------------------------------------------ trends

def test_trends_say_how_many_days_are_recorded_before_charts_appear(db):
    text = SAMPLES["Clean news article"]["text"]
    activity.record_prism_scan("prism.analyst", text, "news", Scanner().scan(text, source="news"))
    at = _vantage_app()
    assert any("Trend charts appear after 14 days" in i.value and "0 day(s)" in i.value for i in at.info)


# ------------------------------------------------------------ the one benchmark reference card

def test_the_reference_tab_shows_the_four_benchmark_metric_cards(db):
    text = _text(_vantage_app())
    for label in ("Recall, indirect injections", "False-positive rate", "Documents in the set", "Median latency"):
        assert label in text, label
    assert BENCHMARK_RECALL in text, "the recall comes from the saved report, unchanged"
    assert f"{IND['fpr']:.2%}" in text
    assert str(IND["n"]) in text
    assert f"{REPORT['latency_ms']['p50']:.1f} ms" in text
    assert f"{IND['tp']} of {IND['tp'] + IND['fn']} caught" in text


BENCHMARK_NOTICES = ("SAVED BENCHMARK", "Offline benchmark", "OFFLINE BENCHMARK", "reference only", "REFERENCE ONLY",
                     "saved benchmark report", "not computed from activity", "These are not results from your own runs",
                     "scripts/evaluate.py", "not your documents")


def test_the_benchmark_notices_labels_and_disclaimers_are_absent(db):
    text = _text(_vantage_app())
    for notice in BENCHMARK_NOTICES:
        assert notice not in text, notice


def test_the_reference_figures_are_read_from_the_report_not_typed_in():
    assert IND["tp"] + IND["fn"] == 672 and IND["fp"] + IND["tn"] == 672
    assert REPORT["latency_ms"]["p50"] == 2.6


def test_after_fourteen_days_the_trend_charts_render_from_recorded_records(db):
    from datetime import datetime, timedelta, timezone
    from sieve.auth.database import connect
    old = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=15)).strftime("%Y-%m-%d %H:%M:%S")
    text = SAMPLES["Clean news article"]["text"]
    activity.record_prism_scan("prism.analyst", text, "news", Scanner().scan(text, source="news"))
    with connect() as conn:       # test data: the same record, dated 15 days back, so the trend gate is passed
        conn.execute("UPDATE audit_events SET created_at=? WHERE event LIKE 'analytics.%'", (old,))
    at = _vantage_app()
    assert not any("Trend charts appear after 14 days" in i.value for i in at.info)
    assert len(at.get("plotly_chart")) >= 3


def test_the_vantage_header_description_is_absent(db):
    text = _text(_vantage_app())
    assert "What Prism and Aegis recorded" not in text
    assert "Every figure is counted" not in text
    assert "Vantage" in " ".join(m.value for m in _vantage_app().markdown)


def test_the_cases_explanation_is_absent_and_the_case_table_remains(db):
    text = SAMPLES["Clean news article"]["text"]
    activity.record_prism_scan("prism.analyst", text, "news", Scanner().scan(text, source="news"))
    at = _vantage_app()
    assert "is identified by the SHA-256" not in _text(at)
    assert "The text itself is not stored" not in _text(at)
    assert len(at.dataframe) >= 1 and activity.case_hash(text)[:12] in "\n".join(f.value.to_csv() for f in at.dataframe)


def test_the_retention_explanation_is_absent_from_vantage(db):
    text = SAMPLES["Clean news article"]["text"]
    activity.record_prism_scan("prism.analyst", text, "news", Scanner().scan(text, source="news"))
    shown = _text(_vantage_app())
    assert "older than 90 days" not in shown
    assert "are deleted" not in shown


def test_the_aegis_section_still_shows_recorded_decisions(db):
    from types import SimpleNamespace
    activity.record_decision("aegis.reviewer", None, "agent", "send_email",
                             SimpleNamespace(action="CONFIRM", rule_ids=["O2"]))
    html = "".join(m.value for m in _vantage_app().markdown)
    assert _kpi(html, "Decisions") == "1"
    assert _kpi(html, "Needs approval") == "1"
