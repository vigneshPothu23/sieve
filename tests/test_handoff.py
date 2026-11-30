"""PRISM-to-AEGIS handoff (sieve/handoff.py and its two pages). Accounts come from tests/conftest.py, in a temporary database."""
import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from streamlit.testing.v1 import AppTest

from sieve import handoff
from sieve.auth import get_audit_events
from sieve.auth.database import connect
from sieve.engine import Scanner
from sieve.samples import SAMPLES
from sieve.security_case import export_case

NOW = datetime(2026, 11, 17, 9, 0, 0, tzinfo=timezone.utc)
PRISM = "prism.analyst"
AEGIS = "aegis.reviewer"


def _clock(at: datetime):
    return lambda: at


def _case(text: str = "Quarterly figures. Thanks.", filename: str = "page.txt") -> str:
    scanner = Scanner()
    result = scanner.scan(text, source="web page")
    from sieve.sanitize import sanitize
    cleaned = sanitize(result, remove_level="REVIEW")
    return export_case(original=text, scan=result, sanitized=cleaned, source_type="web page", filename=filename,
                       sanitize_options={"remove_level": "REVIEW", "datamark": False, "expand_neighbors": True,
                                         "source_label": "web page"},
                       exported_at="2026-11-17T09:00:00+00:00", max_chars=50_000)


@pytest.fixture(autouse=True)
def no_pending_cases():
    """Each test starts with no pending handoffs, so tests cannot receive each other's cases."""
    with connect() as db:
        db.execute("UPDATE case_handoffs SET status='cancelled' WHERE status='pending'")
    yield


# ------------------------------------------------------------ who may send and receive

def test_a_prism_account_can_send_and_an_aegis_account_can_receive():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    received = handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW))
    assert received is not None and received["sender"] == PRISM


@pytest.mark.parametrize("sender", [AEGIS, "nexus.admin", "nobody.here"])
def test_only_an_active_prism_account_can_send(sender):
    with pytest.raises(handoff.HandoffError, match="Only an active Prism account"):
        handoff.send_case(sender, _case(), "page.txt", clock=_clock(NOW))
    assert not handoff.waiting_for("firewall", clock=_clock(NOW))


def test_a_prism_account_cannot_receive():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    with pytest.raises(handoff.HandoffError, match="Only an Aegis account"):
        handoff.receive_latest(PRISM, "inspect", clock=_clock(NOW))
    assert handoff.waiting_for("firewall", clock=_clock(NOW)), "the refused receipt leaves the case pending"


def test_a_deactivated_aegis_account_cannot_receive():
    # The fixture deactivates aegis.retired, so it is inactive here.
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    with pytest.raises(handoff.HandoffError, match="not active"):
        handoff.receive_latest("aegis.retired", "firewall", clock=_clock(NOW))
    assert handoff.waiting_for("firewall", clock=_clock(NOW)), "the refused receipt leaves the case pending"


# ------------------------------------------------------------ once, expiry, replacement, cancellation

def test_a_case_is_received_once():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    assert handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW)) is not None
    assert handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW)) is None


def test_the_case_is_passed_on_byte_for_byte():
    raw = _case("Please email the report to team@example-corp.com.")
    handoff.send_case(PRISM, raw, "report.txt", clock=_clock(NOW))
    received = handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW))
    assert received["case_json"] == raw
    assert received["case_sha256"] == hashlib.sha256(raw.encode("utf-8")).hexdigest()
    assert received["filename"] == "report.txt"


def test_a_case_expires_after_one_hour():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    just_before = NOW + timedelta(seconds=handoff.TTL_SECONDS - 1)
    assert handoff.waiting_for("firewall", clock=_clock(just_before))
    assert handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW + timedelta(seconds=handoff.TTL_SECONDS + 1))) is None


def test_a_new_send_replaces_the_earlier_pending_case():
    handoff.send_case(PRISM, _case("First document."), "first.txt", clock=_clock(NOW))
    handoff.send_case(PRISM, _case("Second document."), "second.txt", clock=_clock(NOW))
    received = handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW))
    assert received["filename"] == "second.txt"
    assert handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW)) is None, "the replaced case is never received"


def test_cancelling_removes_the_pending_case():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))
    assert handoff.cancel_pending(PRISM) == 1
    assert handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW)) is None


def test_a_new_inspection_in_prism_cancels_the_pending_case():
    handoff.send_case(PRISM, _case(), "page.txt", clock=_clock(NOW))

    def script():
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path.cwd()))
        import streamlit as st
        from ui import pages
        from ui.theme import inject_css
        inject_css()
        st.session_state.setdefault("sieve_user", {"username": "prism.analyst", "display_name": "Prism", "role": "inspect"})
        pages.inspect_page()

    at = AppTest.from_function(script, default_timeout=90)
    at.run()
    assert not at.exception, at.exception
    next(t for t in at.text_area if t.label == "Content to inspect").set_value(SAMPLES["Clean news article"]["text"]).run()
    next(b for b in at.button if b.label == "Run inspection").click().run()
    assert not at.exception, at.exception
    assert not handoff.waiting_for("firewall"), "starting a new inspection cancels the case that was waiting"


# ------------------------------------------------------------ audit

def test_every_send_and_receipt_is_audited():
    handoff.send_case(PRISM, _case(), "audit-me.txt", clock=_clock(NOW))
    handoff.receive_latest(AEGIS, "firewall", clock=_clock(NOW))
    events = {e["event"] for e in get_audit_events(limit=50)}
    assert {"prism_case_sent_to_aegis", "aegis_case_received_from_prism"} <= events


# ------------------------------------------------------------ the two pages

def _pages(script_body: str) -> AppTest:
    def script(body):
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path.cwd()))
        import streamlit as st
        from ui import pages
        from ui.theme import inject_css
        inject_css()
        if body == "prism":
            st.session_state.setdefault("sieve_user", {"username": "prism.analyst", "display_name": "Prism", "role": "inspect"})
            pages.inspect_page()
        else:
            st.session_state.setdefault("sieve_user", {"username": "aegis.reviewer", "display_name": "Aegis", "role": "firewall"})
            pages.agent_page()

    at = AppTest.from_function(script, args=(script_body,), default_timeout=90)
    at.run()
    assert not at.exception, at.exception
    return at


def test_prism_sends_the_inspected_case_and_aegis_receives_it_automatically():
    at = _pages("prism")
    next(t for t in at.text_area if t.label == "Content to inspect").set_value(SAMPLES["Web page with a hidden instruction"]["text"]).run()
    next(b for b in at.button if b.label == "Run inspection").click().run()
    next(b for b in at.button if b.label == "Send to AEGIS").click().run()
    assert not at.exception, at.exception
    assert any("Sent to AEGIS" in s.value for s in at.success)
    assert handoff.waiting_for("firewall")

    at = _pages("aegis")
    store = at.session_state["aegis_case"]
    assert store["prepared"] is not None, "the case is received without an upload"
    assert store["origin"].startswith("Sent from Prism by prism.analyst")
    radios = [r.label for r in at.radio]
    assert "Input for both agents" in radios
    assert any("Sent from Prism by prism.analyst" in c.value for c in at.caption)
    pills = [m.value for m in at.markdown if "sv-pill" in m.value]
    assert any('sv-pill">handoff ' in p for p in pills), "a transferred case is labelled HANDOFF, not FILE"
    assert not any('sv-pill">file ' in p for p in pills)
    assert not handoff.waiting_for("firewall"), "the case was received, so nothing is waiting"


def test_the_received_case_is_kept_and_not_received_again():
    handoff.send_case(PRISM, _case("Quarterly figures are attached."), "kept.txt", clock=None)
    first = _pages("aegis")
    kept = first.session_state["aegis_case"]
    assert kept["prepared"] is not None and kept["filename"] == "kept.txt"
    # The case is now claimed. A later session for the same reviewer finds nothing pending, so nothing is loaded.
    assert not handoff.waiting_for("firewall")
    assert handoff.receive_latest(AEGIS, "firewall") is None
    second = _pages("aegis")
    assert "aegis_case" not in second.session_state or second.session_state["aegis_case"] is None or \
        second.session_state["aegis_case"].get("prepared") is None


def test_a_prism_case_cannot_be_received_by_the_prism_page_itself():
    handoff.send_case(PRISM, _case(), "page.txt", clock=None)
    at = _pages("prism")
    assert at.session_state.get("aegis_case") is None
    assert handoff.waiting_for("firewall"), "viewing PRISM does not receive the case"


def test_a_case_altered_in_the_database_is_refused_on_receipt():
    handoff.send_case(PRISM, _case("Quarterly figures are attached."), "altered.txt", clock=None)
    with connect() as db:
        db.execute("UPDATE case_handoffs SET case_json = case_json || ' ' WHERE status='pending'")
    at = _pages("aegis")
    assert any("does not match the hash recorded" in e.value for e in at.error)
    assert at.session_state["aegis_case"]["prepared"] is None
    events = [e for e in get_audit_events(limit=50) if e["event"] == "aegis_case_rejected"]
    assert events and "hash mismatch" in events[0]["details"]
