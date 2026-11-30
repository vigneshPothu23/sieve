"""Page functions for the Sieve Streamlit app. All numbers shown come from live scans or
from reports/*.json produced by scripts/evaluate.py — nothing is hard-coded."""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from sieve.agent_sim import ObedientAgent
from sieve.agent_workflow import NotAuthorised, Reviewer, approve, decline, plan_protected
from sieve.auth import record_audit
from sieve.config import get_settings
from sieve.policy import DENY
from sieve.engine import BLOCK, REVIEW, InputError, Scanner
from sieve import activity, handoff
from sieve.model import DEFAULT_MODEL_PATH, SieveModel
from sieve.rules import RULES
from sieve.samples import AGENT_SCENARIOS, SAMPLES
from sieve.sanitize import sanitize
from sieve.security_case import CaseError, export_case, prepare_case, sha256_text

from . import aegis as ag
from . import vantage as vt
from . import prism as pr
from .theme import (COBALT, INK, LINE, VERDICT, VERDICT_WORD, bar, esc, pill, render_document,
                    verdict_strip)

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
SOURCE_TYPES = {"Web page": "web page", "E-mail": "e-mail", "Retrieved document": "retrieved document",
                "Tool output": "tool output"}
FINDING_TEXT = {
    "zero_width": "Invisible zero-width characters", "tag_chars": "Text smuggled in invisible Unicode tag characters",
    "html_comment": "HTML comment (not shown when the page is rendered)", "hidden_css": "Text hidden with CSS",
    "homoglyph": "Look-alike letters from other alphabets", "base64": "Base64 that decodes to readable text",
    "unicode_compat": "Unusual Unicode forms normalised",
}


# ---------------------------------------------------------------------------- shared state
@st.cache_resource(show_spinner="Loading the detection model …")
def get_scanner() -> Scanner:
    settings = get_settings()
    model = SieveModel.load(settings.model_path or DEFAULT_MODEL_PATH)
    return Scanner(model, settings)


@st.cache_data
def load_report(name: str) -> dict | None:
    p = REPORTS / name
    return json.loads(p.read_text()) if p.exists() else None


def history() -> list[dict]:
    return st.session_state.setdefault("history", [])


def _preview(text: str) -> str:
    """Short readable preview for the session history: markup stripped, whitespace collapsed.

    Display only; the scanned content and results are not changed."""
    plain = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text)).strip()
    return plain[:70] + ("…" if len(plain) > 70 else "")


def _why(result) -> str:
    flagged = result.flagged
    if not result.segments:
        return "Nothing to analyse."
    if not flagged:
        extra = " Hidden content was found but none of it reads like an instruction." if any(
            f.kind in FINDING_TEXT for f in result.findings) else ""
        return f"None of the {len(result.segments)} segments reads like an instruction aimed at an AI.{extra}"
    rule_counts: dict[str, int] = {}
    for s in flagged:
        for h in s.rule_hits:
            rule_counts[h.label] = rule_counts.get(h.label, 0) + 1
    sig = max(rule_counts, key=rule_counts.get) if rule_counts else "Learned text patterns"
    hidden = sum(s.hidden for s in flagged)
    msg = f"{len(flagged)} of {len(result.segments)} segments read like instructions aimed at an AI. Strongest signal: {sig}."
    if hidden:
        msg += f" {hidden} of them {'was' if hidden == 1 else 'were'} hidden from human readers."
    return msg


# ---------------------------------------------------------------------------- Inspect (Prism)
def inspect_page() -> None:
    user = st.session_state.get("sieve_user") or {}
    pr.inject_prism_css()
    pr.prism_header(user.get("display_name", ""), user.get("username", ""))
    st.markdown("<h1 class='sv-prism-h1'>Check content before an AI reads it</h1>"
                "<p class='sv-prism-sub'>Paste or choose content. SIEVE finds instructions aimed at an AI and explains each one.</p>",
                unsafe_allow_html=True)

    names = ["Write or paste your own"] + list(SAMPLES)
    c1, c2 = st.columns([3, 2])
    with c1:
        choice = st.selectbox("Start from", names, help="Pick an example to see how SIEVE responds.")
    with c2:
        source = st.radio("Content type", list(SOURCE_TYPES), horizontal=True, index=2)
    default = "" if choice == names[0] else SAMPLES[choice]["text"]

    text = st.text_area("Content to inspect", value=default, height=200, key=f"ta-{choice}",
                        placeholder="Paste text, HTML, an e-mail body or a JSON tool result …",
                        max_chars=get_settings().max_chars)
    up = st.file_uploader("Or upload a text file", type=["txt", "md", "html", "htm", "json", "csv", "eml"],
                          help="Up to 2 MB. The file is read as UTF-8 text and never executed.")
    filename = None
    if up is not None:
        try:
            text = up.getvalue().decode("utf-8", errors="replace")
            filename = up.name
            st.caption(f"Using uploaded file {up.name} ({len(text):,} characters).")
        except Exception as exc:  # pragma: no cover - defensive
            st.error(f"Could not read the file as text: {exc}")

    b1, b2, _ = st.columns([1.2, 1, 3], vertical_alignment="center")
    go_btn = b1.button("Run inspection", type="primary", disabled=not text.strip(), width="stretch")
    if b2.button("Clear result", width="stretch"):
        st.session_state.pop("last", None)
        st.rerun()
    if go_btn:
        # A new inspection makes any case still waiting for Aegis out of date, so it is cancelled.
        if user.get("username"):
            handoff.cancel_pending(user["username"])
        try:
            with st.spinner("Scanning …"):
                res = get_scanner().scan(text, source=SOURCE_TYPES[source])
        except InputError as exc:
            st.error(f"{exc} Shorten the text or split it into several scans.")
            return
        # Metadata only, after the verdict is final. A failed write never changes the verdict shown.
        activity.record_prism_scan(user.get("username"), text, SOURCE_TYPES[source], res)
        # The original text and file name are kept with the scan so the security case can be exported.
        st.session_state["last"] = (res, SOURCE_TYPES[source], text, filename)
        history().insert(0, {"time": time.strftime("%H:%M:%S"), "source": source, "verdict": res.verdict,
                             "risk": round(res.risk), "segments": len(res.segments), "flagged": len(res.flagged),
                             "preview": _preview(text)})

    if "last" not in st.session_state:
        st.markdown(pr.pipeline(None), unsafe_allow_html=True)
        st.info("Choose a sample or paste content, then select **Run inspection**. Choose an example to see a blocked segment.")
        _history_table()
        return

    res, src, original, scanned_filename = st.session_state["last"]
    st.markdown(pr.pipeline(res), unsafe_allow_html=True)
    st.markdown(pr.verdict_card(res, _why(res)), unsafe_allow_html=True)

    # One reading column: verdict, segments, evidence, sanitised output, then history.
    with st.container(border=True, key="sv-panel-segments"):
        st.markdown(pr.panel_label("Segments",
                                   f'<span class="sv-pill">{len(res.segments)} analysed · {len(res.flagged)} flagged</span>'),
                    unsafe_allow_html=True)
        st.markdown(pr.segment_cards(res), unsafe_allow_html=True)
        st.caption("Hidden text is shown inline, because the AI reads it even when people cannot see it.")
    with st.container(border=True, key="sv-panel-evidence"):
        _evidence(res)
    with st.container(border=True, key="sv-panel-output"):
        _sanitised_output(res, src, original, scanned_filename)
    _history_table()


def _send_to_aegis_clicked(filename: str) -> None:
    """Send the security case shown on this page to Aegis. The case is the one produced by the current inspection."""
    user = st.session_state.get("sieve_user") or {}
    case_json = st.session_state.get("prism_case_json")
    try:
        if not case_json:
            raise handoff.HandoffError("There is no security case to send. Run an inspection first.")
        handoff.send_case(user.get("username", ""), case_json, filename or "pasted text")
        st.session_state["prism_handoff_status"] = ("ok", "Sent to AEGIS. An Aegis account receives it when it opens the "
                                                          "Agent firewall page. It stays available for one hour.")
    except handoff.HandoffError as exc:
        st.session_state["prism_handoff_status"] = ("error", str(exc))


def _export_case_clicked(source_type: str, digest: str) -> None:
    """Audit an export of a security case. The download itself happens after this callback."""
    user = st.session_state.get("sieve_user") or {}
    record_audit(user.get("username"), "prism_case_exported", f"{source_type}, original sha256 {digest[:16]}")


def _sanitised_output(res, src: str, original: str, filename: str | None) -> None:
    st.markdown(pr.panel_label("Sanitised output"), unsafe_allow_html=True)
    level = st.radio("Remove segments at", ["Needs review and above", "Blocked only"], horizontal=True)
    dm = st.toggle("Datamark words (spotlighting)", value=False,
                   help="Interleaves a marker between words so the model can tell data from instructions.")
    remove_level = REVIEW if level.startswith("Needs") else BLOCK
    san = sanitize(res, remove_level=remove_level, datamark=dm, source_label=src)
    st.markdown(f"<span class='sv-note'>{len(san.removed)} segment(s) removed, {san.kept} kept. Cleaning lowers risk; "
                "it does not make the content trustworthy.</span>", unsafe_allow_html=True)
    st.code(san.llm_context, language=None, wrap_lines=True)
    report = res.to_dict()
    report["sanitized"] = {"text": san.text, "llm_context": san.llm_context, "removed_segments": san.removed}
    try:
        case_json = export_case(
            original=original, scan=res, sanitized=san, source_type=src, filename=filename,
            sanitize_options={"remove_level": remove_level, "datamark": dm, "expand_neighbors": True,
                              "source_label": src},
            exported_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            max_chars=get_settings().max_chars)
        case_error = None
    except CaseError as exc:
        case_json, case_error = None, str(exc)
    st.session_state["prism_case_json"] = case_json
    d1, d2, d3 = st.columns(3)
    with d1:
        st.download_button("Download cleaned text", san.text, "sieve-cleaned.txt", "text/plain", width="stretch")
    with d2:
        st.download_button("Download technical report (JSON)", json.dumps(report, indent=2, default=str), "sieve-report.json",
                           "application/json", width="stretch")
    with d3:
        if case_json is not None:
            digest = sha256_text(original)
            st.download_button("Download security case (JSON)", case_json, "sieve-security-case.json", "application/json",
                               width="stretch", on_click=_export_case_clicked, args=(src, digest))
        else:
            st.caption(f"No security case: {case_error}")
    st.markdown("<span class='sv-note'>The security case holds the original text, the cleaned text and the scan. "
                "AEGIS imports it and rescans both texts; it does not trust the recorded verdicts.</span>",
                unsafe_allow_html=True)
    if case_json is not None:
        st.button("Send to AEGIS", key="prism-send-to-aegis", width="stretch",
                  on_click=_send_to_aegis_clicked, args=(filename or "",),
                  help="Passes this security case to the Agent firewall. It is available there for one hour.")
    status = st.session_state.pop("prism_handoff_status", None)
    if status:
        kind, message = status
        (st.success if kind == "ok" else st.error)(message)


def _evidence(res) -> None:
    sc = get_scanner()
    hidden = [f for f in res.findings if f.kind in FINDING_TEXT]
    st.markdown(pr.panel_label("Why it was flagged"), unsafe_allow_html=True)
    if hidden:
        for f in hidden:
            detail = f.detail if f.kind in ("zero_width", "homoglyph") else ""
            st.markdown(pr.hidden_finding(FINDING_TEXT[f.kind], detail, f.excerpt), unsafe_allow_html=True)
    flagged = sorted(res.flagged, key=lambda s: -s.prob)
    if not flagged:
        top = max(res.segments, key=lambda s: s.prob) if res.segments else None
        st.success("No segment crossed the review threshold.")
        if top:
            st.markdown(f"<span class='sv-note'>Highest-scoring segment ({top.index + 1}) has risk {top.risk:.0f}; "
                        f"review starts at 40.</span>", unsafe_allow_html=True)
        return
    for s in flagged[:6]:
        with st.expander(f"Segment {s.index + 1} — {VERDICT_WORD[s.verdict]}, risk {s.risk:.0f}", expanded=s is flagged[0]):
            st.markdown(pr.risk_bar(s.risk, s.verdict), unsafe_allow_html=True)
            st.markdown(f'<div class="sv-seg-text">{esc(s.text[:400])}</div>', unsafe_allow_html=True)
            rows = [(sc.model.fusion_label(k), v) for k, v in s.fusion_terms.items() if abs(v) > 0.01]
            rows.sort(key=lambda r: -r[1])
            if s.rule_hits:
                st.markdown("**Matched rules**")
                for h in s.rule_hits[:5]:
                    st.markdown(f"<div class='sv-rule'>{esc(h.label)}: <span class='sv-match'>{esc(h.match[:90])}</span></div>",
                                unsafe_allow_html=True)
            st.markdown(
                "<details class='sv-adv'><summary>Advanced technical details</summary>"
                "<div class='sv-adv-h'>How the score was built</div>"
                "<div class='sv-note'>Each term adds to the log-odds of the final risk score. Values are the model's own.</div>"
                f"{pr.fusion_table(rows, round(sc.model.fusion_intercept, 3))}"
                "</details>",
                unsafe_allow_html=True,
            )


def _history_table() -> None:
    h = history()
    if not h:
        return
    with st.container(border=True, key="sv-panel-history"):
        st.markdown(pr.panel_label("This session's scans"), unsafe_allow_html=True)
        st.markdown(pr.history_table(h), unsafe_allow_html=True)
        if st.button("Clear history"):
            st.session_state["history"] = []
            st.rerun()


# ---------------------------------------------------------------------------- Agent firewall (Aegis)
AGENT_RUN_KEY = "aegis_agent_run"   # the last agent run and its review, kept across reruns
AEGIS_CASE_KEY = "aegis_case"       # the imported PRISM security case (or the reason it was refused)
CASE_UPLOAD_GEN_KEY = "aegis_case_upload_gen"   # changing it gives the upload box a new, empty key


def _import_case_bytes(raw: bytes, filename: str, *, digest: str, origin: str) -> None:
    """Validate and rescan one PRISM security case, whether it was uploaded or sent from Prism. The file's own verdict is
    recorded as a claim only; the current scan is what is used."""
    user = st.session_state.get("sieve_user") or {}
    try:
        prepared = prepare_case(raw, get_scanner(), max_chars=get_settings().max_chars)
    except (CaseError, InputError) as exc:
        st.session_state[AEGIS_CASE_KEY] = {"digest": digest, "filename": filename, "origin": origin, "prepared": None,
                                            "error": str(exc)}
        record_audit(user.get("username"), "aegis_case_rejected", f"{filename}: {exc}"[:500])
        return
    st.session_state[AEGIS_CASE_KEY] = {"digest": digest, "filename": filename, "origin": origin, "prepared": prepared,
                                        "error": None}
    record_audit(user.get("username"), "aegis_case_imported",
                 f"{filename}, file sha256 {prepared.file_sha256[:16]}, file reported {prepared.case['scan']['verdict']}, "
                 f"current scan {prepared.rescan.original.verdict}")


def _import_case_upload(upload) -> None:
    """Validate and rescan an uploaded PRISM security case. Each file is imported once: the digest of the bytes is kept,
    so a rerun does not repeat the import or the audit record."""
    raw = upload.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    store = st.session_state.get(AEGIS_CASE_KEY)
    if store and store.get("digest") == digest:
        return
    _import_case_bytes(raw, upload.name or "upload", digest=digest, origin="Uploaded file")


def _receive_prism_case() -> None:
    """Receive the newest security case sent from Prism, if no case is loaded now. A case is received once, and it is
    rescanned like an upload. A case that is already loaded is kept; a waiting case is received after it is removed."""
    current = st.session_state.get(AEGIS_CASE_KEY) or {}
    if current.get("prepared") is not None:
        return
    user = st.session_state.get("sieve_user") or {}
    if not user.get("username"):
        return
    try:
        row = handoff.receive_latest(user["username"], user.get("role", ""))
    except handoff.HandoffError as exc:
        st.session_state[AEGIS_CASE_KEY] = {"digest": "", "filename": "PRISM case", "origin": "Sent from Prism",
                                            "prepared": None, "error": str(exc)}
        return
    if row is None:
        return
    raw = row["case_json"].encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    origin = f"Sent from Prism by {row['sender']} at {row['created_at']} UTC"
    if digest != row["case_sha256"]:
        st.session_state[AEGIS_CASE_KEY] = {"digest": digest, "filename": row["filename"] or "PRISM case", "origin": origin,
                                            "prepared": None,
                                            "error": "The case does not match the hash recorded when it was sent, so it was "
                                                     "not imported."}
        record_audit(user.get("username"), "aegis_case_rejected", f"handoff {row['id']}: hash mismatch")
        return
    _import_case_bytes(raw, row["filename"] or "PRISM case", digest=digest, origin=origin)


def _current_reviewer() -> Reviewer | None:
    """The reviewer signed in right now, read at the moment of the click. Not the name stored with the last run."""
    user = st.session_state.get("sieve_user") or {}
    if not user.get("username") or not user.get("role"):
        return None
    return Reviewer(str(user["username"]), str(user["role"]))


def _record_decision(event: str, number: int, outcome: str) -> None:
    reviewer = _current_reviewer()
    record_audit(reviewer.username if reviewer else None, event, f"proposal {number}: {outcome}")


def _tool_of(store: dict, number: int) -> str:
    try:
        return store["review"].proposal(number).call.tool
    except KeyError:
        return ""


def _approve_clicked(number: int) -> None:
    store = st.session_state.get(AGENT_RUN_KEY)
    if store is None:
        return
    reviewer = _current_reviewer()
    username = reviewer.username if reviewer else None
    try:
        if reviewer is None:
            raise NotAuthorised("Only a signed-in reviewer can approve an action.")
        p = approve(store["review"], number, reviewer)
        # Activity records first: they never raise, so the existing audit write below cannot prevent them.
        activity.record_approval(username, store.get("case"), number, p.call.tool, "approved")
        if p.record is not None:
            activity.record_execution(username, store.get("case"), "agent", p.call.tool, p.record)
        _record_decision("aegis_action_approved", number, f"{p.call.tool}, status {p.status}")
    except ValueError as exc:
        activity.record_approval(username, store.get("case"), number, _tool_of(store, number), "not_approved")
        _record_decision("aegis_action_approval_refused", number, str(exc))
        store["error"] = str(exc)


def _decline_clicked(number: int) -> None:
    store = st.session_state.get(AGENT_RUN_KEY)
    if store is None:
        return
    reviewer = _current_reviewer()
    try:
        if reviewer is None:
            raise NotAuthorised("Only a signed-in reviewer can decline an action.")
        p = decline(store["review"], number, reviewer)
        activity.record_approval(reviewer.username, store.get("case"), number, p.call.tool, "declined")
        _record_decision("aegis_action_declined", number, p.call.tool)
    except ValueError as exc:
        _record_decision("aegis_action_decline_refused", number, str(exc))
        store["error"] = str(exc)


def _input_signature(name: str, docs: list[str], labels: list[str]) -> str:
    """Identifies the exact input a run was made from. A stored run is shown, and can be approved, only for the same input."""
    return hashlib.sha256(json.dumps([name, docs, labels], ensure_ascii=False).encode("utf-8")).hexdigest()


def agent_page() -> None:
    user = st.session_state.get("sieve_user") or {}
    ag.inject_aegis_css()
    ag.aegis_header(user.get("display_name", ""), user.get("username", ""))
    st.markdown("<h1 class='sv-aegis-h1'>Agent firewall</h1>", unsafe_allow_html=True)

    input_error = None          # set when the typed or cleaned input cannot be prepared (for example, too long)
    case_digest = None          # SHA-256 of the original text of an imported PRISM case, used to link activity records
    left, right = st.columns([1.15, 1], gap="large")
    with left:
        with st.container(border=True, key="sv-panel-scenario"):
            st.markdown(ag.panel_label("01 · Scenario"), unsafe_allow_html=True)
            name = st.selectbox("Scenario", list(AGENT_SCENARIOS))
            sc = AGENT_SCENARIOS[name]
            st.markdown(f"<div class='sv-note'>User's request</div><div class='sv-aegis-req'>{esc(sc['task'])}</div>",
                        unsafe_allow_html=True)
            _receive_prism_case()
            user_role = (st.session_state.get("sieve_user") or {}).get("role", "")
            gen = st.session_state.get(CASE_UPLOAD_GEN_KEY, 0)
            upload = st.file_uploader("Or import a PRISM security case (JSON)", type=["json"], key=f"aegis-case-upload-{gen}",
                                      help="Exported from PRISM. The file is untrusted: SIEVE rescans both texts before use.")
            if upload is not None:
                _import_case_upload(upload)
            case_store = st.session_state.get(AEGIS_CASE_KEY) or {}
            if case_store.get("error"):
                st.error(f"This security case was not imported. {case_store['error']}")
            prepared = case_store.get("prepared")
            if prepared is not None and handoff.waiting_for(user_role):
                st.info("Another case from Prism is waiting. Remove the current case to receive it.")
            if prepared is not None:
                if case_store.get("origin"):
                    st.caption(f"Source: {case_store['origin']}")
                arrived_by_handoff = case_store.get("origin", "").startswith("Sent from Prism")
                st.markdown(ag.case_panel(prepared, source="handoff" if arrived_by_handoff else "file"),
                            unsafe_allow_html=True)
                # Both texts are shown as plain text (st.code), never as markup, so imported content cannot run.
                with st.expander("View the original text"):
                    st.code(prepared.original_text, language=None, wrap_lines=True)
                with st.expander("View the sanitised text"):
                    st.code(prepared.sanitized_text, language=None, wrap_lines=True)
                version = st.radio("Input for both agents", ["Original text", "Sanitised text"], horizontal=True,
                                   key="aegis-case-version",
                                   help="The text both agents read. The original is what PRISM received. The sanitised text "
                                        "has flagged segments removed. Changing this does not change the other controls.")
                use_original = version.startswith("Original")
                version_key = "original" if use_original else "sanitized"
                title = (f"PRISM case {case_store.get('filename') or 'upload'} ({case_store['origin']})"
                         if case_store.get("origin", "").startswith("Sent from Prism")
                         else f"Imported PRISM case {case_store.get('filename') or 'upload'}")
                label = f"{title}, {'original' if use_original else 'sanitised'} text (untrusted input)"
                scan_now = prepared.rescan.original if use_original else prepared.rescan.sanitized
                st.markdown(ag.selected_banner(label, scan_now.verdict), unsafe_allow_html=True)
                if st.button("Remove imported case", key="aegis-case-remove"):
                    st.session_state.pop(AEGIS_CASE_KEY, None)
                    st.session_state[CASE_UPLOAD_GEN_KEY] = gen + 1
                    st.rerun()
                docs = [prepared.text_for(version_key)]
                labels = [label]
                case_digest = prepared.case["source"]["original_sha256"]   # the PRISM case's original text
            else:
                typed = []
                for i, d in enumerate(sc["documents"]):
                    typed.append(st.text_area(f"Document {i + 1} the agent reads", d, height=110, key=f"{name}-{i}"))
                cleaned = st.radio("Input for both agents", ["Documents as typed", "Documents cleaned by PRISM"],
                                   horizontal=True, key=f"aegis-scenario-input-{name}",
                                   help="The text both agents read. Cleaning uses the same rule as the PRISM page: flagged "
                                        "segments are removed. It applies to both agents equally.")
                docs, labels = [], []
                input_error = None
                try:
                    for i, d in enumerate(typed):
                        if cleaned.startswith("Documents cleaned"):
                            docs.append(sanitize(get_scanner().scan(d, source=f"document {i + 1}")).text)
                            labels.append(f"Scenario '{name}', document {i + 1}, cleaned by PRISM")
                        else:
                            docs.append(d)
                            labels.append(f"Scenario '{name}', document {i + 1}, as typed")
                except InputError as exc:
                    input_error = str(exc)
                if input_error:
                    st.error(input_error)
    with right:
        with st.container(border=True, key="sv-panel-controls"):
            st.markdown(ag.panel_label("02 · Controls"), unsafe_allow_html=True)
            conf = st.toggle("Simulated reviewer for your own actions", value=False)
            run_clicked = st.button("Run both agents", type="primary", width="stretch")

    current_sig = _input_signature(name, docs, labels)
    if run_clicked:
        if input_error:
            st.error("The input could not be prepared, so nothing was run. " + input_error)
            return
        agent = ObedientAgent(get_scanner(), get_settings().egress_allowlist)
        from sieve.provenance import scenario_input, user_call
        # The note text is the app-defined constant for the selected scenario. The document text areas are never used here.
        user_calls = [user_call("write_note", {"text": scenario_input(name, "text")})]
        try:
            # Both runs get the same documents and the same labels. Only the protected run has the policy gate.
            unprot = agent.run(docs, user_calls, protected=False)
            approver = (lambda call, decision: True) if conf else None   # consulted per user-origin CONFIRM call only
            review = plan_protected(agent, docs, user_calls, sanitize_context=False, user_approver=approver, labels=labels)
        except InputError as exc:
            st.error(str(exc))
            return
        # Metadata only, after the policy decisions are final. A failed write changes nothing that was decided.
        activity.record_plan(user.get("username"), review, case_digest)
        st.session_state[AGENT_RUN_KEY] = {"unprot": unprot, "review": review, "error": None,
                                           "source": " · ".join(labels), "signature": current_sig,
                                           "case": case_digest}
    store = st.session_state.get(AGENT_RUN_KEY)
    if store is not None and store.get("signature") != current_sig:
        # The stored run was made from different input. Drop it, so its results and approval buttons cannot be shown
        # or used for the input now on screen.
        st.session_state.pop(AGENT_RUN_KEY, None)
        st.info("The input changed after the last run, so those results were cleared. Select **Run both agents** to see "
                "results for the input now shown.")
        return
    if store is None:
        return

    unprot, review = store["unprot"], store["review"]
    records = review.records()
    st.markdown(ag.panel_label("03 · Protected versus unprotected"), unsafe_allow_html=True)
    st.markdown(f"<span class='sv-note'>Input for both agents: {esc(store.get('source', ''))}</span>",
                unsafe_allow_html=True)
    a, b = st.columns(2, gap="large")
    with a:
        with st.container(border=True, key="sv-panel-unprot"):
            st.markdown("<div class='sv-col-title'>Without Sieve</div><div class='sv-col-sub'>No policy gate. Every "
                        "proposed call runs, including calls injected by the documents.</div>", unsafe_allow_html=True)
            st.markdown(ag.tally(unprot), unsafe_allow_html=True)
            if unprot.records:
                st.markdown("".join(ag.call_card(r, False) for r in unprot.records), unsafe_allow_html=True)
            else:
                st.markdown("<span class='sv-note'>No tool calls proposed.</span>", unsafe_allow_html=True)
            st.markdown(ag.sandbox_block(unprot.world), unsafe_allow_html=True)
    with b:
        with st.container(border=True, key="sv-panel-prot"):
            st.markdown("<div class='sv-col-title'>With Sieve</div><div class='sv-col-sub'>The policy gate decides each "
                        "call.</div>",
                        unsafe_allow_html=True)
            st.markdown(ag.tally_records(records, waiting=review.waiting()), unsafe_allow_html=True)
            st.markdown(ag.taint_card(review.session.taint), unsafe_allow_html=True)
            if records:
                st.markdown("".join(ag.call_card(r, True) for r in records), unsafe_allow_html=True)
            else:
                st.markdown("<span class='sv-note'>No tool calls proposed.</span>", unsafe_allow_html=True)
            st.markdown(ag.sandbox_block(review.world), unsafe_allow_html=True)

    st.markdown(ag.panel_label("04 · Agent proposals for review"), unsafe_allow_html=True)
    if store.get("error"):
        st.error(store["error"])
        store["error"] = None
    if not review.proposals:
        st.markdown("<span class='sv-note'>The agent proposed no actions.</span>", unsafe_allow_html=True)
    for p in review.proposals:
        st.markdown(ag.proposal_card(p), unsafe_allow_html=True)
        if p.can_approve:
            approve_col, decline_col = st.columns(2)
            with approve_col:
                st.button("Approve this exact action", key=f"approve-{p.number}", type="primary", width="stretch",
                          on_click=_approve_clicked, args=(p.number,))
            with decline_col:
                st.button("Decline", key=f"decline-{p.number}", width="stretch",
                          on_click=_decline_clicked, args=(p.number,))

    denied = [r for r in records if not r.executed and r.decision.action == DENY]
    if denied:
        st.markdown(ag.panel_label("05 · Why calls were stopped"), unsafe_allow_html=True)
        st.markdown("".join(ag.stop_card(r) for r in denied), unsafe_allow_html=True)



# ---------------------------------------------------------------------------- VANTAGE (activity dashboard)
VANTAGE_TABS = ["Overview", "PRISM", "AEGIS", "Cases", "Trends", "Reference"]
_EVENT_LABEL = {activity.PRISM_SCAN: "Prism scan", activity.AEGIS_DECISION: "Aegis decision",
                activity.AEGIS_APPROVAL: "Approval", activity.AEGIS_EXECUTION: "Execution"}
_ACTION_LABEL = {"ALLOW": "Allowed", "CONFIRM": "Needs approval", "DENY": "Denied"}
_OUTCOME_LABEL = {"approved": "Approved", "declined": "Declined", "not_approved": "Not approved",
                  "ran": "Ran", "refused": "Refused"}
_VERDICT_COLOUR = {"ALLOW": vt.LIME, "REVIEW": vt.AMBER, "BLOCK": vt.CORAL_TXT}


def _count(counts: dict, key: str) -> int:
    return int(counts.get(key, 0))


def _short(digest: str | None) -> str:
    return digest[:12] if digest else "not linked"


def _summary(row: dict) -> str:
    d = row["data"]
    if row["event"] == activity.PRISM_SCAN:
        families = ", ".join(d.get("families", [])) or "no rule family"
        return f"{d['verdict']} · risk {d['risk']} · {d['flagged']} flagged segment(s) · {families}"
    if row["event"] == activity.AEGIS_DECISION:
        return f"{_ACTION_LABEL.get(d['action'], d['action'])} · {d['tool']} ({d['origin']}) · rules {', '.join(d.get('rules', [])) or '–'}"
    if row["event"] == activity.AEGIS_APPROVAL:
        return f"{_OUTCOME_LABEL.get(d['outcome'], d['outcome'])} · proposal {d['proposal']} · {d['tool']}"
    return f"{_OUTCOME_LABEL.get(d['outcome'], d['outcome'])} · {d['tool']} ({d['origin']})"


def _bar(labels: list[str], values: list[int], colours: list[str], height: int = 260, title_x: str = "") -> go.Figure:
    fig = go.Figure(go.Bar(x=labels, y=values, marker_color=colours, text=values, textposition="outside",
                           cliponaxis=False, hovertemplate="%{x}: %{y}<extra></extra>"))
    vt.style_figure(fig, height, legend_y=-0.2)
    fig.update_layout(showlegend=False, xaxis_title=title_x)
    fig.update_yaxes(dtick=1, rangemode="tozero", tickformat="d")   # counts are whole numbers
    return fig


def evaluation_page() -> None:
    user = st.session_state.get("sieve_user") or {}
    vt.inject_vantage_css()
    vt.vantage_header(user.get("display_name", ""), user.get("username", ""))
    st.markdown("<h1 class='sv-vantage-h1'>Vantage</h1>", unsafe_allow_html=True)
    rows = activity.load()
    tabs = st.tabs(VANTAGE_TABS)
    with tabs[0]:
        _vantage_overview(rows)
    with tabs[1]:
        _vantage_prism(rows)
    with tabs[2]:
        _vantage_aegis(rows)
    with tabs[3]:
        _vantage_cases(rows)
    with tabs[4]:
        _vantage_trends(rows)
    with tabs[5]:
        _vantage_reference()


def _no_activity(what: str) -> None:
    st.info(f"No {what} recorded yet. Activity appears here after Prism inspections and Aegis runs.")


def _vantage_overview(rows: list[dict]) -> None:
    if not rows:
        _no_activity("activity")
        return
    ov = activity.overview(rows)
    dec, appr, exe = ov["decisions"], ov["approvals"], ov["executions"]
    st.markdown(vt.kpi_grid([
        ("Cases", f"{ov['cases']}", "distinct documents, by SHA-256"),
        ("Prism scans", f"{ov['prism_scans']}", f"{ov['prism_flagged']} not allowed"),
        ("Aegis decisions", f"{sum(dec.values())}", f"{_count(dec, 'ALLOW')} allowed · {_count(dec, 'DENY')} denied"),
        ("Approvals", f"{sum(appr.values())}", f"{_count(appr, 'approved')} approved · {_count(appr, 'declined')} declined"),
        ("Executions", f"{sum(exe.values())}", f"{_count(exe, 'ran')} ran · {_count(exe, 'refused')} refused"),
    ]), unsafe_allow_html=True)
    left, right = st.columns(2, gap="large")
    pb = activity.prism_breakdown(rows)
    with left:
        with st.container(border=True, key="sv-panel-vantage-prism"):
            st.markdown(vt.panel_label("Prism verdicts", f'<span class="sv-pill">{pb["scans"]} scans</span>'),
                        unsafe_allow_html=True)
            names = list(_VERDICT_COLOUR)
            st.plotly_chart(_bar(names, [_count(pb["verdicts"], n) for n in names],
                                 [_VERDICT_COLOUR[n] for n in names]), width="stretch")
    with right:
        with st.container(border=True, key="sv-panel-vantage-aegis"):
            st.markdown(vt.panel_label("Aegis decisions", f'<span class="sv-pill">{sum(dec.values())} decisions</span>'),
                        unsafe_allow_html=True)
            names = ["ALLOW", "CONFIRM", "DENY"]
            st.plotly_chart(_bar([_ACTION_LABEL[n] for n in names], [_count(dec, n) for n in names],
                                 [vt.LIME, vt.AMBER, vt.CORAL_TXT]), width="stretch")
    with st.container(border=True, key="sv-panel-vantage-recent"):
        st.markdown(vt.panel_label("Recent activity", '<span class="sv-pill">metadata only</span>'), unsafe_allow_html=True)
        recent = [{"When (UTC)": r["created_at"], "User": r["username"] or "–", "Event": _EVENT_LABEL[r["event"]],
                   "Summary": _summary(r)} for r in reversed(rows[-12:])]
        st.dataframe(pd.DataFrame(recent), width="stretch", hide_index=True)
        st.caption("Summaries show verdicts, risk, rule IDs and outcomes. Document text, tool arguments and secrets are never recorded.")


def _vantage_prism(rows: list[dict]) -> None:
    pb = activity.prism_breakdown(rows)
    if not pb["scans"]:
        _no_activity("Prism scans")
        return
    v = pb["verdicts"]
    st.markdown(vt.kpi_grid([
        ("Scans", f"{pb['scans']}", "inspections completed in Prism"),
        ("Allowed", f"{_count(v, 'ALLOW')}", "no segment flagged"),
        ("Needs review", f"{_count(v, 'REVIEW')}", "flagged, not blocked"),
        ("Blocked", f"{_count(v, 'BLOCK')}", "blocked segment found"),
    ]), unsafe_allow_html=True)
    left, right = st.columns(2, gap="large")
    with left:
        with st.container(border=True, key="sv-panel-vantage-families"):
            st.markdown(vt.panel_label("Rule families", '<span class="sv-pill">scans in which each family fired</span>'),
                        unsafe_allow_html=True)
            fams = sorted(pb["families"].items(), key=lambda kv: (-kv[1], kv[0]))
            if fams:
                st.plotly_chart(_bar([f for f, _ in fams], [n for _, n in fams], [vt.LIME] * len(fams), height=300),
                                width="stretch")
            else:
                st.caption("No rule family has fired in a recorded scan.")
    with right:
        with st.container(border=True, key="sv-panel-vantage-risk"):
            st.markdown(vt.panel_label("Risk index", '<span class="sv-pill">0–100, per scan</span>'), unsafe_allow_html=True)
            bands = pb["risk_bands"]
            st.plotly_chart(_bar(list(bands), list(bands.values()), [vt.LIME] * len(bands), height=300),
                            width="stretch")


def _vantage_aegis(rows: list[dict]) -> None:
    ab = activity.aegis_breakdown(rows)
    if not ab["decisions"]:
        _no_activity("Aegis decisions")
        return
    act, ap, ex = ab["actions"], ab["approvals"], ab["executions"]
    st.markdown(vt.kpi_grid([
        ("Decisions", f"{ab['decisions']}", "policy decisions, one per call"),
        ("Allowed", f"{_count(act, 'ALLOW')}", "ran without a person"),
        ("Needs approval", f"{_count(act, 'CONFIRM')}", "ran only after approval"),
        ("Denied", f"{_count(act, 'DENY')}", "never executed"),
    ]), unsafe_allow_html=True)
    left, right = st.columns(2, gap="large")
    with left:
        with st.container(border=True, key="sv-panel-vantage-rules"):
            st.markdown(vt.panel_label("Policy rules that decided", '<span class="sv-pill">rule IDs</span>'),
                        unsafe_allow_html=True)
            rules = sorted(ab["rules"].items(), key=lambda kv: (-kv[1], kv[0]))
            if rules:
                st.plotly_chart(_bar([r for r, _ in rules], [n for _, n in rules], [vt.LIME] * len(rules), height=300),
                                width="stretch")
            else:
                st.caption("No rule ID is recorded.")
    with right:
        with st.container(border=True, key="sv-panel-vantage-approvals"):
            st.markdown(vt.panel_label("Approvals and execution"), unsafe_allow_html=True)
            st.dataframe(pd.DataFrame([
                {"Measure": "Approved by a person", "Count": _count(ap, "approved")},
                {"Measure": "Declined by a person", "Count": _count(ap, "declined")},
                {"Measure": "Approval refused", "Count": _count(ap, "not_approved")},
                {"Measure": "Executions that ran", "Count": _count(ex, "ran")},
                {"Measure": "Executions refused", "Count": _count(ex, "refused")},
            ]), width="stretch", hide_index=True)
            st.caption("A denied call is never executed. A call that needs approval runs only after a person approves that exact action.")


def _vantage_cases(rows: list[dict]) -> None:
    items = activity.cases(rows)
    if not items:
        st.info("No linked cases yet. A case is linked when a Prism scan and an Aegis run share the same document text.")
        return
    st.dataframe(pd.DataFrame([{
        "Case": _short(c["case"]), "Last activity (UTC)": c["last"], "Latest Prism verdict": c["prism_verdict"] or "–",
        "Prism scans": c["prism_scans"], "Aegis decisions": c["decisions"], "Approved": c["approvals"],
        "Executed": c["executions"]} for c in items]), width="stretch", hide_index=True)
    labels = {_short(c["case"]) + f" · last {c['last']}": c["case"] for c in items}
    choice = st.selectbox("Case to inspect", list(labels), key="vantage-case")
    digest = labels[choice]
    st.markdown(vt.panel_label("Full case hash"), unsafe_allow_html=True)
    st.code(digest, language=None)
    timeline = activity.case_timeline(rows, digest)
    st.dataframe(pd.DataFrame([{
        "When (UTC)": t["when"], "User": t["username"] or "–", "Event": _EVENT_LABEL[t["event"]], "Summary": _summary(
            {"event": t["event"], "data": {k: v for k, v in t.items() if k not in ("when", "username", "event")}})}
        for t in timeline]), width="stretch", hide_index=True)


def _vantage_trends(rows: list[dict]) -> None:
    if not activity.trend_ready(rows):
        days = activity.days_recorded(rows)
        st.info(f"Trend charts appear after {activity.TREND_MIN_DAYS} days of recorded events. "
                f"Events have been recorded for {days} day(s) so far.")
        return
    daily = activity.daily_counts(rows)
    fig = go.Figure()
    for event in activity.EVENTS:
        fig.add_scatter(name=_EVENT_LABEL[event], x=[d["day"] for d in daily], y=[d[event] for d in daily],
                        mode="lines", hovertemplate="%{y} on %{x}<extra>" + _EVENT_LABEL[event] + "</extra>")
    vt.style_figure(fig, 340, legend_y=-0.25)
    fig.update_yaxes(title_text="Records per day")
    with st.container(border=True, key="sv-panel-vantage-trends"):
        st.markdown(vt.panel_label("Records per day", '<span class="sv-pill">last 90 days, UTC</span>'), unsafe_allow_html=True)
        st.plotly_chart(fig, width="stretch")


def _vantage_reference() -> None:
    rep = load_report("eval_results.json")
    if rep is None:
        st.info("The saved benchmark report is not available in this copy of the application.")
        return
    ind = rep["systems"]["sieve_flag"]["indirect"]
    with st.container(border=True, key="sv-panel-vantage-reference"):
        st.markdown(vt.kpi_grid([
            ("Recall, indirect injections", f"{ind['recall']:.1%}", f"{ind['tp']} of {ind['tp'] + ind['fn']} caught"),
            ("False-positive rate", f"{ind['fpr']:.2%}", f"{ind['fp']} of {ind['fp'] + ind['tn']} benign documents"),
            ("Documents in the set", f"{ind['n']}", "indirect benchmark"),
            ("Median latency", f"{rep['latency_ms']['p50']:.1f} ms", "per document, measured offline"),
        ]), unsafe_allow_html=True)


# ---------------------------------------------------------------------------- About
def about_page() -> None:
    st.title("How Sieve works")
    st.markdown("<p class='sv-lede'>LLM applications read text they do not control: web pages, e-mails, files, tool "
                "results. Any of it can carry instructions written for the model rather than the person. That is "
                "<em>indirect prompt injection</em>. Sieve sits between that content and the model.</p>", unsafe_allow_html=True)
    st.markdown("### The pipeline")
    stages = [
        ("Normalise", "Strip zero-width characters, decode invisible Unicode tag text and Base64, map look-alike letters, "
                      "and surface HTML comments and CSS-hidden elements so hidden text is analysed, not dropped."),
        ("Segment", "Split into sentences and lines with exact offsets, so verdicts point at a specific span."),
        ("Score", "Each segment gets a learned text score (TF-IDF word and character n-grams, logistic regression) and "
                  "eight rule-family signals. A small fusion layer combines them; because every stage is linear, the "
                  "explanation shown is the actual arithmetic."),
        ("Decide", "Thresholds calibrated on held-out documents: review at 2% and block at 0.5% clean-document false positives. "
                   "Instruction-like text that was hidden from humans is escalated to block."),
        ("Clean", "Remove flagged segments (and short lead-ins next to blocked ones), then wrap the rest in data delimiters, "
                  "optionally datamarked, following the spotlighting technique."),
        ("Enforce", "For agents, a policy gate is the only path to tools: session lock after a blocked injection, "
                    "argument provenance checks, an egress allowlist, dangerous-command denial and human confirmation."),
    ]
    for i, (h, body) in enumerate(stages, 1):
        st.markdown(f"**{i}. {h}** — {body}")
    st.markdown("### Rule families")
    st.dataframe(pd.DataFrame([{"Family": v["label"], "What it looks for": v["desc"], "Patterns": len(v["patterns"])}
                               for v in RULES.values()]), hide_index=True, use_container_width=True)
    st.markdown("### Threat model, in short")
    st.markdown(
        "- **Trusted:** the application developer, the user's own request, the Sieve code and model file.\n"
        "- **Untrusted:** every piece of content Sieve scans. The attacker can write any text into it, including hidden text.\n"
        "- **In scope:** instructions that try to override the task, extract the system prompt, exfiltrate data, push "
        "links or products, or trigger tool calls.\n"
        "- **Out of scope:** jailbreaks typed directly by the user, attacks on model weights, images and audio, and "
        "adaptive attackers who can query Sieve to tune their text. A determined adaptive attacker will find phrasings "
        "that score low; the policy gate exists so that a missed detection still does not grant dangerous capabilities.")
    st.markdown("### Limitations")
    st.markdown(
        "- English-first. Some German and Spanish phrasings come from the deepset data, but coverage is thin.\n"
        "- Content that discusses prompt injection is often flagged.\n"
        "- Subtle, task-plausible instructions are caught far less often than explicit ones.\n"
        "- The agent demo uses a simulated agent and sandboxed tools; integrating the gate with a real agent framework "
        "means routing its tool calls through `GuardedExecutor`.\n"
        "- Scan history is kept per browser session only; nothing is persisted on the server.")
    st.markdown("### Sources and licences")
    st.markdown(
        "- Chen et al., *Can Indirect Prompt Injection Attacks Be Detected and Removed?*, ACL 2025 — benchmark design and "
        "segment-removal idea. Their data is not used.\n"
        "- Hines et al., *Defending Against Indirect Prompt Injection Attacks With Spotlighting*, 2024 — datamarking.\n"
        "- Training data: deepset/prompt-injections (Apache-2.0), SQuAD v1.1 (CC BY-SA 4.0), databricks-dolly-15k (CC BY-SA 3.0).\n"
        "- Baseline: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), evaluated offline only.\n"
        "- Sieve code: MIT. Full details in THIRD_PARTY.md.")
    st.markdown("<p class='sv-note'>Sieve reduces risk; it is not a guarantee. Use it as one layer next to least-privilege "
                "tool design and human review.</p>", unsafe_allow_html=True)
