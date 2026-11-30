"""Activity records for the VANTAGE dashboard. Metadata only: never document content.

Each record is one row in the existing ``audit_events`` table. Its event name starts with ``analytics.`` and its details
field holds a small JSON object: a SHA-256 case hash, verdicts, risk, rule-family and rule IDs, actions and outcomes.
Document text, secrets and tool arguments are never written.

Recording is separate from security decisions. Every recorder runs after the decision it describes has been made. It
catches its own errors, returns False when a record could not be written, and never changes a verdict, a policy
decision or an execution. Records older than RETENTION_DAYS are deleted; account and other audit events are not.
"""
from __future__ import annotations

import json
import logging
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone

from .auth.auth import record_audit
from .auth.database import connect, init_db
from .engine import ALLOW
from .security_case import sha256_text

_log = logging.getLogger(__name__)

PRISM_SCAN = "analytics.prism_scan"
AEGIS_DECISION = "analytics.aegis_decision"
AEGIS_APPROVAL = "analytics.aegis_approval"
AEGIS_EXECUTION = "analytics.aegis_execution"
EVENTS = (PRISM_SCAN, AEGIS_DECISION, AEGIS_APPROVAL, AEGIS_EXECUTION)

RETENTION_DAYS = 90        # activity records older than this are deleted
TREND_MIN_DAYS = 14        # trend charts appear only once records have spanned this many days
_MAX_DETAILS = 1000        # audit details are stored up to this length; a larger record is not written
_MAX_RULES = 8
_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"   # SQLite CURRENT_TIMESTAMP, UTC


def case_hash(text: str) -> str:
    """Identifies a document by the SHA-256 of its text. The text itself is not stored."""
    return sha256_text(text)


def _rules(decision) -> list[str]:
    """The rule IDs that decided a call, each once and in order. A rule can apply more than once to one call."""
    return list(dict.fromkeys(decision.rule_ids))[:_MAX_RULES]


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _stamp(moment: datetime) -> str:
    return moment.strftime(_TIME_FORMAT)


def _write(username: str | None, event: str, build) -> bool:
    try:
        details = json.dumps(build(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if len(details) > _MAX_DETAILS:
            raise ValueError("activity record is too large")
        record_audit(username, event, details)
        return True
    except Exception:
        # The decision this record describes has already been made and is not changed by a failed write.
        _log.warning("An activity record could not be written: %s", event)
        return False


def record_prism_scan(username: str | None, text: str, source: str, result) -> bool:
    """One PRISM scan: the verdict, risk and which rule families fired. Not the text."""
    def build():
        families = sorted({hit.rule for segment in result.segments for hit in segment.rule_hits})
        return {"case": case_hash(text), "source": source, "verdict": result.verdict,
                "risk": int(round(result.risk)), "segments": len(result.segments),
                "flagged": len(result.flagged), "families": families[:_MAX_RULES]}
    return _write(username, PRISM_SCAN, build)


def record_decision(username: str | None, case: str | None, origin: str, tool: str, decision) -> bool:
    """One AEGIS policy decision for one call: ALLOW, CONFIRM or DENY, with its rule IDs. Not the arguments."""
    def build():
        return {"case": case, "origin": origin, "tool": tool, "action": decision.action,
                "rules": _rules(decision)}
    return _write(username, AEGIS_DECISION, build)


def record_execution(username: str | None, case: str | None, origin: str, tool: str, record) -> bool:
    """A guarded execution that has finished: ran, or was refused by the executor. Not the output or the arguments."""
    def build():
        return {"case": case, "origin": origin, "tool": tool, "outcome": "ran" if record.executed else "refused",
                "rules": _rules(record.decision), "approved": bool(record.approved)}
    return _write(username, AEGIS_EXECUTION, build)


def record_approval(username: str | None, case: str | None, number: int, tool: str, outcome: str) -> bool:
    """A human decision on one proposal. outcome: 'approved', 'declined' or 'not_approved' (the approval was refused)."""
    def build():
        return {"case": case, "proposal": int(number), "tool": tool, "outcome": outcome}
    return _write(username, AEGIS_APPROVAL, build)


def record_plan(username: str | None, review, case: str | None) -> list[bool]:
    """Records the decisions of one protected run and the executions that have finished in it. A proposal still waiting
    for a person is recorded as a decision only; its execution is recorded once it has been decided."""
    results = []
    for record in review.user_records:
        results.append(record_decision(username, case, "user", record.call.tool, record.decision))
        results.append(record_execution(username, case, "user", record.call.tool, record))
    for proposal in review.proposals:
        results.append(record_decision(username, case, "agent", proposal.call.tool, proposal.decision))
        if proposal.record is not None and proposal.decided_by is None:
            # Blocked by policy before any person was asked, so nothing was approved and nothing ran.
            results.append(record_execution(username, case, "agent", proposal.call.tool, proposal.record))
    return results


# ---------------------------------------------------------------------------- reading and retention

def purge_expired(now: datetime | None = None) -> int:
    """Deletes activity records older than RETENTION_DAYS. Returns how many were deleted. Other audit events stay."""
    cutoff = _stamp((now or _now()) - timedelta(days=RETENTION_DAYS))
    try:
        init_db()
        with closing(connect()) as db, db:
            cursor = db.execute(f"DELETE FROM audit_events WHERE event IN ({','.join('?' * len(EVENTS))}) "
                                "AND created_at < ?", (*EVENTS, cutoff))
            return cursor.rowcount
    except Exception:
        _log.warning("Activity retention could not run.")
        return 0


def load(now: datetime | None = None) -> list[dict]:
    """Activity records from the retention window, oldest first. Each row has username, event, created_at and data (the
    parsed JSON). Rows older than RETENTION_DAYS are not returned, even if the purge has not run yet."""
    cutoff = _stamp((now or _now()) - timedelta(days=RETENTION_DAYS))
    init_db()
    sql = (f"SELECT username, event, details, created_at FROM audit_events WHERE event IN "
           f"({','.join('?' * len(EVENTS))}) AND created_at >= ? ORDER BY id")
    with closing(connect()) as db:
        rows = db.execute(sql, (*EVENTS, cutoff)).fetchall()
    out = []
    for row in rows:
        try:
            data = json.loads(row["details"])
        except ValueError:
            continue
        if isinstance(data, dict):
            out.append({"username": row["username"], "event": row["event"], "created_at": row["created_at"], "data": data})
    return out


def _when(row: dict) -> datetime:
    return datetime.strptime(row["created_at"], _TIME_FORMAT)


def first_recorded(rows: list[dict]) -> datetime | None:
    return min((_when(r) for r in rows), default=None)


def days_recorded(rows: list[dict], now: datetime | None = None) -> int:
    first = first_recorded(rows)
    return 0 if first is None else ((now or _now()) - first).days


def trend_ready(rows: list[dict], now: datetime | None = None) -> bool:
    """Trend charts are shown only once the records span at least TREND_MIN_DAYS."""
    first = first_recorded(rows)
    return first is not None and (now or _now()) - first >= timedelta(days=TREND_MIN_DAYS)


# ---------------------------------------------------------------------------- aggregation (pure functions)

def overview(rows: list[dict]) -> dict:
    prism = [r["data"] for r in rows if r["event"] == PRISM_SCAN]
    decisions = [r["data"] for r in rows if r["event"] == AEGIS_DECISION]
    approvals = [r["data"] for r in rows if r["event"] == AEGIS_APPROVAL]
    executions = [r["data"] for r in rows if r["event"] == AEGIS_EXECUTION]
    cases = {d["case"] for d in prism + decisions + approvals + executions if d.get("case")}
    return {
        "cases": len(cases),
        "prism_scans": len(prism),
        "prism_flagged": sum(1 for d in prism if d["verdict"] != ALLOW),
        "aegis_decisions": len(decisions),
        "unlinked_decisions": sum(1 for d in decisions if not d.get("case")),
        "decisions": dict(Counter(d["action"] for d in decisions)),
        "approvals": dict(Counter(d["outcome"] for d in approvals)),
        "executions": dict(Counter(d["outcome"] for d in executions)),
    }


def prism_breakdown(rows: list[dict]) -> dict:
    prism = [r["data"] for r in rows if r["event"] == PRISM_SCAN]
    families = Counter(f for d in prism for f in d.get("families", []))
    return {
        "scans": len(prism),
        "verdicts": dict(Counter(d["verdict"] for d in prism)),
        "families": dict(families),          # number of scans in which each rule family fired
        "risk_bands": _risk_bands(d["risk"] for d in prism),
    }


_BANDS = ((0, 19, "0–19"), (20, 39, "20–39"), (40, 59, "40–59"), (60, 79, "60–79"), (80, 100, "80–100"))


def _risk_bands(risks) -> dict:
    counts = {label: 0 for _, _, label in _BANDS}
    for risk in risks:
        for low, high, label in _BANDS:
            if low <= risk <= high:
                counts[label] += 1
                break
    return counts


def aegis_breakdown(rows: list[dict]) -> dict:
    decisions = [r["data"] for r in rows if r["event"] == AEGIS_DECISION]
    rules = Counter(rule for d in decisions for rule in d.get("rules", []))
    return {
        "decisions": len(decisions),
        "actions": dict(Counter(d["action"] for d in decisions)),
        "rules": dict(rules),
        "approvals": dict(Counter(r["data"]["outcome"] for r in rows if r["event"] == AEGIS_APPROVAL)),
        "executions": dict(Counter(r["data"]["outcome"] for r in rows if r["event"] == AEGIS_EXECUTION)),
    }


def cases(rows: list[dict]) -> list[dict]:
    """One entry per case hash, newest activity first. The latest PRISM verdict is shown when there is one."""
    grouped: dict[str, list[dict]] = {}
    for row in rows:
        if row["data"].get("case"):
            grouped.setdefault(row["data"]["case"], []).append(row)
    out = []
    for digest, items in grouped.items():
        scans = [r for r in items if r["event"] == PRISM_SCAN]
        latest_scan = scans[-1]["data"]["verdict"] if scans else None
        out.append({
            "case": digest,
            "first": items[0]["created_at"],
            "last": items[-1]["created_at"],
            "prism_scans": len(scans),
            "prism_verdict": latest_scan,
            "decisions": sum(1 for r in items if r["event"] == AEGIS_DECISION),
            "approvals": sum(1 for r in items if r["event"] == AEGIS_APPROVAL and r["data"]["outcome"] == "approved"),
            "executions": sum(1 for r in items if r["event"] == AEGIS_EXECUTION and r["data"]["outcome"] == "ran"),
        })
    return sorted(out, key=lambda c: c["last"], reverse=True)


def case_timeline(rows: list[dict], digest: str) -> list[dict]:
    """Every activity record linked to one case, oldest first. Contains metadata only."""
    return [{"when": r["created_at"], "username": r["username"], "event": r["event"], **r["data"]}
            for r in rows if r["data"].get("case") == digest]


def daily_counts(rows: list[dict], now: datetime | None = None, days: int = RETENTION_DAYS) -> list[dict]:
    """Records per UTC day for the last ``days`` days, one row per day with a count per event, zero-filled."""
    today = (now or _now()).date()
    buckets = {today - timedelta(days=offset): Counter() for offset in range(days - 1, -1, -1)}
    for row in rows:
        day = _when(row).date()
        if day in buckets:
            buckets[day][row["event"]] += 1
    return [{"day": day.isoformat(), **{event: buckets[day][event] for event in EVENTS}} for day in sorted(buckets)]
