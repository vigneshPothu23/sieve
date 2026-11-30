"""PRISM-to-AEGIS handoff: a PRISM security case is passed to the Aegis workspace through the application database.

Why the database: each account has exactly one workspace, so a PRISM session and an Aegis session are never the same
session. A case travels as one row in ``case_handoffs``. On receipt, AEGIS validates it and rescans both texts exactly
as it does for an uploaded case, so the sender is not trusted.

Rules:
- Only an account whose role includes the Prism (inspect) module can send. The role is read from the database at send time.
- Only an account whose role includes the Aegis (firewall) module can receive.
- A case can be received once. Receiving is atomic: two reviewers cannot both receive the same case.
- A pending case expires after ``TTL_SECONDS``. Expired cases are never received.
- Sending replaces the sender's earlier pending case. Starting a new PRISM inspection cancels it.
- Every send, receipt and cancellation is written to the audit log.
"""
from __future__ import annotations

import hashlib
from contextlib import closing
from datetime import datetime, timedelta, timezone

from .auth import account_status, has_module_access, record_audit
from .auth.database import connect

TTL_SECONDS = 3600
_FMT = "%Y-%m-%d %H:%M:%S"


class HandoffError(ValueError):
    """The send or receipt is not allowed. The message says why."""


def _now(clock=None) -> datetime:
    return clock() if clock is not None else datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_FMT)


def _cutoff(clock=None) -> str:
    return _stamp(_now(clock) - timedelta(seconds=TTL_SECONDS))


def send_case(sender: str, case_json: str, filename: str, clock=None) -> int:
    """Send a PRISM security case to Aegis. Returns the new handoff id."""
    account = account_status(sender)
    if account is None or not account["is_active"] or not has_module_access(account["role"], "inspect"):
        raise HandoffError("Only an active Prism account can send a case to Aegis.")
    raw = case_json.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    created = _stamp(_now(clock))
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        replaced = db.execute("UPDATE case_handoffs SET status='replaced' WHERE sender=? AND status='pending'",
                              (account["username"],)).rowcount
        cur = db.execute("INSERT INTO case_handoffs(sender, filename, case_json, case_sha256, status, created_at) "
                         "VALUES (?,?,?,?,'pending',?)",
                         (account["username"], filename[:200], case_json, digest, created))
        new_id = int(cur.lastrowid)
    detail = f"handoff {new_id}, {filename[:120]}, sha256 {digest[:16]}" + (f", replaced {replaced} earlier" if replaced else "")
    record_audit(account["username"], "prism_case_sent_to_aegis", detail)
    return new_id


def cancel_pending(sender: str) -> int:
    """Cancel the sender's pending case, for example when they start a new inspection. Returns how many were cancelled."""
    with closing(connect()) as db, db:
        cur = db.execute("UPDATE case_handoffs SET status='cancelled' WHERE sender=? AND status='pending'", (sender,))
        count = cur.rowcount
    if count:
        record_audit(sender, "prism_case_handoff_cancelled", f"{count} pending case(s) cancelled after a new inspection")
    return count


def waiting_for(role: str, clock=None) -> bool:
    """True if a case is pending for Aegis. Does not receive it."""
    if not has_module_access(role, "firewall"):
        return False
    with closing(connect()) as db:
        row = db.execute("SELECT 1 FROM case_handoffs WHERE status='pending' AND created_at >= ? LIMIT 1",
                         (_cutoff(clock),)).fetchone()
    return row is not None


def receive_latest(username: str, role: str, clock=None) -> dict | None:
    """Receive the newest pending case, once. Returns its fields, or None if nothing is pending.

    The reviewer's role and active state are read from the database at receipt time."""
    account = account_status(username)
    if account is None or not account["is_active"]:
        raise HandoffError("This account is not active, so it cannot receive a case.")
    if account["role"] != role or not has_module_access(account["role"], "firewall"):
        raise HandoffError("Only an Aegis account can receive a case from Prism.")
    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT id, sender, filename, case_json, case_sha256, created_at FROM case_handoffs "
                         "WHERE status='pending' AND created_at >= ? ORDER BY id DESC LIMIT 1",
                         (_cutoff(clock),)).fetchone()
        if row is None:
            return None
        claimed = db.execute("UPDATE case_handoffs SET status='imported', claimed_by=?, claimed_at=? "
                             "WHERE id=? AND status='pending'",
                             (account["username"], _stamp(_now(clock)), row["id"])).rowcount
        if claimed != 1:
            return None
        result = dict(row)
    record_audit(account["username"], "aegis_case_received_from_prism",
                 f"handoff {result['id']} from {result['sender']}, {result['filename'][:120]}, "
                 f"sha256 {result['case_sha256'][:16]}")
    return result
