"""Human approval for agent-proposed actions (rule O2).

An agent proposes an action through ``model_call`` (sieve/provenance.py). That produces an agent-origin call, with
agent provenance on every argument, sealed by the trusted builder. The gate never runs such a call on the agent's
say-so. A human reviews the exact action and the policy decision the gate reports for it. The approval component then
calls :func:`bind_agent_action`, which returns an :class:`ApprovalBinding`. The binding:

* is sealed (integrity domain ``APPROVAL_DOMAIN``) over the call's tool, origin, arguments and provenance, and over
  the fingerprint of the exact decision, the approver's name, a single-use nonce and the expiry time. A binding made for
  one action or one decision cannot be used for another, and a changed field fails the seal check;
* expires ``APPROVAL_TTL_SECONDS`` after it is issued (or after ``ttl_seconds``, if given). An expired binding is refused;
* can be used once. Execution consumes it immediately before invocation, after every check has passed;
* is only issued for CONFIRM decisions, and only for an agent-origin call whose seal verifies. A DENY is never
  approvable, and the executor re-checks the policy before any approval is used.

The agent cannot create a binding. Its output reaches the gate only through ``model_call``, which never creates one.

Limitations:
* The binding records the approver's name. It does not check who the approver is. That is the job of
  :func:`sieve.agent_workflow.approve`, which authorises a signed-in reviewer against the account database before it
  calls this module. A caller that calls :func:`bind_agent_action` directly is trusted, because the gate runs in one process.
* A human can approve a harmful action. P1 (taint lock), P3 (egress) and P5 (confirmation) still apply, and P1
  denies egress, destructive and financial actions in a tainted session whatever the approval. See THREAT_MODEL.md.
"""
from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from . import integrity
from .policy import ApprovalBase, CONFIRM, ORIGIN_AGENT, Decision, ToolCall

APPROVAL_DOMAIN = integrity.APPROVAL_DOMAIN
APPROVAL_TTL_SECONDS = 300.0          # how long a person's approval stays usable
MAX_TTL_SECONDS = 3600.0

_CAP = object()                       # held only by this module
_CONSUMED: set[str] = set()           # nonces of bindings already used, for this process
_CONSUMED_LOCK = threading.Lock()
_now = time.time                      # the clock; tests replace it to check expiry


def decision_fingerprint(decision: Decision) -> str:
    """Canonical text of a decision: its action, rule ids and reasons. Any change to them changes the fingerprint."""
    return json.dumps({"action": decision.action, "rule_ids": list(decision.rule_ids), "reasons": list(decision.reasons)},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _extra(fingerprint: str, approver: str, nonce: str, expires_at: float) -> dict[str, str]:
    return {"decision": fingerprint, "approver": approver, "nonce": nonce, "expires": f"{expires_at:.6f}"}


@dataclass(frozen=True, eq=False)
class ApprovalBinding(ApprovalBase):
    """A human approval for one agent-proposed call and one exact decision. Created only by bind_agent_action."""
    tool: str
    origin: str
    args: Mapping
    provenance: Mapping
    decision: str          # fingerprint of the decision the human approved
    approver: str
    nonce: str
    issued_at: float
    expires_at: float
    seal: str
    _cap: object = field(repr=False)

    def __post_init__(self) -> None:
        if self._cap is not _CAP:
            raise TypeError("ApprovalBinding is created only by sieve.approval.bind_agent_action")

    def check(self, snap: ToolCall, decision: Decision) -> str | None:
        """None if this binding was issued for ``snap`` under ``decision``. Otherwise the reason it does not apply."""
        if type(snap.origin) is not str or snap.origin != ORIGIN_AGENT:
            return "the call is not agent-proposed"
        if decision.action != CONFIRM:
            return f"the current decision is {decision.action}, not CONFIRM"
        fingerprint = decision_fingerprint(decision)
        if fingerprint != self.decision:
            return "the policy decision changed after the human approved it"
        if type(self.expires_at) is not float or _now() > self.expires_at:
            return "the approval has expired; ask for a new one"
        if not integrity.verify(self.seal, snap.tool, snap.origin, snap.args, snap.provenance,
                                domain=APPROVAL_DOMAIN, extra=_extra(fingerprint, self.approver, self.nonce, self.expires_at)):
            return "the approval was not given for these exact arguments"
        return None

    def consume(self) -> bool:
        """Mark this binding used. Returns False if it was already used, so it can never authorise a second run."""
        with _CONSUMED_LOCK:
            if self.nonce in _CONSUMED:
                return False
            _CONSUMED.add(self.nonce)
            return True

    def label(self) -> str:
        return f"human approval by {self.approver}"


def bind_agent_action(call: ToolCall, decision: Decision, approver: str, *,
                      ttl_seconds: float = APPROVAL_TTL_SECONDS) -> ApprovalBinding:
    """Issue a binding for an agent-proposed call and the exact decision a human has reviewed.

    ``decision`` is the decision the gate reported for ``call`` (``PolicyEngine.evaluate``), and it must be CONFIRM.
    Raises TypeError or ValueError if the call is not an agent-origin call sealed by the trusted builder, if the
    decision is not CONFIRM, if ``approver`` is not a non-empty name, or if the lifetime is not usable.
    """
    if type(call) is not ToolCall:
        raise TypeError("only a ToolCall can be approved")
    if type(call.origin) is not str or call.origin != ORIGIN_AGENT:
        raise ValueError("only an agent-proposed call takes this approval; user-origin calls use the approver callback")
    if type(decision) is not Decision or type(decision.action) is not str or decision.action != CONFIRM:
        raise ValueError("only a CONFIRM decision can be approved; a DENY is never overridden")
    if type(approver) is not str or not approver.strip():
        raise ValueError("the approver must be a non-empty name")
    if type(ttl_seconds) not in (int, float) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError(f"the approval lifetime must be more than 0 and at most {MAX_TTL_SECONDS:.0f} seconds")
    args = dict(call.args)
    provenance = dict(call.provenance or {})
    if not integrity.verify(call.seal, call.tool, call.origin, args, provenance):
        raise ValueError("the call is not sealed by the trusted builder, so it cannot be approved")
    fingerprint = decision_fingerprint(decision)
    nonce = secrets.token_hex(16)
    issued_at = float(_now())
    expires_at = issued_at + float(ttl_seconds)
    seal = integrity.seal(call.tool, ORIGIN_AGENT, args, provenance, domain=APPROVAL_DOMAIN,
                          extra=_extra(fingerprint, approver, nonce, expires_at))
    return ApprovalBinding(tool=call.tool, origin=ORIGIN_AGENT, args=MappingProxyType(args),
                           provenance=MappingProxyType(provenance), decision=fingerprint, approver=approver,
                           nonce=nonce, issued_at=issued_at, expires_at=expires_at, seal=seal, _cap=_CAP)
