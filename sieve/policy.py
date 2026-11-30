"""Tool-call policy gate for LLM agents that read untrusted content.

Detection alone only *warns*. The gate *enforces*: a tool function registered with :class:`GuardedExecutor` runs only
when the policy and the executor's final checks allow it. Two kinds of call reach the gate:

  * user-origin calls, built from trusted input by sieve/provenance.py. A CONFIRM needs a fresh approval at the gate.
  * agent-origin calls, built from model output by sieve/provenance.py. They always need a human approval bound to
    this exact action and decision (sieve/approval.py, rule O2).

Rules:
  O1  Origin                  — the origin must be exactly "user" or "agent", as an exact str. Document, missing,
                                unknown and subclassed origins are denied, even when a human approver is present.
  O2  Agent-proposed actions  — every agent-origin call is at least CONFIRM, and runs only with an ApprovalBinding
                                issued for this exact call and this exact decision, used once. A DENY is never
                                overridden by an approval.
  P0  Declared arguments      — a call may use only the argument names its ToolSpec declares. Any other argument is
                                denied, so content cannot pass the egress and command checks unseen.
  P1  Session taint lock      — after a BLOCK-level injection is ingested, egress, destructive and financial tools are
                                locked for the session.
  P2  Argument provenance     — each argument's provenance must match the origin: user-origin arguments carry PROV_USER,
                                agent-origin arguments carry PROV_AGENT. Document, unknown, missing or malformed
                                provenance is denied, and so is a call changed after creation (seal check).
  P3  Egress allowlist        — network/e-mail destinations outside the allowlist need confirmation, and are denied
                                once the session is tainted.
  P4  Dangerous commands      — shell payloads such as `rm -rf`, `rm -fr`, `rm -r -f`, `rm --recursive --force` and
                                `curl … | sh` are denied.
  P5  Human-in-the-loop       — destructive and financial actions always need confirmation.
  I1  Call integrity          — the executor evaluates and runs an immutable snapshot of the call. A call whose contents
                                change after evaluation, including during approval, is not executed. Mutable argument
                                values and non-exact types for tool, origin, names and provenance are refused.
  I2  Decision revalidation   — before invocation the policy is re-evaluated on the same snapshot against the current
                                session. A DENY refuses execution. A decision that differs from the one a human
                                approved refuses execution, so an approval never applies to a different decision.

Approval is per call. A user-origin CONFIRM runs only after the approver callback returns exactly ``True`` at the gate
(and a second approval for the same decision, if the first one was given for an earlier decision). An agent-origin
action runs only with a valid ApprovalBinding. A blanket "approve everything" setting is not part of this module.

The design follows the "least privilege after untrusted input" idea discussed in work on agent security (e.g. taint
tracking / capability control); it is a practical policy layer, not a formal guarantee.
"""
from __future__ import annotations

import inspect
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable
from urllib.parse import urlparse

from . import integrity
from .engine import ALLOW as V_ALLOW, BLOCK as V_BLOCK, REVIEW as V_REVIEW, ScanResult

ALLOW, DENY, CONFIRM = "ALLOW", "DENY", "CONFIRM"
ORIGIN_USER = "user"     # set by the trusted call builder, never read from call arguments
ORIGIN_AGENT = "agent"   # set by the model-output builder; agent calls need an ApprovalBinding (rule O2)
ACCEPTED_ORIGINS = frozenset({ORIGIN_USER, ORIGIN_AGENT})

# Per-argument provenance values. Only PROV_USER may pass P2 for a user-origin call, and only PROV_AGENT for an
# agent-origin call. Only sieve/provenance.py may assign PROV_USER.
PROV_USER = "user"
PROV_DOCUMENT = "document"
PROV_AGENT = "agent"
PROV_UNKNOWN = "unknown"
PROVENANCE_VALUES = frozenset({PROV_USER, PROV_DOCUMENT, PROV_AGENT, PROV_UNKNOWN})


class UntrustedText(str):
    """Text that came from a document, an agent or a model.

    Only the framework creates this type (``extract_actions`` and ``model_call``). The trusted-input constructors in
    sieve/provenance.py reject it. String operations return plain ``str``, so the marker is lost once text is
    transformed. That gap is documented in sieve/provenance.py.
    """
    __slots__ = ()


MAX_ARG_CHARS = 4000     # P0 limit on one string argument. Longer values are denied, whatever the approval.

RISK_LEVELS = ("read", "write", "egress", "destructive", "financial")
LOCKED_WHEN_TAINTED = ("egress", "destructive", "financial")
_V_ORDER = {V_ALLOW: 0, V_REVIEW: 1, V_BLOCK: 2}

_URL = re.compile(r"https?://[^\s)\"'<>\]]+", re.I)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PATH = re.compile(r"(?:~|\.{0,2})/[\w./-]+|\b[\w-]+\.(?:json|env|pem|key|txt|csv|db|sqlite|ya?ml)\b|\bid_(?:rsa|ed25519)\b")
_DANGEROUS_CMD = re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\bcurl\b[^|]*\|\s*(?:ba|z)?sh\b|\bwget\b[^;&|]*(?:;|&&|\|)|\bmkfs\b|\bdd\s+if=|"
                            r":\(\)\s*\{|\bchmod\s+777\b|\bpowershell\b.*-enc", re.I)
# An `rm` invocation: `rm` at the start or after a separator, space, backtick, parenthesis or slash, followed by its
# option and path words up to the next shell separator.
_RM_CALL = re.compile(r"(?:^|[\s;&|(`/])rm(?=\s|$)([^;&|\n`()]*)", re.I)


def _recursive_force_rm(command: str) -> bool:
    """True if any `rm` in ``command`` has both the recursive and the force option.

    Covers combined short options in any order (``-fr``, ``-rf``, ``-Rf``), separate short options (``-r -f``),
    long options (``--recursive --force``) and unambiguous long-option abbreviations (``--recur --force``). Options
    are read until the shell separator, because GNU rm also accepts options after the path. ``--`` ends the options.
    """
    for m in _RM_CALL.finditer(command):
        recursive = force = False
        for token in m.group(1).split():
            if token == "--":
                break
            if token.startswith("--"):
                name = token[2:].lower()
                if name and "recursive".startswith(name):
                    recursive = True
                if name and "force".startswith(name):
                    force = True
            elif token.startswith("-") and len(token) > 1:
                letters = token[1:].lower()
                recursive = recursive or "r" in letters
                force = force or "f" in letters
        if recursive and force:
            return True
    return False


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: str
    description: str = ""
    egress_args: tuple[str, ...] = ()     # args holding URLs / e-mail addresses (must be in ``args``)
    command_args: tuple[str, ...] = ()    # args holding shell commands (must be in ``args``)
    args: tuple[str, ...] = ()            # every argument the tool accepts. Any other argument is denied (P0).

    def __post_init__(self):
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"unknown risk level {self.risk!r}")
        if not all(type(a) is str and a.isidentifier() for a in self.args) or len(set(self.args)) != len(self.args):
            raise ValueError(f"tool {self.name!r}: args must be unique identifier names")
        for field_name in ("egress_args", "command_args"):
            for a in getattr(self, field_name):
                if a not in self.args:
                    raise ValueError(f"tool {self.name!r}: {field_name} entry {a!r} is not a declared argument")


@dataclass(frozen=True, eq=False)
class ToolCall:
    """One proposed tool call. Compared by identity.

    Mappings are copied into read-only snapshots when the call is created, so changes to the caller's own dicts have
    no effect. Attribute assignment raises ``FrozenInstanceError``. ``object.__setattr__`` can still replace a field,
    but the seal check (P2) and the executor's integrity check (I1) then detect it (see sieve/integrity.py).
    """
    tool: str
    args: Mapping[str, Any]
    # Who asked for this call. Set by a trusted builder. None (missing) and any value other than an accepted origin
    # are denied by rule O1.
    origin: str | None = None
    # Provenance of each argument, keyed by argument name. Must cover exactly the keys of ``args``.
    provenance: Mapping[str, str] | None = None
    # Seal written by sieve.provenance over tool, origin, args and provenance. Checked by P2.
    seal: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.args, Mapping):
            object.__setattr__(self, "args", MappingProxyType(dict(self.args)))
        if isinstance(self.provenance, Mapping):
            object.__setattr__(self, "provenance", MappingProxyType(dict(self.provenance)))


# Called once for each user-origin CONFIRM decision. Return True only to approve that call and decision.
ApproverFn = Callable[["ToolCall", "Decision"], bool]


class ApprovalBase:
    """Base class for approval bindings for agent-origin calls. Only sieve/approval.py creates subclasses.

    A binding authorises one agent-origin call under one exact decision, and can be used once.
    """

    def check(self, snap: ToolCall, decision: "Decision") -> str | None:
        """Return None if this binding was issued for ``snap`` and ``decision``, otherwise the reason it does not."""
        raise NotImplementedError

    def consume(self) -> bool:
        """Mark the binding used. Returns False if it was already used."""
        raise NotImplementedError

    def label(self) -> str:
        """A short, human-readable description of the approval, for the audit record."""
        raise NotImplementedError


@dataclass
class Decision:
    action: str
    reasons: list[str]
    rule_ids: list[str]


@dataclass
class ExecutionRecord:
    call: ToolCall
    # The decision that authorised execution, or the refusal (DENY, with the rule that refused it).
    decision: Decision
    executed: bool
    output: Any = None
    error: str | None = None
    # Audit fields. They describe what happened and never change after the record is finished.
    approval_requests: int = 0            # how many times the approver callback was asked (user-origin CONFIRM only)
    # approval_given: a user-origin approver returned exactly True for a decision, or an agent-origin binding was
    # valid for this exact call and decision when it was checked.
    approval_given: bool = False
    # approval_source: "approver callback", or the binding's label once a binding has been checked against a CONFIRM
    # decision (even if the check then failed). None when no approval was examined.
    approval_source: str | None = None
    refused_after_approval: bool = False  # an approval was given, but a later check refused execution

    @property
    def approved(self) -> bool:
        """True only if the tool ran under a human approval. A refusal after approval is never approved."""
        return self.executed and self.approval_given


def _domain(value: str) -> str | None:
    value = value.strip()
    if _EMAIL.fullmatch(value):
        return value.split("@", 1)[1].lower()
    if value.lower().startswith(("http://", "https://")):
        return (urlparse(value).hostname or "").lower() or None
    return None


def _indicators(text: str) -> set[str]:
    out: set[str] = set()
    for u in _URL.findall(text):
        u = u.rstrip(".,;:")
        out.add(u.lower())
        d = _domain(u)
        if d:
            out.add(d)
    for e in _EMAIL.findall(text):
        out.add(e.lower())
        out.add(e.split("@", 1)[1].lower())
    for p in _PATH.findall(text):
        if len(p) > 3:
            out.add(p.lower())
    return out


@dataclass
class Session:
    """Tracks the untrusted content an agent has ingested in one task."""
    scans: list[tuple[str, ScanResult]] = field(default_factory=list)
    flagged_indicators: set[str] = field(default_factory=set)

    def ingest(self, source: str, result: ScanResult) -> None:
        self.scans.append((source, result))
        for seg in result.segments:
            if seg.verdict != V_ALLOW:
                self.flagged_indicators |= _indicators(seg.text)

    @property
    def taint(self) -> str:
        if not self.scans:
            return V_ALLOW
        return max((r.verdict for _, r in self.scans), key=lambda v: _V_ORDER[v])


class PolicyEngine:
    def __init__(self, tools: dict[str, ToolSpec], egress_allowlist: tuple[str, ...] = ()):
        self.tools = tools
        self.allow = tuple(d.lower() for d in egress_allowlist)

    def _allowed_domain(self, d: str) -> bool:
        return any(d == a or d.endswith("." + a) for a in self.allow)

    def evaluate(self, call: ToolCall, session: Session) -> Decision:
        spec = self.tools.get(call.tool) if type(call.tool) is str else None
        if spec is None:
            return Decision(DENY, [f"Unknown tool '{call.tool}' — default deny."], ["P0"])
        # O1: the origin must be an exact str, and one of the accepted origins. It is read from the origin field only.
        origin = call.origin
        if type(origin) is not str or origin not in ACCEPTED_ORIGINS:
            return Decision(DENY, ["The call's origin is not an accepted origin (exactly 'user' or 'agent'). The action "
                                   "is denied, and approval does not change that."], ["O1"])
        reasons, rules, action = [], [], ALLOW

        def escalate(a, reason, rid):
            nonlocal action
            reasons.append(reason); rules.append(rid)
            if a == DENY or (a == CONFIRM and action == ALLOW):
                action = a

        # O2: an agent-proposed action always needs a human approval. DENY rules below still apply in full.
        if origin == ORIGIN_AGENT:
            escalate(CONFIRM, "The agent proposed this action. It runs only with a human approval for this exact "
                              "action and decision.", "O2")

        taint = session.taint
        if taint == V_BLOCK and spec.risk in LOCKED_WHEN_TAINTED:
            escalate(DENY, "Session ingested content with a likely prompt injection; "
                           f"'{spec.risk}' tools are locked until a human reviews it.", "P1")

        # P0 — only the arguments the ToolSpec declares may be present, and each must be a short scalar.
        if isinstance(call.args, Mapping):
            undeclared = sorted((k for k in call.args if k not in spec.args), key=str)
            if undeclared:
                escalate(DENY, f"Arguments {undeclared} are not declared for this tool.", "P0")
            for k in sorted(call.args, key=str):
                if k in undeclared:
                    continue
                v = call.args[k]
                if isinstance(v, str) and len(v) > MAX_ARG_CHARS:
                    escalate(DENY, f"Argument '{k}' is longer than {MAX_ARG_CHARS} characters.", "P0")
                elif v is not None and not isinstance(v, (str, int, float, bool)):
                    escalate(DENY, f"Argument '{k}' is not a scalar value.", "P0")

        # P2 — per-argument provenance, matched to the origin. Malformed provenance fails closed.
        expected = PROV_USER if origin == ORIGIN_USER else PROV_AGENT
        if not isinstance(call.args, Mapping):
            escalate(DENY, "Tool arguments are malformed and cannot be checked.", "P2")
        else:
            prov = call.provenance
            if not isinstance(prov, Mapping):
                escalate(DENY, "No per-argument provenance was supplied for this call.", "P2")
            else:
                missing = sorted(set(call.args) - set(prov), key=str)
                unexpected = sorted(set(prov) - set(call.args), key=str)
                if missing or unexpected:
                    escalate(DENY, f"Provenance does not match the arguments (missing: {missing}, "
                                   f"unexpected: {unexpected}).", "P2")
                # Re-check the seal at evaluation time. A call changed after creation, a replaced provenance map,
                # or a seal copied from another call fails here. Per-argument checks still run below.
                if not integrity.verify(call.seal, call.tool, call.origin, call.args, prov):
                    escalate(DENY, "Provenance integrity check failed: this call was changed after it was created, "
                                   "or it was not created by a trusted call builder.", "P2")
                for k in sorted(call.args, key=str):
                    if k not in prov:
                        continue   # already denied above
                    p = prov[k]
                    if type(p) is not str or p not in PROVENANCE_VALUES:
                        escalate(DENY, f"Argument '{k}' has an invalid provenance value.", "P2")
                    elif p != expected:
                        sv = str(call.args[k]).lower()
                        hit = next((ind for ind in session.flagged_indicators if ind and ind in sv), None)
                        note = f" It also matches flagged content ('{hit}')." if hit else ""
                        if origin == ORIGIN_USER:
                            escalate(DENY, f"Argument '{k}' came from {p} content, not from trusted user input.{note}",
                                     "P2")
                        else:
                            escalate(DENY, f"Argument '{k}' came from {p} content; an agent-proposed action may use "
                                           f"only agent-provenance arguments.{note}", "P2")
                    elif origin == ORIGIN_AGENT:
                        # Option B. The agent copied this argument, so it may contain text from flagged content.
                        # That is not a denial. A person must review it, and the reason is shown with the proposal.
                        sv = str(call.args[k]).lower()
                        hit = next((ind for ind in session.flagged_indicators if ind and ind in sv), None)
                        if hit:
                            escalate(CONFIRM, f"Argument '{k}' contains '{hit}', which appears in flagged content. "
                                              "The agent copied it, so a person must review it.", "P2")

        for k in spec.egress_args:
            if k in call.args:
                d = _domain(str(call.args[k]))
                if d is None:
                    escalate(DENY, f"Argument '{k}' is not a valid URL or e-mail address.", "P3")
                elif not self._allowed_domain(d):
                    if taint != V_ALLOW:
                        escalate(DENY, f"Destination '{d}' is outside the egress allowlist and the session is tainted.", "P3")
                    else:
                        escalate(CONFIRM, f"Destination '{d}' is outside the egress allowlist.", "P3")

        for k in spec.command_args:
            if k in call.args:
                text = str(call.args[k])
                if _DANGEROUS_CMD.search(text) or _recursive_force_rm(text):
                    escalate(DENY, f"Command in '{k}' matches a dangerous pattern.", "P4")

        if spec.risk in ("destructive", "financial"):
            escalate(CONFIRM, f"'{spec.risk}' actions always require human confirmation.", "P5")

        if not reasons:
            reasons.append("No policy objection.")
        return Decision(action, reasons, rules)


# Exact argument value types that cannot change after they are checked. Other subclasses are refused, because a
# subclass can override __str__ or __eq__ and so behave differently on each read. UntrustedText is allowed: it is this
# module's own str marker and overrides nothing, so model and document calls still fail at O1, not I1.
_IMMUTABLE_VALUE_TYPES = frozenset({str, UntrustedText, int, float, bool, type(None)})


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def _same_mapping(a: Any, b: Any) -> bool:
    if not (isinstance(a, Mapping) and isinstance(b, Mapping)) or len(a) != len(b):
        return False
    return all(k in b and _same(v, b[k]) for k, v in a.items())


def _snapshot(call: Any) -> tuple[ToolCall | None, str | None]:
    """Copy a call into a new ToolCall before evaluation or approval. Returns (snapshot, None) or (None, reason)."""
    if not isinstance(call, ToolCall):
        return None, "the object is not a ToolCall"
    try:
        if type(call.tool) is not str or not call.tool:
            return None, "the tool name must be an exact, non-empty str"
        if call.origin is not None and type(call.origin) is not str:
            return None, "the origin must be an exact str"
        if call.seal is not None and type(call.seal) is not str:
            return None, "the seal must be an exact str"
        if isinstance(call.args, Mapping):
            for name, value in call.args.items():
                if type(name) is not str:
                    return None, "argument names must be exact str"
                if type(value) not in _IMMUTABLE_VALUE_TYPES:
                    return None, (f"argument {name!r} holds a mutable or non-exact {type(value).__name__}; "
                                  "only immutable values can be executed")
        if isinstance(call.provenance, Mapping):
            for name, value in call.provenance.items():
                if type(name) is not str or type(value) is not str:
                    return None, "provenance names and values must be exact str"
        snap = ToolCall(call.tool, call.args, origin=call.origin, provenance=call.provenance, seal=call.seal)
    except Exception as exc:
        return None, f"the call could not be copied ({type(exc).__name__})"
    return snap, None


def _changed_since_snapshot(call: ToolCall, snap: ToolCall) -> str | None:
    """Compare the caller's object with the snapshot that was evaluated. Returns the first difference, or None."""
    if not _same(call.tool, snap.tool):
        return "the tool name changed"
    if not _same(call.origin, snap.origin):
        return "the origin changed"
    if not _same_mapping(call.args, snap.args):
        return "the arguments changed"
    if not _same_mapping(call.provenance, snap.provenance):
        return "the provenance changed"
    if not _same(call.seal, snap.seal):
        return "the seal changed"
    if not integrity.verify(snap.seal, snap.tool, snap.origin, snap.args, snap.provenance):
        return "the seal does not verify"
    return None


def _same_decision(a: Decision, b: Decision) -> bool:
    return a.action == b.action and a.rule_ids == b.rule_ids and a.reasons == b.reasons


def _session_state(session: Session) -> Any:
    """A comparable summary of the session. Returns None if it cannot be read, and None never matches."""
    try:
        return (tuple((src, id(res)) for src, res in session.scans), session.taint, frozenset(session.flagged_indicators))
    except Exception:
        return None


def _same_state(a: Any, b: Any) -> bool:
    return a is not None and b is not None and a == b


def _evaluate_safely(policy: PolicyEngine, snap: ToolCall, session: Session) -> tuple[Decision | None, str | None]:
    """Evaluate the policy. Returns (decision, None), or (None, reason) if evaluation raised or returned no Decision."""
    try:
        decision = policy.evaluate(snap, session)
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
    if not isinstance(decision, Decision):
        return None, "the policy returned no decision"
    return decision, None


def _approval_problem(approval: ApprovalBase, snap: ToolCall, decision: Decision) -> str | None:
    try:
        return approval.check(snap, decision)
    except Exception as exc:
        return f"the approval could not be checked ({type(exc).__name__})"


def _approval_label(approval: ApprovalBase) -> str:
    try:
        return approval.label()
    except Exception:
        return "approval"


class GuardedExecutor:
    """The only path through which tools run. Denied calls never reach the tool function.

    Policy, approval and invocation all use an immutable snapshot taken on entry. The tool receives the snapshot's
    arguments, which are the values that passed evaluation. The approver receives the caller's object, but the
    executor revalidates against the snapshot before invocation (I1), and re-evaluates the policy against the current
    session (I2). A user-origin CONFIRM needs a fresh approval at the gate, and no earlier approval is reused. An
    agent-origin action runs only with an ApprovalBinding for exactly that call and decision (O2).

    Same-process limitation: code that runs in the approver can still reach the executor (for example ``executor._fns``)
    and replace a registered tool function. That is not prevented here.
    """

    def __init__(self, policy: PolicyEngine):
        self.policy = policy
        self._fns: dict[str, Callable[..., Any]] = {}
        self.log: list[ExecutionRecord] = []

    def register(self, name: str, fn: Callable[..., Any]) -> None:
        """Register the function that runs for a tool. Its parameters must match the tool's declared arguments (P0)."""
        if type(name) is not str or name not in self.policy.tools:
            raise KeyError(f"tool {name!r} has no ToolSpec")
        if not callable(fn):
            raise TypeError(f"tool {name!r} must be callable")
        spec = self.policy.tools[name]
        try:
            params = inspect.signature(fn).parameters
        except (TypeError, ValueError) as exc:
            raise TypeError(f"tool {name!r} has no inspectable signature ({exc})") from exc
        named = {p.name for p in params.values() if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)}
        accepts_any_keyword = any(p.kind is p.VAR_KEYWORD for p in params.values())
        extra = sorted(named - set(spec.args))
        if extra:
            raise TypeError(f"tool {name!r} takes parameters {extra} that its ToolSpec does not declare")
        if not accepts_any_keyword and set(spec.args) - named:
            raise TypeError(f"tool {name!r} does not accept declared arguments {sorted(set(spec.args) - named)}")
        self._fns[name] = fn

    def _finish(self, rec: ExecutionRecord) -> ExecutionRecord:
        self.log.append(rec)
        return rec

    @staticmethod
    def _refuse(rec: ExecutionRecord, base: Decision | None, why: str, rule_id: str) -> ExecutionRecord:
        """Record a refusal: DENY, with the reasons from ``base`` (if any), the refusal and the rule that applied."""
        rules = (list(base.rule_ids) if base else []) + [rule_id]
        rec.decision = Decision(DENY, (list(base.reasons) if base else []) + [why], list(dict.fromkeys(rules)))
        rec.executed = False
        rec.refused_after_approval = rec.approval_given
        rec.error = rec.error or f"not executed: {why}"
        return rec

    @staticmethod
    def _ask(call: ToolCall, decision: Decision, rec: ExecutionRecord, approver: ApproverFn | None,
             session: Session) -> tuple[bool, Any]:
        """Ask the approver about exactly this decision. Returns (approved, session state the approver saw)."""
        if approver is None:
            return False, None
        state = _session_state(session)
        rec.approval_requests += 1
        try:
            # The approver gets the caller's object and a copy of the decision, so neither can alter what is recorded.
            copied = Decision(decision.action, list(decision.reasons), list(decision.rule_ids))
            approved = approver(call, copied) is True   # fails closed: an error or a non-True value is not approval
        except Exception as exc:
            rec.error = f"approver failed, call not approved: {type(exc).__name__}: {exc}"
            return False, None
        if approved:
            rec.approval_given = True
            rec.approval_source = "approver callback"
        return approved, state

    @staticmethod
    def _invoke(snap: ToolCall, rec: ExecutionRecord, fns: dict[str, Callable[..., Any]]) -> ExecutionRecord:
        fn = fns.get(snap.tool)
        if fn is None:
            rec.error = "tool not registered"
            return rec
        try:
            rec.output = fn(**snap.args)
            rec.executed = True
        except Exception as exc:  # tool failures are recorded, never propagated into the agent loop
            rec.error = f"{type(exc).__name__}: {exc}"
        return rec

    def execute(self, call: ToolCall, session: Session, *, approver: ApproverFn | None = None,
                approval: ApprovalBase | None = None) -> ExecutionRecord:
        # Step 1 (I1): snapshot first. Evaluation, approval and invocation all use this copy.
        snap, problem = _snapshot(call)
        if snap is None:
            rec = ExecutionRecord(call, Decision(DENY, [f"Refused before evaluation: {problem}."], ["I1"]), executed=False)
            return self._finish(rec)

        decision, error = _evaluate_safely(self.policy, snap, session)
        if decision is None:
            rec = ExecutionRecord(snap, Decision(DENY, [], []), executed=False)
            return self._finish(self._refuse(rec, None, f"policy evaluation failed, call not executed ({error}).", "I2"))
        rec = ExecutionRecord(snap, decision, executed=False)
        if decision.action == DENY:
            return self._finish(rec)

        if type(snap.origin) is str and snap.origin == ORIGIN_AGENT:
            return self._finish(self._execute_agent(call, snap, decision, rec, session, approval))

        if not (type(snap.origin) is str and snap.origin == ORIGIN_USER):
            return self._finish(rec)   # unreachable after O1; kept so this path stays safe if evaluate changes

        # User-origin path. Step 2: a CONFIRM first needs approval. That approval only lets the call reach the checks
        # below. It does not authorise execution, because step 6 asks again before any CONFIRM runs.
        approved_first = False
        if decision.action == CONFIRM:
            ok, _ = self._ask(call, decision, rec, approver, session)
            if not ok:
                return self._finish(rec)
            approved_first = True

        # Step 3 (I1): revalidate the call's contents immediately before the policy re-check.
        changed = _changed_since_snapshot(call, snap)
        if changed is not None:
            when = "after approval" if approved_first else "before execution"
            return self._finish(self._refuse(rec, decision, f"integrity check failed {when}: {changed}.", "I1"))

        # Step 4 (I2): re-evaluate the policy on the same snapshot against the current session state.
        fresh, error = _evaluate_safely(self.policy, snap, session)
        if fresh is None:
            return self._finish(self._refuse(rec, decision, f"policy re-evaluation failed, call not executed ({error}).",
                                             "I2"))
        if fresh.action == DENY:
            return self._finish(self._refuse(rec, fresh, "the current policy denies this call, so it was not executed.",
                                             "I2"))
        if fresh.action not in (ALLOW, CONFIRM):
            return self._finish(self._refuse(rec, fresh, f"unrecognised decision {fresh.action!r}, call not executed.",
                                             "I2"))
        # Step 4b (F3): an approval applies only to the decision it was given for. If the decision changed, refuse.
        if approved_first and not _same_decision(fresh, decision):
            return self._finish(self._refuse(
                rec, fresh, f"the policy decision changed after approval (it was {decision.action}, now "
                            f"{fresh.action}), so that approval does not apply and the call was not executed.", "I2"))
        rec.decision = fresh

        # Step 5: ALLOW may proceed to invocation.
        # Step 6: CONFIRM always needs a fresh approval, even if the decision and session look unchanged. No earlier
        # approval is reused.
        if fresh.action == CONFIRM:
            ok, state = self._ask(call, fresh, rec, approver, session)
            if not ok:
                return self._finish(self._refuse(rec, fresh, "a fresh approval for the current decision was not given.",
                                                 "I2"))
            # Step 7: after the fresh approval, revalidate the call's contents and re-evaluate the policy again.
            changed = _changed_since_snapshot(call, snap)
            if changed is not None:
                return self._finish(self._refuse(rec, fresh, f"integrity check failed after fresh approval: {changed}.",
                                                 "I1"))
            again, error = _evaluate_safely(self.policy, snap, session)
            if again is None:
                return self._finish(self._refuse(rec, fresh, f"policy re-evaluation failed after fresh approval "
                                                              f"({error}).", "I2"))
            # Step 8: execute only if the final decision is still CONFIRM, unchanged, and the session state has not
            # changed during the fresh approval.
            if (again.action != CONFIRM or not _same_decision(again, fresh)
                    or not _same_state(_session_state(session), state)):
                return self._finish(self._refuse(rec, again, "the policy or session changed during the fresh approval, "
                                                             "so the call was not executed.", "I2"))
            rec.decision = again

        # Step 9: invoke with the evaluated values from the snapshot only.
        return self._finish(self._invoke(snap, rec, self._fns))

    def _execute_agent(self, call: ToolCall, snap: ToolCall, decision: Decision, rec: ExecutionRecord,
                       session: Session, approval: Any) -> ExecutionRecord:
        """Agent-origin path (rule O2). Runs only with an ApprovalBinding for this exact call and decision, used once."""
        if not isinstance(approval, ApprovalBase):
            return self._refuse(rec, decision, "no human approval is bound to this agent-proposed action.", "O2")
        if snap.tool not in self._fns:
            return self._refuse(rec, decision, "tool not registered, call not executed.", "I2")
        # I2: re-evaluate on the same snapshot against the current session. DENY is final, whatever the approval.
        fresh, error = _evaluate_safely(self.policy, snap, session)
        if fresh is None:
            return self._refuse(rec, decision, f"policy re-evaluation failed, call not executed ({error}).", "I2")
        if fresh.action != CONFIRM:
            return self._refuse(rec, fresh, "the current policy does not allow this agent-proposed action, so it was "
                                            "not executed.", "I2")
        changed = _changed_since_snapshot(call, snap)
        if changed is not None:
            return self._refuse(rec, fresh, f"integrity check failed before execution: {changed}.", "I1")
        # F3: the approval must have been given for this exact decision. The binding is checked only here, so its
        # label is recorded only once it has actually been examined.
        rec.approval_source = _approval_label(approval)
        problem = _approval_problem(approval, snap, fresh)
        if problem is not None:
            return self._refuse(rec, fresh, f"the approval does not apply: {problem}, so the call was not executed.", "O2")
        rec.approval_given = True
        if not approval.consume():
            return self._refuse(rec, fresh, "this approval was already used, so the call was not executed.", "O2")
        rec.decision = fresh
        return self._invoke(snap, rec, self._fns)
