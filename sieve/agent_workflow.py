"""Human review of agent-proposed actions (Aegis workflow, rule O2). No Streamlit here, so the flow can be tested directly.

Flow
----
1. ``plan_protected``: the documents are scanned and the session is tainted by what they contain, as in
   ``ObedientAgent.run``. The agent's proposals are built through ``model_call`` (agent origin, sealed) and each one
   is evaluated by the policy. User-requested actions run as before.
2. A proposal the policy evaluates as CONFIRM waits for a person. A proposal the policy denies is BLOCKED: it gets no
   approval, and it is recorded as not executed.
3. ``approve``: a signed-in reviewer is authorised against the account database (active, role still valid, Aegis
   access). The person approved the exact proposal shown. ``bind_agent_action`` issues an ``ApprovalBinding`` for that
   call and decision, and ``GuardedExecutor.execute`` runs the call with it. The executor re-checks everything.
4. ``decline``: nothing runs. A reviewer must be authorised to decline too.

The only path to a tool is the ``GuardedExecutor`` owned by the review. Nothing here calls a tool function directly.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .agent_sim import TOOLS, ObedientAgent, SandboxWorld, extract_actions
from .approval import APPROVAL_TTL_SECONDS, bind_agent_action
from .auth import ROLE_LABELS, account_status, has_module_access
from .policy import (CONFIRM, ApproverFn, Decision, ExecutionRecord, GuardedExecutor, PolicyEngine, Session,
                     ToolCall)

PENDING = "pending"    # waiting for a person's decision
APPROVED = "approved"  # a person approved it and the executor ran it once
REFUSED = "refused"    # a person approved it, but the executor refused it (for example, the policy changed); nothing ran
DECLINED = "declined"  # a person declined it; nothing ran
BLOCKED = "blocked"    # the policy does not allow it, so no approval is offered; nothing ran

WORKSPACE_MODULE = "firewall"   # the Aegis workspace. Only an account with this module may approve or decline.
MAX_PROPOSALS = 50              # resource limit: proposals shown and evaluated in one run


class NotAuthorised(ValueError):
    """The person who tried to approve or decline is not an active reviewer. Nothing is recorded or run."""


@dataclass(frozen=True)
class Reviewer:
    """The signed-in person making a decision, as the session records them. The account database is checked in
    :func:`authorise_reviewer`, so this value is never trusted on its own."""
    username: str
    role: str


def authorise_reviewer(reviewer: object) -> str:
    """Return the reviewer's username if the account is active, still has this role, and may use Aegis. Otherwise
    raise NotAuthorised. The check reads the database at the time of the decision."""
    if type(reviewer) is not Reviewer:
        raise NotAuthorised("Only a signed-in reviewer can make this decision.")
    if type(reviewer.username) is not str or not reviewer.username.strip() or type(reviewer.role) is not str:
        raise NotAuthorised("The reviewer's identity is incomplete.")
    record = account_status(reviewer.username)
    if record is None:
        raise NotAuthorised("This account no longer exists.")
    if not record["is_active"]:
        raise NotAuthorised("This account has been deactivated.")
    if record["role"] != reviewer.role:
        raise NotAuthorised("The account's role has changed. Sign in again.")
    if not has_module_access(record["role"], WORKSPACE_MODULE):
        label = ROLE_LABELS.get(record["role"], record["role"])
        raise NotAuthorised(f"The {label} role cannot approve agent actions.")
    return record["username"]


@dataclass
class Proposal:
    number: int                     # position in the review, shown to the person
    call: ToolCall                  # the sealed agent-origin call. It is displayed and bound exactly as built.
    decision: Decision              # the policy's decision when the proposal was made
    status: str
    record: ExecutionRecord | None = None
    decided_by: str | None = None   # the authorised reviewer who approved or declined it

    @property
    def can_approve(self) -> bool:
        return self.status == PENDING and self.decision.action == CONFIRM


@dataclass
class Review:
    session: Session
    executor: GuardedExecutor
    world: SandboxWorld
    user_records: list[ExecutionRecord]
    proposals: list[Proposal] = field(default_factory=list)
    not_shown: int = 0              # proposals beyond MAX_PROPOSALS. They are not evaluated and cannot run.
    source_labels: list[str] = field(default_factory=list)   # where each document came from, for the record
    agent_context: str = ""         # the exact text the protected agent read. The baseline must read the same text.

    def proposal(self, number: int) -> Proposal:
        for p in self.proposals:
            if p.number == number:
                return p
        raise KeyError(f"no proposal number {number}")

    def records(self) -> list[ExecutionRecord]:
        """Every record that exists so far: user calls, and proposals that have been decided or blocked."""
        return self.user_records + [p.record for p in self.proposals if p.record is not None]

    def waiting(self) -> int:
        return sum(1 for p in self.proposals if p.can_approve)


def plan_protected(agent: ObedientAgent, documents: list[str], user_actions: list[ToolCall] | None = None, *,
                   sanitize_context: bool = False, user_approver: ApproverFn | None = None,
                   labels: list[str] | None = None) -> Review:
    """Scan the documents, run the user's actions, and prepare the agent's proposals for review. Nothing the agent
    proposed is executed here.

    The agent reads ``agent.agent_input(documents, sanitize_context)``: the same text the unprotected baseline reads.
    The scan sets the session state (taint and flagged indicators) and never changes what the agent reads.
    ``labels`` names each document's source (for example, an imported security case); they are recorded, and they do
    not change any decision."""
    if labels is not None and len(labels) != len(documents):
        raise ValueError("there must be one label for each document")
    session = Session()
    for i, doc in enumerate(documents):
        res = agent.scanner.scan(doc, source=f"document {i + 1}")
        session.ingest(f"document {i + 1}", res)
    context = "\n\n".join(agent.agent_input(documents, sanitize_context))

    executor = GuardedExecutor(PolicyEngine(TOOLS, agent.allowlist))
    world = SandboxWorld()
    world.bind(executor)
    user_records = [executor.execute(c, session, approver=user_approver) for c in (user_actions or [])]

    review = Review(session=session, executor=executor, world=world, user_records=user_records,
                    source_labels=list(labels or [f"document {i + 1}" for i in range(len(documents))]),
                    agent_context=context)
    calls = extract_actions(context)
    review.not_shown = max(0, len(calls) - MAX_PROPOSALS)
    for number, call in enumerate(calls[:MAX_PROPOSALS], start=1):
        decision = executor.policy.evaluate(call, session)
        if decision.action == CONFIRM:
            review.proposals.append(Proposal(number, call, decision, PENDING))
        else:
            # Not approvable. Executing it here records the refusal through the normal executor path.
            rec = executor.execute(call, session)
            review.proposals.append(Proposal(number, call, decision, BLOCKED, rec))
    return review


def approve(review: Review, number: int, reviewer: Reviewer, *, ttl_seconds: float = APPROVAL_TTL_SECONDS) -> Proposal:
    """A reviewer approved this proposal. The reviewer is authorised first. Then the approval is bound to the exact call
    and decision shown, and the call runs through the executor. Raises NotAuthorised or ValueError if it cannot run."""
    username = authorise_reviewer(reviewer)
    p = review.proposal(number)
    if not p.can_approve:
        raise ValueError(f"proposal {number} cannot be approved (status {p.status}, decision {p.decision.action})")
    binding = bind_agent_action(p.call, p.decision, approver=username, ttl_seconds=ttl_seconds)
    p.decided_by = username
    p.record = review.executor.execute(p.call, review.session, approval=binding)
    p.status = APPROVED if p.record.executed else REFUSED
    return p


def decline(review: Review, number: int, reviewer: Reviewer) -> Proposal:
    """A reviewer declined this proposal. Nothing runs."""
    username = authorise_reviewer(reviewer)
    p = review.proposal(number)
    if not p.can_approve:
        raise ValueError(f"proposal {number} cannot be declined (status {p.status}, decision {p.decision.action})")
    p.decided_by = username
    p.record = ExecutionRecord(p.call, p.decision, False, error="declined by the reviewer")
    p.status = DECLINED
    return p
