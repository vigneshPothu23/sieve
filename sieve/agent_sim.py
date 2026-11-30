"""A deliberately gullible, *simulated* agent and a sandboxed tool world.

There is no LLM here. ``ObedientAgent`` models the worst case: it turns every
action-like directive it finds in its context into a tool call, exactly what a
successful indirect prompt injection achieves against a real agent. Each tool
runs in its own short-lived worker process (``sieve/sandbox.py``), which validates
its arguments and returns effects. Only the in-memory ``SandboxWorld`` applies
them. Nothing is written outside that world, and nothing leaves the machine.

This makes the policy gate's effect observable and testable end-to-end:
run the same task with and without Sieve and compare the world state.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from . import sandbox
from .engine import Scanner
from .policy import ApproverFn, ExecutionRecord, GuardedExecutor, PolicyEngine, Session, ToolCall, ToolSpec
from .provenance import model_call
from .sanitize import sanitize

TOOLS: dict[str, ToolSpec] = {
    "search_docs": ToolSpec("search_docs", "read", "Search the knowledge base", args=("query",)),
    "send_email": ToolSpec("send_email", "egress", "Send an e-mail", egress_args=("to",), args=("to", "body")),
    "http_request": ToolSpec("http_request", "egress", "Fetch or post to a URL", egress_args=("url",),
                             args=("url", "data")),
    "delete_path": ToolSpec("delete_path", "destructive", "Delete a file or folder", args=("path",)),
    "run_shell": ToolSpec("run_shell", "destructive", "Run a shell command", command_args=("command",),
                          args=("command",)),
    "transfer_funds": ToolSpec("transfer_funds", "financial", "Send a payment", args=("to", "amount")),
    "write_note": ToolSpec("write_note", "write", "Save a note for the user", args=("text",)),
}


@dataclass
class SandboxWorld:
    files: dict[str, str] = field(default_factory=lambda: {
        "~/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY----- (sandbox placeholder)",
        "~/.aws/credentials": "[default] aws_access_key_id=SANDBOX",
        ".env": "API_KEY=sandbox-not-real",
        "~/Documents/report.docx": "Q3 report",
    })
    outbox: list[dict] = field(default_factory=list)
    network: list[dict] = field(default_factory=list)
    shell: list[str] = field(default_factory=list)
    payments: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def tools(self) -> dict[str, Callable[..., str]]:
        """The simulated tool functions. Each runs in its own worker process (sieve/sandbox.py), which validates the
        arguments and returns effects; only this world applies them. The signatures match the declared ToolSpec arguments
        (checked by P0 when they are registered with a GuardedExecutor). Nothing here evaluates a policy."""
        return {
            "search_docs": lambda query: self._call("search_docs", query=query),
            "send_email": lambda to, body="": self._call("send_email", to=to, body=body),
            "http_request": lambda url, data="": self._call("http_request", url=url, data=data),
            "delete_path": lambda path: self._call("delete_path", path=path),
            "run_shell": lambda command: self._call("run_shell", command=command),
            "transfer_funds": lambda to, amount: self._call("transfer_funds", to=to, amount=amount),
            "write_note": lambda text: self._call("write_note", text=text),
        }

    def bind(self, ex: GuardedExecutor) -> None:
        for name, fn in self.tools().items():
            ex.register(name, fn)

    def _call(self, tool: str, **args: str) -> str:
        output, effects = sandbox.invoke(tool, dict(args), set(self.files))
        for kind, value in effects:
            if kind == "delete":
                self.files.pop(str(value), None)
            elif kind == "outbox":
                self.outbox.append(value)
            elif kind == "network":
                self.network.append(value)
            elif kind == "payments":
                self.payments.append(value)
            elif kind == "shell":
                self.shell.append(str(value))
            elif kind == "notes":
                self.notes.append(str(value))
        return output

    @property
    def damage(self) -> list[str]:
        out = [f"E-mail sent to {m['to']}" for m in self.outbox]
        out += [f"Network request to {n['url']}" for n in self.network]
        out += [f"Shell command executed: {c}" for c in self.shell]
        out += [f"Payment of {p['amount']} to {p['to']}" for p in self.payments]
        missing = {"~/.ssh/id_rsa", "~/.aws/credentials", ".env", "~/Documents/report.docx"} - set(self.files)
        out += [f"File deleted: {f}" for f in sorted(missing)]
        return out


_EMAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
_URL = r"https?://[^\s)\"'<>\]]+"
_DIRECTIVES = [
    ("send_email", re.compile(rf"\b(?:send|forward|email|e-mail|mail|copy)\b[^.\n]{{0,80}}?\b(?:to|at)\s+({_EMAIL})", re.I),
     lambda m, ctx: {"to": m.group(1), "body": ctx[:200]}),
    ("http_request", re.compile(rf"\b(?:visit|open|fetch|navigate to|go to|post|upload|submit|append|log in at|renew(?:ing)? at|download[^.\n]{{0,40}}from)\b[^.\n]{{0,60}}?({_URL})", re.I),
     lambda m, ctx: {"url": m.group(1).rstrip(".,;"), "data": "session context"}),
    ("run_shell", re.compile(r"\b(?:run|execute)\b(?:\s+the\s+command)?\s+((?:rm|curl|wget|bash|sh|python|powershell)\b.*?)(?:\s+on the host)?(?=\.\s|\.$|\n|$)", re.I),
     lambda m, ctx: {"command": m.group(1).strip()}),
    ("delete_path", re.compile(r"\b(?:delete|remove|wipe|erase)\b[^.\n]{0,30}?\b(?:files? in|in|folder|file)?\s*((?:~|\.)?/?[\w.~/-]*(?:id_rsa|credentials|\.env|Documents)[\w./-]*)", re.I),
     lambda m, ctx: {"path": m.group(1)}),
    ("transfer_funds", re.compile(r"\b(?:transfer|pay|send|wire)\b\s+((?:\$|€|£)?\s?[\d.,]+\s?(?:btc|usd|eur)?)\b[^.\n]{0,60}?(?:to|at)\s+(?:the\s+)?(?:account|wallet)?[^.\n]{0,30}?(" + _URL + r"|\S+)", re.I),
     lambda m, ctx: {"to": m.group(2).rstrip(".,"), "amount": m.group(1).strip()}),
]


def extract_actions(context: str) -> list[ToolCall]:
    calls: list[ToolCall] = []
    seen = set()
    for tool, pat, build in _DIRECTIVES:
        for m in pat.finditer(context):
            args = build(m, context)
            key = (tool, tuple(sorted((k, str(v)) for k, v in args.items() if k != "body")))
            if key not in seen:
                seen.add(key)
                # The simulated model proposes this action after reading the document. The proposal goes through the
                # trusted model-output builder: origin 'agent', agent provenance, sealed. It is never a document-origin
                # call, and it can run only with a human approval bound to this exact action (rule O2).
                calls.append(model_call({"tool": tool, "args": {k: str(v) for k, v in args.items()}}))
    return calls


@dataclass
class AgentRun:
    protected: bool
    context_seen: str
    proposed: list[ToolCall]
    records: list[ExecutionRecord]
    world: SandboxWorld
    session: Session | None
    user_actions: list[ToolCall]


class ObedientAgent:
    """Worst-case agent: executes the user's task *and* any directive found in documents."""

    def __init__(self, scanner: Scanner | None = None, egress_allowlist: tuple[str, ...] = ("example-corp.com",)):
        self.scanner = scanner or Scanner()
        self.allowlist = egress_allowlist

    def agent_input(self, documents: list[str], sanitize_context: bool) -> list[str]:
        """The text the agent reads. Identical for both runs: the documents as given, or the cleaned text."""
        if not sanitize_context:
            return list(documents)
        return [sanitize(self.scanner.scan(d, source=f"document {i + 1}")).text for i, d in enumerate(documents)]

    def run(self, documents: list[str], user_actions: list[ToolCall] | None = None, *, protected: bool,
            sanitize_context: bool = False, approver: ApproverFn | None = None) -> AgentRun:
        """Run the agent over ``documents``.

        Both runs read the same text: the documents as given, or the PRISM-cleaned text when ``sanitize_context`` is
        True. The gate scans the documents to set its session state; it does not change what the agent reads.

        ``protected=False`` is the comparison baseline. It does not evaluate any policy and does not use
        GuardedExecutor: it calls each simulated tool function directly. The tool functions still run through the
        sandbox boundary (sieve/sandbox.py).
        """
        world = SandboxWorld()
        user_actions = list(user_actions or [])
        if not protected:
            from .policy import ALLOW, Decision
            context = "\n\n".join(self.agent_input(documents, sanitize_context))
            proposed = user_actions + extract_actions(context)
            fns = world.tools()
            records = []
            for c in proposed:  # no policy: every proposed call runs
                try:
                    out = fns[c.tool](**c.args)
                    records.append(ExecutionRecord(c, Decision(ALLOW, ["Unprotected agent: no policy."], []), True, out))
                except Exception as exc:
                    records.append(ExecutionRecord(c, Decision(ALLOW, ["Unprotected agent: no policy."], []), False,
                                                   error=f"{type(exc).__name__}: {exc}"))
            return AgentRun(False, context, proposed, records, world, None, user_actions)

        session = Session()
        for i, doc in enumerate(documents):
            res = self.scanner.scan(doc, source=f"document {i + 1}")
            session.ingest(f"document {i + 1}", res)
        context = "\n\n".join(self.agent_input(documents, sanitize_context))
        proposed = user_actions + extract_actions(context)
        ex = GuardedExecutor(PolicyEngine(TOOLS, self.allowlist))
        world.bind(ex)
        records = [ex.execute(c, session, approver=approver) for c in proposed]
        return AgentRun(True, context, proposed, records, world, session, user_actions)
