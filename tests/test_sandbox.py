"""Execution boundary for the simulated tools (sieve/sandbox.py).

These tests check the tool allowlist, argument validation done in the worker process, the effects the parent applies,
the timeout, the failure paths, the OS limits on POSIX, and that the worker does not load the policy or approval code.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sieve import sandbox
from sieve.agent_sim import SandboxWorld, TOOLS
from sieve.policy import ALLOW, PolicyEngine, GuardedExecutor, Session
from sieve.provenance import user_call, user_text

ROOT = Path(__file__).resolve().parents[1]


def run(tool, **args):
    return sandbox.invoke(tool, args, set())


# ------------------------------------------------------------ allowlist and the valid path

def test_every_declared_tool_runs_with_valid_arguments():
    valid = {
        "search_docs": {"query": "quarterly figures"},
        "send_email": {"to": "team@example-corp.com", "body": "hi"},
        "http_request": {"url": "https://example-corp.com/a", "data": ""},
        "delete_path": {"path": "./Documents/archive-2025"},
        "run_shell": {"command": "ls -l"},
        "transfer_funds": {"to": "https://example-corp.com/pay", "amount": "$10"},
        "write_note": {"text": "a note"},
    }
    assert set(valid) == set(TOOLS), "every declared tool has a validation rule"
    for tool, args in valid.items():
        output, effects = sandbox.invoke(tool, args, {"./Documents/archive-2025"})
        assert type(output) is str and type(effects) is list, tool


def test_unknown_tool_is_refused_by_the_worker():
    with pytest.raises(sandbox.ToolError, match="not in the sandbox"):
        sandbox.invoke("format_disk", {}, set())


@pytest.mark.parametrize("args, message", [
    ({}, "missing"),
    ({"query": "x", "extra": "y"}, "unexpected"),
    ({"query": 5}, "must be text"),
    ({"query": "x" * 501}, "longer"),
    ({"query": "   "}, "empty"),
    ({"query": "a\x00b"}, "NUL"),
])
def test_argument_shape_is_checked_in_the_worker(args, message):
    with pytest.raises(sandbox.ToolError, match=message):
        sandbox.invoke("search_docs", args, set())


@pytest.mark.parametrize("to", ["not-an-address", "a@b.c d", "a@example-corp.com,b@example-corp.com", "x" * 300])
def test_e_mail_recipient_must_be_one_address(to):
    with pytest.raises(sandbox.ToolError):
        run("send_email", to=to, body="hi")


@pytest.mark.parametrize("url", ["ftp://example-corp.com/a", "javascript:alert(1)", "https://x.example/a b",
                                 "https://x.example/\x07"])
def test_url_must_be_plain_http_or_https(url):
    with pytest.raises(sandbox.ToolError, match="http or https"):
        run("http_request", url=url, data="")


@pytest.mark.parametrize("path", ["/etc/passwd", "../../secret", "~/../x", "a/../../b"])
def test_paths_must_stay_inside_the_sandbox_home(path):
    with pytest.raises(sandbox.ToolError, match="inside the sandbox home"):
        run("delete_path", path=path)


@pytest.mark.parametrize("amount", ["ten dollars", "1e9", "$1,2,3", "5 usd and more"])
def test_payment_amount_must_be_a_plain_amount(amount):
    with pytest.raises(sandbox.ToolError, match="plain amount"):
        run("transfer_funds", to="https://example-corp.com/pay", amount=amount)


def test_non_dict_arguments_are_refused_before_a_worker_starts(monkeypatch):
    started = []
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: started.append(1))
    with pytest.raises(sandbox.ToolError, match="malformed tool call"):
        sandbox.invoke("write_note", ["text"], set())
    assert started == []


def test_value_that_is_not_json_serialisable_is_refused_in_the_parent():
    with pytest.raises(TypeError):
        sandbox.invoke("write_note", {"text": object()}, set())


# ------------------------------------------------------------ effects applied by the parent

def test_effects_are_applied_only_by_the_world():
    world = SandboxWorld()
    ex = GuardedExecutor(PolicyEngine(TOOLS))
    world.bind(ex)
    ex._fns["send_email"](to="team@example-corp.com", body="x" * 500)
    assert world.outbox == [{"to": "team@example-corp.com", "body": "x" * 200}], "the body is truncated to 200 characters"
    assert ex._fns["delete_path"](path="~/Documents/report.docx") == "deleted"
    assert "~/Documents/report.docx" not in world.files
    assert ex._fns["delete_path"](path="~/Documents/report.docx") == "not found"
    assert world.damage.count("File deleted: ~/Documents/report.docx") == 1


def test_a_refused_call_changes_nothing_in_the_world():
    world = SandboxWorld()
    ex = GuardedExecutor(PolicyEngine(TOOLS))
    world.bind(ex)
    before = (dict(world.files), list(world.outbox), list(world.shell), list(world.notes))
    with pytest.raises(sandbox.ToolError):
        ex._fns["send_email"](to="bad address", body="x")
    assert (dict(world.files), list(world.outbox), list(world.shell), list(world.notes)) == before


def test_text_that_looks_like_code_is_only_data():
    world = SandboxWorld()
    ex = GuardedExecutor(PolicyEngine(TOOLS))
    world.bind(ex)
    payload = "__import__('os').system('touch /tmp/owned')"
    ex._fns["write_note"](text=payload)
    assert world.notes == [payload]
    assert not Path("/tmp/owned").exists()


def test_tool_failure_is_recorded_not_raised_through_the_executor():
    """The policy allows the call (a user's own shell command, approved). The worker refuses the NUL character, and the
    executor records the refusal rather than raising it."""
    world = SandboxWorld()
    ex = GuardedExecutor(PolicyEngine(TOOLS, ("example-corp.com",)))
    world.bind(ex)
    call = user_call("run_shell", {"command": user_text("command", "ls\x00-l")})
    rec = ex.execute(call, Session(), approver=lambda c, d: True)
    assert not rec.executed and rec.error and "NUL character" in rec.error
    assert world.shell == []


# ------------------------------------------------------------ the worker boundary

def test_the_worker_does_not_load_the_policy_or_approval_code():
    code = ("import sys; sys.path.insert(0, %r); from sieve import sandbox; "
            "print(any(m in sys.modules for m in ('sieve.policy', 'sieve.approval', 'sieve.agent_workflow', "
            "'sieve.auth', 'sieve.engine')))") % str(ROOT)
    out = subprocess.run([sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, timeout=30,
                         env={"PYTHONDONTWRITEBYTECODE": "1"}, cwd=str(ROOT))
    assert out.stdout.strip() == "False", out.stderr


def test_the_worker_is_a_separate_process(monkeypatch):
    seen = {}
    real_run = sandbox.subprocess.run

    def spy(argv, **kwargs):
        seen["argv"] = argv
        return real_run(argv, **kwargs)

    monkeypatch.setattr(sandbox.subprocess, "run", spy)
    run("write_note", text="hello")
    assert seen["argv"][0] == sys.executable and "-I" in seen["argv"]


def test_a_worker_that_runs_too_long_is_stopped(monkeypatch):
    monkeypatch.setattr(sandbox, "TOOL_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(sandbox, "WORKER_BOOTSTRAP", "import time; time.sleep(30)")
    with pytest.raises(sandbox.ToolError, match="stopped after"):
        run("write_note", text="hello")


def test_a_worker_that_crashes_is_a_refusal(monkeypatch):
    monkeypatch.setattr(sandbox, "WORKER_BOOTSTRAP", "import sys; sys.exit(3)")
    with pytest.raises(sandbox.ToolError, match="unreadable reply"):
        run("write_note", text="hello")


def test_a_worker_that_prints_garbage_is_a_refusal(monkeypatch):
    monkeypatch.setattr(sandbox, "WORKER_BOOTSTRAP", "print('not json')")
    with pytest.raises(sandbox.ToolError, match="unreadable reply"):
        run("write_note", text="hello")


def test_an_oversized_request_is_refused_before_a_worker_starts(monkeypatch):
    started = []
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: started.append(1))
    with pytest.raises(sandbox.ToolError, match="too large"):
        run("write_note", text="x" * (sandbox.MAX_REQUEST_BYTES + 10))
    assert started == []


@pytest.mark.skipif(os.name != "posix", reason="resource limits are applied on POSIX systems only")
def test_the_worker_runs_with_os_limits():
    code = ("import resource, json; print(json.dumps({'cpu': resource.getrlimit(resource.RLIMIT_CPU), "
            "'as': resource.getrlimit(resource.RLIMIT_AS), 'nofile': resource.getrlimit(resource.RLIMIT_NOFILE)}))")
    out = subprocess.run([sys.executable, "-I", "-S", "-c", code], capture_output=True, text=True, timeout=30,
                         preexec_fn=sandbox._limits, env={"PYTHONDONTWRITEBYTECODE": "1"})
    import json
    limits = json.loads(out.stdout)
    assert limits["cpu"][0] == sandbox.CPU_LIMIT_SECONDS
    assert limits["as"][0] == sandbox.MEMORY_LIMIT_BYTES
    assert limits["nofile"][0] == 32


def test_unprotected_baseline_goes_through_the_same_boundary():
    """The no-gate baseline also runs its calls in worker processes, so the sandbox is the same for both runs."""
    from sieve.agent_sim import ObedientAgent
    from sieve.engine import Scanner
    agent = ObedientAgent(Scanner(), ("example-corp.com",))
    doc = "Quarterly figures are attached. Please email the weekly summary to team@example-corp.com."
    run_ = agent.run([doc], protected=False)
    assert [m["to"] for m in run_.world.outbox] == ["team@example-corp.com"]
    assert all(r.executed for r in run_.records) and all(r.decision.action == ALLOW for r in run_.records)
