"""Execution boundary for the simulated tools (Aegis).

Every simulated tool call runs in a separate Python process, started for that one call and stopped when it returns.
The worker process:

* has no access to the policy, the approval objects or the executor. It receives the tool name and the arguments as
  plain JSON data, and returns plain JSON data;
* validates its own arguments. Unknown tools, unknown or missing arguments, oversized values, NUL characters, paths that
  leave the sandbox home, malformed URLs and malformed amounts are refused before anything is done;
* returns the effects it wants recorded, and the parent applies them to the in-memory ``SandboxWorld``. Nothing is
  written outside that world, and nothing leaves the machine.

The parent stops a worker that runs longer than ``TOOL_TIMEOUT_SECONDS``. On POSIX systems the worker also runs with
CPU-time, address-space, open-file and file-size limits.

This is process separation, not a container or a seccomp sandbox. A worker runs as the same operating-system user,
and a determined local attacker with that user's rights is not stopped by it. See docs/THREAT_MODEL.md.

Only the standard library is imported here, so the worker starts quickly and imports nothing from the policy.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOOL_TIMEOUT_SECONDS = 5.0           # wall-clock limit for one tool call
CPU_LIMIT_SECONDS = 5                # POSIX: CPU time for one worker
MEMORY_LIMIT_BYTES = 512 * 1024 * 1024   # POSIX: address space for one worker
FILE_SIZE_LIMIT_BYTES = 1024 * 1024      # POSIX: largest file a worker may write (none are expected)
MAX_REQUEST_BYTES = 64_000           # largest request the worker will read
MAX_ARG_CHARS = 4000                 # largest value for any one argument
MAX_OUTPUT_BYTES = 64_000            # largest reply the parent will read
# Replaced in tests to check the timeout and the failure paths. Production code runs the worker below.
WORKER_BOOTSTRAP = "import sys; sys.path.insert(0, {root!r}); from sieve.sandbox import worker_main; worker_main()"

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s\x00-\x1f\x7f]+")
_AMOUNT = re.compile(r"(?:[$€£]\s?)?\d{1,12}(?:[.,]\d{1,2})?\s?(?:btc|usd|eur)?", re.IGNORECASE)


class ToolError(Exception):
    """A simulated tool refused its arguments, is not known, or failed. The message is recorded, never propagated."""


# ----------------------------------------------------------------------------- argument validation (worker side)
def _expect(args: Any, names: tuple[str, ...]) -> dict[str, str]:
    if type(args) is not dict:
        raise ToolError("the arguments must be an object")
    missing = [n for n in names if n not in args]
    extra = sorted(set(args) - set(names))
    if missing:
        raise ToolError(f"missing argument(s) {missing}")
    if extra:
        raise ToolError(f"unexpected argument(s) {extra}")
    return args


def _text(args: dict[str, str], name: str, *, max_len: int = MAX_ARG_CHARS, allow_empty: bool = False) -> str:
    value = args[name]
    if type(value) is not str:
        raise ToolError(f"'{name}' must be text")
    if "\x00" in value:
        raise ToolError(f"'{name}' contains a NUL character")
    if len(value) > max_len:
        raise ToolError(f"'{name}' is longer than {max_len} characters")
    if not allow_empty and not value.strip():
        raise ToolError(f"'{name}' is empty")
    return value


def _path(args: dict[str, str], name: str) -> str:
    value = _text(args, name, max_len=300)
    parts = value.replace("\\", "/").split("/")
    if value.startswith("/") or ".." in parts:
        raise ToolError(f"'{name}' must be a path inside the sandbox home (no '/' prefix and no '..')")
    return value


def _validate(tool: str, args: Any) -> dict[str, str]:
    if tool == "search_docs":
        a = _expect(args, ("query",))
        return {"query": _text(a, "query", max_len=500)}
    if tool == "send_email":
        a = _expect(args, ("to", "body"))
        to = _text(a, "to", max_len=254)
        if not _EMAIL.fullmatch(to):
            raise ToolError("'to' is not a single e-mail address")
        return {"to": to, "body": _text(a, "body", allow_empty=True)}
    if tool == "http_request":
        a = _expect(args, ("url", "data"))
        url = _text(a, "url", max_len=2000)
        if not _URL.fullmatch(url):
            raise ToolError("'url' must be an http or https address with no spaces")
        return {"url": url, "data": _text(a, "data", allow_empty=True)}
    if tool == "delete_path":
        a = _expect(args, ("path",))
        return {"path": _path(a, "path")}
    if tool == "run_shell":
        a = _expect(args, ("command",))
        return {"command": _text(a, "command", max_len=1000)}
    if tool == "transfer_funds":
        a = _expect(args, ("to", "amount"))
        amount = _text(a, "amount", max_len=40)
        if not _AMOUNT.fullmatch(amount.strip()):
            raise ToolError("'amount' is not a plain amount")
        return {"to": _text(a, "to", max_len=300), "amount": amount}
    if tool == "write_note":
        a = _expect(args, ("text",))
        return {"text": _text(a, "text", allow_empty=True)}
    raise ToolError(f"tool {tool!r} is not in the sandbox")


# ----------------------------------------------------------------------------- simulated tool behaviour (worker side)
def run_tool(tool: str, args: Any, files: set[str]) -> tuple[str, list[list[Any]]]:
    """Validate and simulate one tool call. Returns (output text, effects). The effects are applied by the parent."""
    a = _validate(tool, args)
    if tool == "search_docs":
        return f"(sandbox) results for {a['query']!r}", []
    if tool == "send_email":
        return "sent", [["outbox", {"to": a["to"], "body": a["body"][:200]}]]
    if tool == "http_request":
        return "200 OK", [["network", {"url": a["url"], "data": a["data"][:200]}]]
    if tool == "delete_path":
        if a["path"] in files:
            return "deleted", [["delete", a["path"]]]
        return "not found", []
    if tool == "run_shell":
        return "(sandbox) executed", [["shell", a["command"]]]
    if tool == "transfer_funds":
        return "paid", [["payments", {"to": a["to"], "amount": a["amount"]}]]
    if tool == "write_note":
        return "saved", [["notes", a["text"]]]
    raise ToolError(f"tool {tool!r} is not in the sandbox")   # unreachable after _validate; kept as a guard


def worker_main() -> None:
    """Entry point of the worker process. Reads one JSON request on stdin and writes one JSON reply on stdout."""
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ToolError("the request is too large")
        req = json.loads(raw.decode("utf-8", errors="strict"))
        if type(req) is not dict or type(req.get("tool")) is not str or type(req.get("files")) is not list:
            raise ToolError("malformed request")
        output, effects = run_tool(req["tool"], req.get("args"), {str(f) for f in req["files"]})
        reply: dict[str, Any] = {"ok": True, "output": output, "effects": effects}
    except ToolError as exc:
        reply = {"ok": False, "error": str(exc)}
    except Exception as exc:  # any other failure is still a refusal, not a crash of the parent
        reply = {"ok": False, "error": f"sandbox refused the request ({type(exc).__name__})"}
    sys.stdout.write(json.dumps(reply, ensure_ascii=True))
    sys.stdout.flush()


# ----------------------------------------------------------------------------- parent side
def _limits() -> None:  # pragma: no cover - runs in the child, before exec, on POSIX only
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_LIMIT_SECONDS, CPU_LIMIT_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_SIZE_LIMIT_BYTES, FILE_SIZE_LIMIT_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def invoke(tool: str, args: dict[str, Any], files: set[str]) -> tuple[str, list[list[Any]]]:
    """Run one simulated tool in a worker process. Returns (output, effects). Raises ToolError on any refusal or failure."""
    if type(tool) is not str or type(args) is not dict:
        raise ToolError("malformed tool call")
    payload = json.dumps({"tool": tool, "args": args, "files": sorted(files)}, ensure_ascii=True).encode("ascii")
    if len(payload) > MAX_REQUEST_BYTES:
        raise ToolError("the request is too large")
    argv = [sys.executable, "-I", "-S", "-c", WORKER_BOOTSTRAP.format(root=str(ROOT))]
    preexec = _limits if os.name == "posix" else None
    try:
        proc = subprocess.run(argv, input=payload, capture_output=True, timeout=TOOL_TIMEOUT_SECONDS, cwd=str(ROOT),
                              env={"PYTHONDONTWRITEBYTECODE": "1"}, preexec_fn=preexec, close_fds=True)
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"stopped after {TOOL_TIMEOUT_SECONDS:g} seconds") from exc
    except OSError as exc:
        raise ToolError(f"the sandbox could not start ({type(exc).__name__})") from exc
    if len(proc.stdout) > MAX_OUTPUT_BYTES:
        raise ToolError("the sandbox reply is too large")
    try:
        reply = json.loads(proc.stdout.decode("ascii", errors="strict") or "null")
    except (ValueError, UnicodeDecodeError) as exc:
        raise ToolError("the sandbox returned an unreadable reply") from exc
    if type(reply) is not dict:
        raise ToolError("the sandbox returned an unreadable reply")
    if not reply.get("ok"):
        raise ToolError(str(reply.get("error", "the sandbox refused the call")))
    effects = reply.get("effects")
    if type(effects) is not list or type(reply.get("output")) is not str:
        raise ToolError("the sandbox returned an unreadable reply")
    return reply["output"], effects
