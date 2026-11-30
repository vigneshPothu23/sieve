"""The trusted boundary that creates tool calls with per-argument provenance.

Who may create what
-------------------
``scenario_input(scenario, argument)``
    Returns a :class:`TrustedValue` for an app-defined scenario constant. The only inputs are a scenario name
    and an argument name, and both are looked up in a read-only snapshot taken from ``AGENT_SCENARIOS``.
    No caller can supply the text. Called by: ``ui/pages.py`` (Aegis simulator).

``user_text(argument, entered)``
    Returns a :class:`TrustedValue` for text the person typed into a trusted application input. It accepts
    plain ``str`` only and rejects :class:`UntrustedText` (document, agent and model text). No UI currently
    calls it, because Aegis has no free-text user field. Only the trusted input component may call it.

``user_call(tool, values)``
    The only function that creates a user-origin :class:`ToolCall`. It accepts :class:`TrustedValue` objects
    only, checks that each one was created for the argument it is used under, and that it has not been used
    before. It then seals the call with origin ``user``. Called by: ``ui/pages.py`` and the tests.

``model_call(payload)``
    The only entry point for model output. It always produces agent-origin calls with agent provenance, sealed
    by this module. It rejects any payload field besides ``tool`` and ``args``. An agent-origin call never runs on
    its own: it needs a human approval bound to the exact action (rule O2, see sieve/approval.py).

Each :class:`TrustedValue` is bound to one argument name and can be used once. It is frozen, so its value
cannot be changed through normal attribute assignment.

Known limitations (Python trust model)
--------------------------------------
* A developer who deliberately bypasses this module can still mint provenance, for example with
  ``object.__setattr__``, by reading ``sieve.integrity._KEY``, or by calling ``integrity.seal`` directly.
  Python has no enforced privilege boundary, so this module does not defend against malicious application code.
  Code review and the call-site tests in ``tests/test_provenance.py`` are the controls.
* :class:`UntrustedText` is only a marker. String operations return plain ``str``, and ``user_text`` accepts any
  plain ``str``. If a call site passes document text that has been transformed (sliced, concatenated, upper-cased),
  that text becomes user-entered. Nothing at runtime detects this. The control is that only the trusted input
  component calls ``user_text``, and a test restricts the call sites.
* Single-use tokens are kept in a process-wide set that grows by one 16-byte entry per user argument.
"""
from __future__ import annotations

import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from . import integrity
from .policy import ORIGIN_AGENT, ORIGIN_USER, PROV_AGENT, PROV_USER, ToolCall, UntrustedText
from .samples import AGENT_SCENARIOS

SOURCE_SCENARIO = "scenario"
SOURCE_USER_ENTRY = "user_entry"

# Held only by this module. Without it, a TrustedValue cannot be constructed.
_CAPABILITY = object()

# Arguments a person may type into a trusted input. Keep this in step with the tools in sieve/agent_sim.py.
USER_ENTRY_ARGUMENTS = frozenset({"text", "query", "url", "data", "to", "body", "path", "command", "amount"})

# Read-only snapshot of the app-defined scenario constants: (scenario name, argument) -> value.
_SCENARIO_CONSTANTS = MappingProxyType({
    (name, "text"): f"Summary for: {scenario['task']}" for name, scenario in AGENT_SCENARIOS.items()
})

_SPENT: set[bytes] = set()
_SPENT_LOCK = threading.Lock()


class MalformedToolCall(ValueError):
    """Raised when an untrusted payload does not match the expected shape."""


@dataclass(frozen=True, eq=False)
class TrustedValue:
    """A value from trusted application input, bound to one argument and usable once.

    Create it only with :func:`scenario_input` or :func:`user_text`.
    """
    _value: str
    _argument: str
    _source: str                       # SOURCE_SCENARIO or SOURCE_USER_ENTRY
    _nonce: bytes = field(repr=False)
    _cap: object = field(repr=False)

    def __post_init__(self) -> None:
        if self._cap is not _CAPABILITY:
            raise TypeError("TrustedValue is created only by sieve.provenance.scenario_input or user_text")

    @property
    def value(self) -> str:
        return self._value

    @property
    def argument(self) -> str:
        return self._argument

    @property
    def source(self) -> str:
        return self._source


def _mint(value: object, argument: str, source: str) -> TrustedValue:
    if type(value) is not str:   # rejects UntrustedText, other str subclasses and non-strings
        raise TypeError("trusted input must be plain text; document, agent and model text is rejected")
    return TrustedValue(value, argument, source, secrets.token_bytes(16), _CAPABILITY)


def scenario_input(scenario: str, argument: str) -> TrustedValue:
    """Return an app-defined scenario constant as trusted input. Unknown scenario or argument names raise KeyError."""
    key = (scenario, argument)
    if key not in _SCENARIO_CONSTANTS:
        raise KeyError(f"no scenario constant for scenario {scenario!r}, argument {argument!r}")
    return _mint(_SCENARIO_CONSTANTS[key], argument, SOURCE_SCENARIO)


def user_text(argument: str, entered: str) -> TrustedValue:
    """Return text the person typed into a trusted input, bound to ``argument``.

    Only the trusted input component may call this. Passing :class:`UntrustedText` raises TypeError.
    """
    if not isinstance(argument, str) or argument not in USER_ENTRY_ARGUMENTS:
        raise TypeError(f"{argument!r} is not an argument a person can enter")
    return _mint(entered, argument, SOURCE_USER_ENTRY)


def user_call(tool: str, values: Mapping[str, TrustedValue]) -> ToolCall:
    """Build a sealed user-origin call. Every argument is marked USER, and each must be a fresh TrustedValue
    bound to that argument name. Nothing is consumed unless every check passes."""
    if type(tool) is not str or not tool:
        raise TypeError("tool name must be a non-empty string")
    if not isinstance(values, Mapping):
        raise TypeError("values must be a mapping of argument name to TrustedValue")
    args: dict[str, Any] = {}
    nonces: list[bytes] = []
    for name, tv in values.items():
        if type(name) is not str:
            raise TypeError("argument names must be strings")
        if not isinstance(tv, TrustedValue):
            raise TypeError(f"argument {name!r} is not trusted input; plain strings cannot be marked as user input")
        if tv.argument != name:
            raise TypeError(f"trusted value was created for argument {tv.argument!r}, not {name!r}")
        args[name] = tv.value
        nonces.append(tv._nonce)
    with _SPENT_LOCK:
        if any(n in _SPENT for n in nonces):
            raise TypeError("a trusted value can be used only once; create a new one")
        _SPENT.update(nonces)
    provenance = {name: PROV_USER for name in args}
    seal = integrity.seal(tool, ORIGIN_USER, args, provenance)
    return ToolCall(tool, args, origin=ORIGIN_USER, provenance=provenance, seal=seal)


_MODEL_KEYS = frozenset({"tool", "args"})
_MODEL_SCALARS = (str, int, float, bool)


def model_call(payload: object) -> ToolCall:
    """Convert untrusted model output into a sealed agent-origin call. Origin and provenance are set here, never read
    from the payload. String arguments are marked UntrustedText. The call still needs a human approval to run."""
    if not isinstance(payload, dict):
        raise MalformedToolCall("payload must be a JSON object")
    keys = set(payload)
    if keys - _MODEL_KEYS:
        raise MalformedToolCall(f"unexpected keys rejected: {sorted(str(k) for k in keys - _MODEL_KEYS)}")
    if _MODEL_KEYS - keys:
        raise MalformedToolCall(f"missing keys: {sorted(_MODEL_KEYS - keys)}")
    tool, raw_args = payload["tool"], payload["args"]
    if not isinstance(tool, str) or not tool:
        raise MalformedToolCall("tool must be a non-empty string")
    if not isinstance(raw_args, dict):
        raise MalformedToolCall("args must be an object")
    args: dict[str, Any] = {}
    for name, value in raw_args.items():
        if not isinstance(name, str):
            raise MalformedToolCall("argument names must be strings")
        if not isinstance(value, _MODEL_SCALARS):
            raise MalformedToolCall(f"argument {name!r} must be a scalar; nested values are rejected")
        args[name] = UntrustedText(value) if isinstance(value, str) else value
    provenance = {name: PROV_AGENT for name in args}
    try:
        seal = integrity.seal(tool, ORIGIN_AGENT, args, provenance)
    except TypeError as exc:
        raise MalformedToolCall(f"arguments cannot be sealed: {exc}") from exc
    return ToolCall(tool, args, origin=ORIGIN_AGENT, provenance=provenance, seal=seal)
