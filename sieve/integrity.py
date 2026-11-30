"""Tamper evidence for tool calls and approval bindings.

A seal is an HMAC-SHA256 over a canonical encoding of:
  * a domain tag (``CALL_DOMAIN`` for calls, ``APPROVAL_DOMAIN`` for approval bindings), so a seal made for one
    purpose cannot be reused for the other;
  * the tool name and the origin;
  * every argument name and value, each value with an explicit type tag;
  * every argument's provenance;
  * optional extra fields, such as the fingerprint of a policy decision.

Fail-closed encoding rules:
  * tool name, origin, argument names, provenance values and extra fields must be exact ``str``;
  * argument values must be ``str`` (encoded by their text), ``bool``, ``int``, ``float`` or ``None``. Any other
    type raises TypeError, so :func:`verify` returns False;
  * ``repr()`` is never used, so an object cannot change its sealed form by overriding ``__repr__``, ``__eq__``
    or ``__str__``. ``1``, ``"1"`` and ``True`` seal differently.

The key is generated when this module is imported and is never written to disk or returned by any function.

Limitation: this is tamper evidence against accidental and casual modification. Python code in the same process can
still read ``_KEY``, call :func:`seal`, or use ``object.__setattr__``. It is not a security boundary against
deliberately malicious code.

This module has no sieve imports, so the policy and the trusted builders can both depend on it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Callable, Mapping
from typing import Any

_KEY = secrets.token_bytes(32)

CALL_DOMAIN = "sieve.call.v2"
APPROVAL_DOMAIN = "sieve.approval.v1"


def _exact_str(value: Any, what: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{what} must be an exact str, not {type(value).__name__}")
    return value


def _encode_value(value: Any) -> list[str]:
    kind = type(value)
    if kind is bool:
        return ["bool", "1" if value else "0"]
    if kind is int:
        return ["int", str(value)]
    if kind is float:
        return ["float", value.hex()]
    if value is None:
        return ["none", ""]
    if isinstance(value, str):
        # str.__str__ returns the text itself, so a subclass that overrides __str__ still seals by its content.
        return ["str", str.__str__(value)]
    raise TypeError(f"argument values of type {kind.__name__} cannot be sealed")


def _pairs(mapping: Any, encode: Callable[[Any], Any]) -> list[list[Any]]:
    if not isinstance(mapping, Mapping):
        raise TypeError("expected a mapping")
    out = [[_exact_str(key, "argument name"), encode(value)] for key, value in mapping.items()]
    out.sort(key=lambda pair: pair[0])
    return out


def _canonical(domain: Any, tool: Any, origin: Any, args: Any, provenance: Any, extra: Any) -> bytes:
    body = {
        "domain": _exact_str(domain, "domain"),
        "tool": _exact_str(tool, "tool name"),
        "origin": _exact_str(origin, "origin"),
        "args": _pairs(args, _encode_value),
        "provenance": _pairs(provenance, lambda p: _exact_str(p, "provenance value")),
        "extra": _pairs(extra if extra is not None else {}, lambda s: _exact_str(s, "extra value")),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def seal(tool: str, origin: str, args: Mapping, provenance: Mapping, *, domain: str = CALL_DOMAIN,
         extra: Mapping | None = None) -> str:
    """Return the seal for one call or binding. Called only by the trusted builders (sieve.provenance, sieve.approval).

    Raises TypeError if any component is not of an accepted exact type.
    """
    return hmac.new(_KEY, _canonical(domain, tool, origin, args, provenance, extra), hashlib.sha256).hexdigest()


def verify(sealed: object, tool: Any, origin: Any, args: Any, provenance: Any, *, domain: str = CALL_DOMAIN,
           extra: Mapping | None = None) -> bool:
    """True only when ``sealed`` matches the current contents. Any error, wrong type or missing seal is False."""
    if type(sealed) is not str:
        return False
    try:
        expected = seal(tool, origin, args, provenance, domain=domain, extra=extra)
        return hmac.compare_digest(sealed.encode("utf-8"), expected.encode("utf-8"))
    except Exception:
        return False
