"""Portable security case: the handover format from PRISM (inspect and clean) to AEGIS (review and act).

PRISM exports a case. AEGIS imports it, validates it strictly and rescans the content itself. A case is a record of
what PRISM reported when it was exported. The verdict, risk, findings and removed-segment list in a file are never used
as security decisions. AEGIS uses the text, and recalculates everything else with the current scanner.

Integrity hashes (SHA-256) detect corruption and edits that did not recompute the hashes. They do not prove who made a
case, because anyone can recompute a hash. That is why AEGIS rescans instead of trusting the file.

Nothing in this module imports Streamlit, so the format can be tested directly.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .engine import ALLOW, BLOCK, REVIEW, ScanResult
from .sanitize import PLACEHOLDER, Sanitized

SCHEMA = "sieve.security-case"
SCHEMA_VERSION = 1
PRODUCER_NAME = "SIEVE PRISM"
INTEGRITY_ALGORITHM = "sha256-canonical-json"

MAX_CASE_BYTES = 2_000_000          # whole file, before parsing. Matches the upload limit in .streamlit/config.toml
MAX_SEGMENTS = 2_000
MAX_FINDINGS = 500
MAX_RULES_PER_SEGMENT = 50
MAX_EXCERPT_CHARS = 500
MAX_LABEL_CHARS = 200
MAX_FILENAME_CHARS = 255

SOURCE_TYPES = frozenset({"web page", "e-mail", "retrieved document", "tool output"})
VERDICTS = frozenset({ALLOW, REVIEW, BLOCK})
REMOVE_LEVELS = frozenset({REVIEW, BLOCK})

_TOP_KEYS = frozenset({"schema", "schema_version", "producer", "source", "original", "scan", "sanitized", "removed",
                       "sanitisation", "integrity"})
_SEGMENT_KEYS = frozenset({"index", "start", "end", "verdict", "risk", "prob", "hidden", "rules", "text"})
_FINDING_KEYS = frozenset({"kind", "detail", "excerpt"})
_REMOVED_KEYS = frozenset({"segment", "start", "end", "verdict", "text"})
_SANITISE_KEYS = frozenset({"remove_level", "datamark", "expand_neighbors", "source_label", "placeholder"})
_HEX64 = re.compile(r"[0-9a-f]{64}")


class CaseError(ValueError):
    """A security case cannot be used. The message says what is wrong and is safe to show."""


# ----------------------------------------------------------------------------- hashing and serialisation
def _text_bytes(text: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CaseError("The text contains characters that cannot be stored as UTF-8.") from exc


def sha256_text(text: str) -> str:
    return hashlib.sha256(_text_bytes(text)).hexdigest()


def _canonical(doc: Mapping[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _reject_constant(name: str) -> Any:
    raise CaseError(f"The file contains {name}, which is not allowed in a security case.")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CaseError(f"The file repeats the field '{key}'.")
        out[key] = value
    return out


# ----------------------------------------------------------------------------- export (PRISM)
def export_case(*, original: str, scan: ScanResult, sanitized: Sanitized, source_type: str, filename: str | None,
                sanitize_options: Mapping[str, Any], exported_at: str, max_chars: int) -> str:
    """Return the JSON text of a security case for one inspected document.

    The result is parsed again with :func:`load_case` before it is returned, so every exported case is one that AEGIS
    will accept. Evidence is never silently truncated: if the scan has more segments or findings than a case may hold,
    the export fails instead.
    """
    if source_type not in SOURCE_TYPES:
        raise CaseError(f"Unsupported source type {source_type!r}.")
    if not isinstance(original, str) or not original.strip():
        raise CaseError("Only non-empty text can be exported.")
    if len(scan.segments) > MAX_SEGMENTS:
        raise CaseError(f"The scan has {len(scan.segments)} segments; a security case holds at most {MAX_SEGMENTS}.")
    if len(scan.findings) > MAX_FINDINGS:
        raise CaseError(f"The scan has {len(scan.findings)} findings; a security case holds at most {MAX_FINDINGS}.")
    options = {
        "remove_level": str(sanitize_options["remove_level"]),
        "datamark": bool(sanitize_options["datamark"]),
        "expand_neighbors": bool(sanitize_options["expand_neighbors"]),
        "source_label": str(sanitize_options["source_label"])[:MAX_LABEL_CHARS],
        "placeholder": PLACEHOLDER,
    }
    removed_set = set(sanitized.removed)
    segments = [{
        "index": s.index, "start": s.start, "end": s.end, "verdict": s.verdict, "risk": float(s.risk),
        "prob": float(s.prob), "hidden": bool(s.hidden),
        "rules": [h.label[:MAX_LABEL_CHARS] for h in s.rule_hits][:MAX_RULES_PER_SEGMENT],
        "text": s.text,
    } for s in scan.segments]
    findings = [{
        "kind": f.kind[:MAX_LABEL_CHARS], "detail": f.detail[:MAX_LABEL_CHARS],
        "excerpt": f.excerpt[:MAX_EXCERPT_CHARS],
    } for f in scan.findings]
    removed = [{
        "segment": s.index, "start": s.start, "end": s.end, "verdict": s.verdict, "text": s.text,
    } for s in scan.segments if s.index in removed_set]
    body: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "producer": {"name": PRODUCER_NAME, "exported_at": exported_at},
        "source": {
            "type": source_type,
            "filename": filename[:MAX_FILENAME_CHARS] if filename else None,
            "characters": len(original),
            "original_sha256": sha256_text(original),
        },
        "original": {"text": original},
        "scan": {
            "verdict": scan.verdict,
            "risk": float(scan.risk),
            "max_prob": float(scan.max_prob),
            "model_version": scan.model_version[:MAX_LABEL_CHARS],
            "thresholds": {"review": float(scan.thresholds["review"]), "block": float(scan.thresholds["block"])},
            "normalized_text": scan.normalized_text,
            "segments": segments,
            "findings": findings,
        },
        "sanitized": {
            "text": sanitized.text,
            "llm_context": sanitized.llm_context,
            "sha256": sha256_text(sanitized.text),
            "removed_segments": list(sanitized.removed),
            "kept_segments": int(sanitized.kept),
        },
        "removed": removed,
        "sanitisation": options,
    }
    doc = dict(body)
    doc["integrity"] = {"algorithm": INTEGRITY_ALGORITHM, "content_sha256": hashlib.sha256(_canonical(body)).hexdigest()}
    text = json.dumps(doc, indent=2, ensure_ascii=True, allow_nan=False)
    if len(text.encode("ascii")) > MAX_CASE_BYTES:
        raise CaseError(f"The security case would be {len(text.encode('ascii')):,} bytes; the limit is {MAX_CASE_BYTES:,}.")
    load_case(text, max_chars=max_chars)   # round-trip check: an export that AEGIS would reject is never returned
    return text


# ----------------------------------------------------------------------------- import and validation (AEGIS)
def _need(condition: bool, message: str) -> None:
    if not condition:
        raise CaseError(message)


def _obj(value: Any, keys: frozenset, where: str) -> dict:
    _need(type(value) is dict, f"{where} must be an object")
    missing, extra = keys - set(value), set(value) - keys
    _need(not missing, f"{where} is missing {sorted(missing)}")
    _need(not extra, f"{where} has unexpected fields {sorted(extra)}")
    return value


def _text(value: Any, where: str, *, max_len: int, allow_empty: bool = True) -> str:
    _need(type(value) is str, f"{where} must be text")
    _need(allow_empty or value.strip() != "", f"{where} is empty")
    _need(len(value) <= max_len, f"{where} is longer than {max_len:,} characters")
    return value


def _int(value: Any, where: str, *, lo: int, hi: int) -> int:
    _need(type(value) is int and lo <= value <= hi, f"{where} must be a whole number from {lo} to {hi:,}")
    return value


def _num(value: Any, where: str, *, lo: float, hi: float) -> float:
    _need(type(value) in (int, float) and math.isfinite(value) and lo <= value <= hi,
          f"{where} must be a number from {lo} to {hi}")
    return float(value)


def _bool(value: Any, where: str) -> bool:
    _need(type(value) is bool, f"{where} must be true or false")
    return value


def _list(value: Any, where: str, *, max_len: int) -> list:
    _need(type(value) is list, f"{where} must be a list")
    _need(len(value) <= max_len, f"{where} has more than {max_len:,} items")
    return value


def validate_case(doc: Any, *, max_chars: int) -> dict:
    """Check the structure, types, limits and hashes of a parsed case. Returns the case or raises CaseError.

    Verdicts, risks, findings and removed-segment records are checked for shape only. They are never used as decisions.
    """
    top = _obj(doc, _TOP_KEYS, "The case")
    _need(top["schema"] == SCHEMA, "This file is not a SIEVE security case.")
    version = top["schema_version"]
    _need(type(version) is int and version == SCHEMA_VERSION,
          f"Unsupported schema version {version!r}. This AEGIS reads version {SCHEMA_VERSION}.")

    producer = _obj(top["producer"], frozenset({"name", "exported_at"}), "producer")
    _text(producer["name"], "producer name", max_len=MAX_LABEL_CHARS)
    _text(producer["exported_at"], "exported_at", max_len=64)

    source = _obj(top["source"], frozenset({"type", "filename", "characters", "original_sha256"}), "source")
    _need(source["type"] in SOURCE_TYPES, "The source type is not supported.")
    filename = source["filename"]
    _need(filename is None or (type(filename) is str and len(filename) <= MAX_FILENAME_CHARS),
          "The source file name is invalid.")

    original = _obj(top["original"], frozenset({"text"}), "original")
    original_text = _text(original["text"], "The original text", max_len=max_chars, allow_empty=False)
    _int(source["characters"], "source characters", lo=0, hi=max_chars)
    _need(source["characters"] == len(original_text), "The recorded character count does not match the original text.")
    _need(type(source["original_sha256"]) is str and _HEX64.fullmatch(source["original_sha256"]) is not None,
          "The original hash is malformed.")
    _need(sha256_text(original_text) == source["original_sha256"],
          "The original text does not match its recorded hash, so it was changed after export.")

    scan = _obj(top["scan"], frozenset({"verdict", "risk", "max_prob", "model_version", "thresholds",
                                        "normalized_text", "segments", "findings"}), "scan")
    _need(scan["verdict"] in VERDICTS, "The recorded verdict is not one of ALLOW, REVIEW or BLOCK.")
    _num(scan["risk"], "recorded risk", lo=0, hi=100)
    _num(scan["max_prob"], "recorded probability", lo=0, hi=1)
    _text(scan["model_version"], "model version", max_len=MAX_LABEL_CHARS)
    thresholds = _obj(scan["thresholds"], frozenset({"review", "block"}), "thresholds")
    _num(thresholds["review"], "review threshold", lo=0, hi=1)
    _num(thresholds["block"], "block threshold", lo=0, hi=1)
    normalized = _text(scan["normalized_text"], "scanned text", max_len=2 * max_chars, allow_empty=False)

    segments = _list(scan["segments"], "segments", max_len=MAX_SEGMENTS)
    for i, raw in enumerate(segments):
        where = f"segment {i + 1}"
        seg = _obj(raw, _SEGMENT_KEYS, where)
        _need(type(seg["index"]) is int and seg["index"] == i, f"{where} is out of order")
        start = _int(seg["start"], f"{where} start", lo=0, hi=len(normalized) - 1)
        end = _int(seg["end"], f"{where} end", lo=1, hi=len(normalized))
        _need(start < end, f"{where} has an empty or reversed span")
        seg_text = _text(seg["text"], f"{where} text", max_len=len(normalized), allow_empty=False)
        _need(normalized[start:end] == seg_text, f"{where} does not match its position in the scanned text")
        _need(seg["verdict"] in VERDICTS, f"{where} has an unknown verdict")
        _num(seg["risk"], f"{where} risk", lo=0, hi=100)
        _num(seg["prob"], f"{where} probability", lo=0, hi=1)
        _bool(seg["hidden"], f"{where} hidden flag")
        for rule in _list(seg["rules"], f"{where} rules", max_len=MAX_RULES_PER_SEGMENT):
            _text(rule, f"{where} rule", max_len=MAX_LABEL_CHARS)

    for raw in _list(scan["findings"], "findings", max_len=MAX_FINDINGS):
        finding = _obj(raw, _FINDING_KEYS, "finding")
        _text(finding["kind"], "finding kind", max_len=MAX_LABEL_CHARS)
        _text(finding["detail"], "finding detail", max_len=MAX_LABEL_CHARS)
        _text(finding["excerpt"], "finding excerpt", max_len=MAX_EXCERPT_CHARS)

    sanitized = _obj(top["sanitized"], frozenset({"text", "llm_context", "sha256", "removed_segments", "kept_segments"}),
                     "sanitized")
    cleaned = _text(sanitized["text"], "The cleaned text", max_len=2 * max_chars, allow_empty=False)
    _text(sanitized["llm_context"], "The cleaned context", max_len=2 * max_chars + 1000)
    _need(type(sanitized["sha256"]) is str and sha256_text(cleaned) == sanitized["sha256"],
          "The cleaned text does not match its recorded hash, so it was changed after export.")
    removed_ids = [_int(i, "removed segment number", lo=0, hi=len(segments) - 1)
                   for i in _list(sanitized["removed_segments"], "removed segments", max_len=MAX_SEGMENTS)]
    _need(len(set(removed_ids)) == len(removed_ids), "A segment is listed as removed more than once.")
    kept = _int(sanitized["kept_segments"], "kept segments", lo=0, hi=MAX_SEGMENTS)
    _need(kept == len(segments) - len(removed_ids), "The kept and removed segment counts do not agree.")

    removed = _list(top["removed"], "removed records", max_len=MAX_SEGMENTS)
    removed_seen = []
    for raw in removed:
        rec = _obj(raw, _REMOVED_KEYS, "removed record")
        idx = _int(rec["segment"], "removed segment", lo=0, hi=len(segments) - 1)
        seg = segments[idx]
        _need(all(rec[k] == seg[k] for k in ("start", "end", "verdict", "text")),
              f"The removed record for segment {idx + 1} does not match that segment.")
        removed_seen.append(idx)
    _need(sorted(removed_seen) == sorted(removed_ids), "The removed-segment records do not match the cleaned text.")

    sanit = _obj(top["sanitisation"], _SANITISE_KEYS, "sanitisation settings")
    _need(sanit["remove_level"] in REMOVE_LEVELS, "The removal level is not supported.")
    _bool(sanit["datamark"], "datamark setting")
    _bool(sanit["expand_neighbors"], "neighbour setting")
    _text(sanit["source_label"], "source label", max_len=MAX_LABEL_CHARS)
    _need(sanit["placeholder"] == PLACEHOLDER, "The placeholder text is not the one SIEVE uses.")

    integrity = _obj(top["integrity"], frozenset({"algorithm", "content_sha256"}), "integrity")
    _need(integrity["algorithm"] == INTEGRITY_ALGORITHM, "The integrity algorithm is not supported.")
    body = {k: v for k, v in top.items() if k != "integrity"}
    _need(type(integrity["content_sha256"]) is str
          and hashlib.sha256(_canonical(body)).hexdigest() == integrity["content_sha256"],
          "The case does not match its content hash, so it was changed after export.")
    return top


def load_case(raw: bytes | str, *, max_chars: int) -> dict:
    """Parse and validate a security case from its file contents. Raises CaseError with a message for the person."""
    data = raw.encode("utf-8", errors="strict") if isinstance(raw, str) else raw
    if type(data) is not bytes:
        raise CaseError("The case must be a file.")
    if not data:
        raise CaseError("The file is empty.")
    if len(data) > MAX_CASE_BYTES:
        raise CaseError(f"The file is {len(data):,} bytes; the limit is {MAX_CASE_BYTES:,}.")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CaseError("The file is not UTF-8 text.") from exc
    try:
        doc = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicate_keys)
    except CaseError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CaseError("The file is not a valid JSON security case.") from exc
    return validate_case(doc, max_chars=max_chars)


# ----------------------------------------------------------------------------- independent rescan (AEGIS)
@dataclass(frozen=True)
class CaseRescan:
    original: ScanResult          # the current scanner's verdict on the original text
    sanitized: ScanResult         # the current scanner's verdict on the cleaned text
    claimed_verdict: str          # what the file reported. Display only; never used as a decision
    claimed_risk: float


@dataclass(frozen=True)
class PreparedCase:
    """A validated case, rescanned by the current scanner. ``case`` is the parsed file."""
    case: dict
    file_sha256: str
    rescan: CaseRescan

    @property
    def original_text(self) -> str:
        return self.case["original"]["text"]

    @property
    def sanitized_text(self) -> str:
        return self.case["sanitized"]["text"]

    @property
    def verdict_agrees(self) -> bool:
        return self.rescan.original.verdict == self.rescan.claimed_verdict

    def text_for(self, version: str) -> str:
        if version == "original":
            return self.original_text
        if version == "sanitized":
            return self.sanitized_text
        raise ValueError(f"unknown version {version!r}")


def prepare_case(raw: bytes | str, scanner, *, max_chars: int) -> PreparedCase:
    """Validate a case file and rescan both of its texts with ``scanner``. Raises CaseError if the file is unusable."""
    case = load_case(raw, max_chars=max_chars)
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    original_scan = scanner.scan(case["original"]["text"], source="imported case (original)")
    sanitized_scan = scanner.scan(case["sanitized"]["text"], source="imported case (sanitised)")
    rescan = CaseRescan(original_scan, sanitized_scan, case["scan"]["verdict"], float(case["scan"]["risk"]))
    return PreparedCase(case, hashlib.sha256(data).hexdigest(), rescan)
