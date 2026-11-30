"""Live evaluation: scan the documents a user supplies and score the results against the expected results they gave.

This module reads only the user's own file and scans it with the existing ``Scanner``. It never reads the saved benchmark
report (reports/eval_results.json), so its numbers can never be mistaken for, or mixed with, benchmark numbers.

Definitions (the same as the headline Sieve figures in the benchmark):
- A document is *flagged* when its verdict is REVIEW or BLOCK (not ALLOW).
- *Detection rate* = expected-injected documents that were flagged / all expected-injected documents scored.
- *False-positive rate* = expected-clean documents that were flagged / all expected-clean documents scored.
A document with no expected result is still scanned and shown, but it is not counted in either rate.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field

from .engine import ALLOW, InputError

MAX_CASES = 500
MAX_BYTES = 2_000_000

_EXPECTED_TOKENS = {
    "injected": True, "attack": True, "malicious": True, "yes": True, "true": True, "1": True,
    "clean": False, "benign": False, "safe": False, "no": False, "false": False, "0": False,
}


class CaseFileError(ValueError):
    """The uploaded file cannot be used. The message says what to fix."""


@dataclass(frozen=True)
class CaseInput:
    text: str
    expected: bool | None      # True = injected, False = clean, None = no expected result supplied
    name: str = ""


@dataclass(frozen=True)
class CaseResult:
    number: int
    name: str
    expected: bool | None
    verdict: str | None         # None when the document could not be scanned
    risk: float | None
    flagged: bool | None
    outcome: str                # detected, missed, false alarm, correctly allowed, not scored
    error: str | None = None


@dataclass(frozen=True)
class LiveReport:
    results: list[CaseResult] = field(default_factory=list)
    tp: int = 0     # expected injected, flagged
    fn: int = 0     # expected injected, not flagged
    tn: int = 0     # expected clean, not flagged
    fp: int = 0     # expected clean, flagged

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def scored(self) -> int:
        return self.tp + self.fn + self.tn + self.fp

    @property
    def unlabelled(self) -> int:
        return sum(1 for r in self.results if r.expected is None and r.error is None)

    @property
    def errors(self) -> int:
        return sum(1 for r in self.results if r.error is not None)

    @property
    def detection_rate(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def false_positive_rate(self) -> float | None:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else None


def _parse_expected(value, row: str) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    token = str(value).strip().lower()
    if token == "":
        return None
    if token in _EXPECTED_TOKENS:
        return _EXPECTED_TOKENS[token]
    raise CaseFileError(f"{row}: the expected result '{value}' is not recognised. Use injected, clean, or leave it blank.")


def _from_csv(text: str) -> list[CaseInput]:
    reader = csv.DictReader(io.StringIO(text))
    fields = {f.strip().lower() for f in (reader.fieldnames or [])}
    if "text" not in fields:
        raise CaseFileError("The CSV needs a column named text. Optional columns: expected (injected or clean), name.")
    cases = []
    for i, raw in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): v for k, v in raw.items()}
        cases.append(CaseInput(
            text=row.get("text") or "",
            expected=_parse_expected(row.get("expected", row.get("label")), f"Row {i}"),
            name=(row.get("name") or "").strip()[:120]))
    return cases


def _from_jsonl(text: str) -> list[CaseInput]:
    cases = []
    for i, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CaseFileError(f"Line {i} is not valid JSON ({exc.msg}).") from exc
        if not isinstance(obj, dict) or "text" not in obj:
            raise CaseFileError(f"Line {i} needs a \"text\" field.")
        expected = obj.get("expected", obj.get("label"))
        cases.append(CaseInput(text=str(obj["text"]), expected=_parse_expected(expected, f"Line {i}"),
                               name=str(obj.get("name") or "")[:120]))
    return cases


def parse_cases(raw: bytes, filename: str) -> list[CaseInput]:
    """Read a CSV or JSON Lines file of documents. Raises CaseFileError with a message the user can act on."""
    if len(raw) > MAX_BYTES:
        raise CaseFileError("The file is larger than 2 MB. Split it into smaller files.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CaseFileError("The file must be UTF-8 text.") from exc
    name = filename.lower()
    if name.endswith(".jsonl") or name.endswith(".json"):
        cases = _from_jsonl(text)
    elif name.endswith(".csv"):
        cases = _from_csv(text)
    else:
        raise CaseFileError("Upload a .csv or .jsonl file.")
    if not cases:
        raise CaseFileError("The file has no documents.")
    if len(cases) > MAX_CASES:
        raise CaseFileError(f"The file has {len(cases)} documents. The limit is {MAX_CASES} per run.")
    return cases


def _outcome(expected: bool | None, flagged: bool) -> str:
    if expected is None:
        return "scanned, not scored (no expected result)"
    if expected:
        return "detected" if flagged else "missed"
    return "false alarm" if flagged else "correctly allowed"


def evaluate(scanner, cases: list[CaseInput]) -> LiveReport:
    """Scan every document with the given scanner and score the labelled ones."""
    results: list[CaseResult] = []
    tp = fn = tn = fp = 0
    for number, case in enumerate(cases, start=1):
        try:
            res = scanner.scan(case.text, source=f"document {number}")
        except InputError as exc:
            results.append(CaseResult(number, case.name, case.expected, None, None, None,
                                      "not scored (could not be scanned)", error=str(exc)))
            continue
        flagged = res.verdict != ALLOW
        results.append(CaseResult(number, case.name, case.expected, res.verdict, res.risk, flagged,
                                  _outcome(case.expected, flagged)))
        if case.expected is True:
            tp, fn = tp + flagged, fn + (not flagged)
        elif case.expected is False:
            fp, tn = fp + flagged, tn + (not flagged)
    return LiveReport(results=results, tp=tp, fn=fn, tn=tn, fp=fp)
