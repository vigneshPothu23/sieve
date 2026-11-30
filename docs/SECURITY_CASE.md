# Portable security case (format and rules)

A security case is the file PRISM exports and AEGIS imports. It is one JSON document. The code that writes and reads it is `sieve/security_case.py`. Nothing in that module imports Streamlit.

## Fields

| Field | Contents |
|---|---|
| `schema` | The fixed text `sieve.security-case`. |
| `schema_version` | `1`. AEGIS reads only this version. |
| `producer` | `name` (`SIEVE PRISM`) and `exported_at` (ISO 8601 time). |
| `source` | `type` (web page, e-mail, retrieved document or tool output), optional `filename`, `characters`, and `original_sha256`. |
| `original` | `text`: the exact text PRISM received. |
| `scan` | `verdict`, `risk`, `max_prob`, `model_version`, `thresholds`, `normalized_text`, `segments` (index, span, verdict, risk, probability, hidden flag, rule labels, text) and `findings` (kind, detail, excerpt). |
| `sanitized` | `text` (the cleaned text), `llm_context` (the text with data delimiters), `sha256`, `removed_segments` (indexes) and `kept_segments`. |
| `removed` | One record for each removed segment: its index, span, verdict and text. |
| `sanitisation` | The settings used: `remove_level`, `datamark`, `expand_neighbors`, `source_label` and `placeholder`. |
| `integrity` | `algorithm` (`sha256-canonical-json`) and `content_sha256`, a SHA-256 of the canonical JSON of every other field. |

## Limits

| Limit | Value |
|---|---|
| File size, whole file | 2,000,000 bytes (matches the upload limit in `.streamlit/config.toml`) |
| Characters in the original text | the scan limit, `SIEVE_MAX_CHARS` (default 50,000) |
| Segments | 2,000 |
| Findings | 500 |
| Rules per segment | 50 |
| Excerpt length | 500 characters |

An export that would exceed a limit is refused with a message. Evidence is never silently cut.

## What AEGIS checks on import

1. The file is non-empty, within the size limit, UTF-8, and parses as JSON.
2. JSON contains no duplicate keys and no `NaN` or `Infinity`.
3. The schema name is `sieve.security-case` and the version is 1.
4. Every object has exactly the fields listed above. Unknown fields are rejected.
5. Types and ranges are exact. A boolean is not accepted as a number.
6. The original text matches `source.original_sha256`, and its length matches `source.characters`.
7. The cleaned text matches `sanitized.sha256`.
8. Each segment's text is at its recorded span in the scanned text. Segment indexes are in order.
9. Removed records match their segments. The removed list agrees with `sanitized.removed_segments`, and the kept and removed counts agree.
10. The content hash in `integrity` matches the content.

Any failure is a refusal with a message that is safe to show. Nothing from the file is used after a refusal.

## What AEGIS does not trust

The file's own `scan` values (verdict, risk, findings, removed records) are **records of what PRISM reported**. They are shown next to the current scan and are never used as decisions. AEGIS rescans both the original and the cleaned text with the current scanner (`prepare_case`). The rescanned verdict is the one shown as current and the one the selected text carries into the run.

The integrity hashes detect corruption and edits that did not recompute them. They do not prove who wrote a file, because anyone can recompute a hash. A forged file with recomputed hashes still passes the structural checks, and its claimed verdict is then contradicted by the rescan. A test covers this (`tests/test_security_case.py`, `test_a_forged_verdict_with_recomputed_hashes_is_still_rescanned`).

## Portability

The file is ASCII JSON (non-ASCII characters are escaped), so it survives transfer through systems that may change encodings. Round trips of Unicode and control characters are tested in `tests/test_security_case.py`.
