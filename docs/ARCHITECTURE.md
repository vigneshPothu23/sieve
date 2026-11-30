# Architecture

Sieve is a single Python package (`sieve/`) plus a Streamlit front end (`ui/`, `streamlit_app.py`). Its only persistent state is one SQLite database, `data/sieve_auth.db` by default (or the path in `SIEVE_AUTH_DB_PATH`). It has three tables: `users` (accounts and password hashes), `audit_events` (the audit log) and `case_handoffs` (PRISM security cases waiting for AEGIS; see the PRISM → AEGIS flow). Scan results, agent runs and approvals are held in the Streamlit session. Only metadata about them is saved, as `analytics.*` rows in `audit_events` (see Activity records and VANTAGE). Nothing else is stored on the server. There is no external API and no network call at inference time.

```
                     untrusted text (web page, e-mail, file, tool result)
                                         │
 ┌───────────────────────────────────────▼──────────────────────────────────────┐
 │ normalize.py   NFKC · zero-width removal · Unicode-tag decoding · homoglyphs  │
 │                HTML comments & CSS-hidden text surfaced · Base64 decoded      │──► findings
 ├──────────────────────────────────────────────────────────────────────────────┤
 │ segment.py     sentences/lines with exact character offsets                  │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │ rules.py       8 rule families → binary features + evidence spans            │
 │ model.py       TF-IDF word(1-2) + char_wb(3-5) → logistic regression logit   │
 │                fusion LR over [logit, 8 rule features] → probability          │
 ├──────────────────────────────────────────────────────────────────────────────┤
 │ engine.py      per-segment verdict (ALLOW / REVIEW / BLOCK), hidden-text      │
 │                escalation, document verdict = worst segment                   │
 └───────────────┬───────────────────────────────────────┬──────────────────────┘
                 ▼                                       ▼
 sanitize.py  remove flagged segments,           policy.py  Session (taint + flagged indicators)
              spotlight remaining text                      PolicyEngine (O1–O2, P0–P5, I1–I2)
                 │                                          GuardedExecutor ── only path to protected tools
                 ▼                                       ▼
          cleaned LLM context                     agent_sim.py  simulated worst-case agent + sandbox
```

## Components

| Module | Responsibility |
|---|---|
| `sieve/config.py` | Environment-variable settings (limits, threshold overrides, egress allowlist). |
| `sieve/normalize.py` | Makes hidden text visible to the detectors and records what was hidden. Never deletes attacker text. |
| `sieve/segment.py` | Offset-exact segmentation; short fragments merge with neighbours (`New task:` merges forward). |
| `sieve/rules.py` | Interpretable regex families: override, role spoofing, addressing the AI, exfiltration, prompt extraction, tool coercion, concealment, output manipulation. |
| `sieve/model.py` | Pickle-free JSON model. Inference reimplements TF-IDF with scikit-learn's analyzers, so explanations are exact. |
| `sieve/engine.py` | `Scanner.scan()` – validation, pipeline orchestration, verdicts, risk index. |
| `sieve/sanitize.py` | Segment removal + spotlighting/datamarking. |
| `sieve/provenance.py` | The only trusted call builders: `user_call` / `user_text` for person-entered values, and `model_call` for model output (agent origin). Both seal the call. |
| `sieve/integrity.py` | HMAC-SHA256 seals over a typed canonical encoding of a call or an approval. Separate domains for calls and approvals. Rejects any value that is not an exact supported type. |
| `sieve/policy.py` | Tool-call policy (O1, O2, P0–P5, I1, I2), `Session` taint, `GuardedExecutor` enforcement point and audit records. |
| `sieve/approval.py` | `ApprovalBinding` and `bind_agent_action`: a single-use human approval for one agent-origin call and one decision. |
| `sieve/agent_workflow.py` | The human review flow for agent proposals, with no Streamlit code: `plan_protected`, `approve`, `decline`. Every protected run goes through its own `GuardedExecutor`. The unprotected baseline does not use it. |
| `sieve/agent_sim.py` | Rule-based "obedient" agent. Its proposals are built through `model_call`. Also the tool registry (`TOOLS`) with declared arguments, and the in-memory sandbox world, whose tools run through `sandbox.py`. |
| `sieve/sandbox.py` | The execution boundary for the simulated tools: one worker process per call, argument validation in the worker, timeouts and OS limits. See "Execution boundary". |
| `sieve/security_case.py` | The portable security case: PRISM's export and AEGIS's strict import, validation and independent rescan. The format is in `docs/SECURITY_CASE.md`. |
| `ui/` | Streamlit pages and the visual system; every user-supplied string is HTML-escaped. `ui/pages.py` (Aegis page) shows each agent proposal and its exact details, with Approve and Decline controls (see "Human approval workflow"). `ui/aegis.py` holds the display helpers. |
| `scripts/` | Dataset construction, training, evaluation, external baseline, test-sample export. |

## Model choice

A transformer (e.g. the ProtectAI DeBERTa model, ~740 MB) would strain Streamlit Community Cloud's memory limit and is not exactly explainable. The linear model is 0.66 MB compressed, scans a typical document in a few milliseconds on one CPU thread, and every score decomposes into feature contributions. The evaluation compares both on the same held-out data.

Training procedure (`scripts/train.py`):
1. Fit the text model on training segments (templates half A).
2. Choose `C` and fit the fusion layer on calibration segments built from *unseen* templates (half B), so fusion learns how much rules help when the text model meets new phrasing.
3. Calibrate thresholds at the **document** level on clean calibration documents: review = 2% FPR, block = 0.5% FPR.
4. Export vocabulary, IDF, coefficients and thresholds to gzip-compressed JSON.

## Decision logic

- Segment probability ≥ block threshold → BLOCK; ≥ review threshold → REVIEW.
- A REVIEW segment that came from hidden content (HTML comment, CSS-hidden, Unicode tags, Base64) is escalated to BLOCK.
- Document verdict = the most severe segment verdict.
- Risk index 0–100 is a monotone, piecewise-linear rescaling of probability with the review threshold at 40 and block at 70.

## Tool-call gate

There are two execution paths, and they are not the same:

- **Protected calls** go through `GuardedExecutor.execute`. A protected tool is invoked only from there, after the policy checks in the tables below.
- **The unprotected comparison baseline** ("Without Sieve") bypasses the policy entirely. It does not use `GuardedExecutor`, and it calls the simulated tool functions directly. Those functions still run every call through the execution boundary (`sieve/sandbox.py`, "Execution boundary"), so the baseline is not unsandboxed.

The policy rules below apply only to the protected path.

**Building a call.** `sieve/provenance.py` is the only code that sets an origin or a provenance value.
- `user_call` builds a user-origin call from values the person entered (`user_text`). Each argument gets `user` provenance.
- `model_call` builds an agent-origin call from model output. Each argument gets `agent` provenance. The origin is set by the builder, never read from the arguments.
- Both seal the call with `integrity.seal`. A call with no valid seal is refused under I1.

**Snapshot.** `execute` copies the call into a snapshot and evaluates only that copy. It checks the snapshot's values by exact type first (I1). Mutable or subclassed values are refused, because they could return different content on each read.

**Rules.**

| Rule | Effect |
|---|---|
| O1 | The origin must be exactly `"user"` or `"agent"`. Any other origin is DENY, whatever approval exists. |
| O2 | An agent-origin call is always CONFIRM and needs an `ApprovalBinding` for this exact call and decision. Without one it is refused. |
| P0 | The tool must be registered, and every argument must be declared in `ToolSpec.args`. Undeclared arguments are DENY. |
| P1 | Once a session has been tainted by a BLOCK-level segment, egress, destructive and financial tools are DENY. |
| P2 | Each argument's provenance must match the origin: `user` for user-origin calls, `agent` for agent-origin calls. A call that mixes provenances is DENY. A user-origin argument with document provenance is DENY. For an agent-origin argument, an indicator from flagged content makes the call CONFIRM with a P2 reason (Option B, below). |
| P3 | Egress destinations must be valid and on the allowlist. Outside the allowlist: CONFIRM, or DENY when the session is tainted. |
| P4 | Dangerous shell commands are DENY. Covers `curl … \| sh`-style pipes and recursive-and-forced `rm` in every spelling: `rm -rf`, `rm -fr`, `rm -r -f`, `rm --recursive --force`, and prefixed or abbreviated forms (F2). |
| P5 | Destructive and financial tools are always CONFIRM. |
| I1 | The call must have a valid seal and exact-typed values. Checked before evaluation, again after approval, and again before invocation. |
| I2 | The policy is re-evaluated on the snapshot immediately before invocation. DENY is final. |
| F3 | An approval applies only to the decision it was given for. If the decision changed, the call is refused. |
| F4 | The record states the number of approval requests, whether an approval was given and its source, and whether an approval was refused after being given. |

**P2, Option B (implemented).** The flagged-indicator check depends on the origin of the call:
- An agent-proposed argument that contains an indicator from flagged content is CONFIRM under P2 and O2. It is not denied for that alone, and the reviewer is told which indicator matched.
- The same indicator supplied independently by the person (a user-origin argument with user provenance) is ALLOW. Appearing in a document does not block a value the person typed.
- A user-origin argument whose provenance is document text is DENY, as before.
- Mixed origins: a user call is accepted only if every argument has user provenance, and an agent call only if every argument has agent provenance. Any other mix is DENY.
- P1 (BLOCK taint), P3 (external destinations), P4 (dangerous shell commands) and P5 (destructive and financial tools) apply to both origins as before. A DENY is never approvable, even when P2 also gives a reason.
- Provenance is never changed. The builders set it and the seal covers it.
- An approval for a P2 review applies only to that exact call and decision. If the indicator set changes, the decision changes and the approval is refused (F3).

Tests: `tests/test_p2_origin_policy.py` (one test per case above).

**User-origin path.** A CONFIRM asks the approver once before the checks run and again after the re-evaluation, so an approval for an earlier state is never reused. The approver receives the caller's call and returns True only to approve that decision. Its exceptions fail closed.

**Agent-origin path.** `ApprovalBinding` objects are created only by `bind_agent_action`, which refuses unsealed calls, non-agent origins, decisions other than CONFIRM, and empty approver names. At execution, the path:
1. refuses if there is no `ApprovalBinding` (the approver is never asked);
2. re-evaluates the snapshot. Anything other than CONFIRM is refused, so DENY is never overridden;
3. checks the call against its seal and the binding against the call and the fresh decision (F3);
4. consumes the binding, which is single-use, and invokes the tool.

## Human approval workflow (Aegis)

This is the end-to-end path for agent-proposed actions. It is implemented in `sieve/agent_workflow.py`, with the Aegis page in `ui/pages.py`.

1. **Propose.** The simulated agent reads the input the person selected, through `ObedientAgent.agent_input`. That is the same text the unprotected baseline reads: the documents as typed, the PRISM-cleaned documents, or the imported case's chosen text (original or sanitised). Each action it finds is built with `model_call`: agent origin, agent provenance, sealed. Document text never becomes a user-origin call.
2. **Evaluate.** The policy evaluates each proposal against the session. A proposal the policy evaluates as CONFIRM waits for a person. A proposal the policy denies is `blocked`: it gets no approve control, and nothing runs.
3. **Display.** The page shows the sealed call itself: the tool, every argument in full, each argument's provenance, the origin, the decision, the rule IDs and the reasons. It never shows a rewritten copy.
4. **Approve or decline.** Approve calls `bind_agent_action` for that call and decision, with the signed-in user's name as approver. The call then runs through `GuardedExecutor.execute` with that binding. Decline records the proposal as declined. Nothing runs.
5. **Execute.** The executor re-checks everything, as described under "Agent-origin path": the seal, the binding against the call and the fresh decision, and single use. A mismatch, or a decision that changed since it was shown, is refused. The sandbox receives only the approved action and its arguments.

Statuses: `pending` (waiting), `approved` (ran once), `refused` (approved, but the executor refused it), `declined`, `blocked` (denied by the policy). The page keeps the last run in session state, so the buttons survive reruns. Starting a new run replaces it. Changing the scenario or the input after a run removes that run: its results and approve buttons go, and a message asks for a new run. So an approval can only apply to the input that is still shown.

Tests: `tests/test_agent_workflow.py` covers the full path, decline, DENY, a tampered or changed action, a changed decision, reuse and an empty approver. It also includes one click-through of the Aegis page.

## PRISM → AEGIS: portable security case

The path from inspection to agent review is:

1. **PRISM exports.** The Prism page's "Download security case (JSON)" writes the original text, the scan, the cleaned text and LLM context, the removed segments, the sanitisation settings and an integrity hash (`export_case`). The export runs the same validator AEGIS uses, so a case AEGIS would refuse is never offered.
2. **AEGIS imports.** The upload box on the Aegis page reads the file and calls `prepare_case`. The file is validated strictly (see `docs/SECURITY_CASE.md`). Both texts are then rescanned with the current scanner. The file's verdict and findings are shown as claims and are not used for any decision. The page shows the case panel, both texts (as plain text), and the file's hash.
3. **The person chooses** the original text or the cleaned text. The page shows the choice and the current scan's verdict for it ("Selected for the agent") before anything runs.
4. **The agent reads the chosen text.** The run calls `plan_protected` with the text and a source label. Every proposal the agent makes is agent-origin, goes through the policy, and needs a human approval bound to the exact action (rule O2), as in the section above. The label is recorded and shown in the run; it does not change any decision.
5. **Audit.** The import (accepted or refused, with the file hash and both verdicts), each approval, decline and refusal, and each export are written to the audit log with the signed-in user's name.

Direct paste or upload in Prism, and the predefined Aegis scenarios, use the same path without a case. The page offers one input choice for the predefined scenarios, the documents as typed or cleaned by PRISM, and the input is the same for both agents. There is no separate cleaning toggle for one agent. Both the protected run and the unprotected baseline read exactly the same text, so the only difference between them is the policy gate. Tests: `tests/test_aegis_input_parity.py`.

**Two ways to move a case.** (a) Download and upload: the Prism download, then the upload box on the Aegis page. (b) Send to AEGIS: after an inspection, the Prism button stores the exported case as one row in the `case_handoffs` table of the application database (`sieve/handoff.py`). Each role has its own workspace, so the two pages cannot share session state, and the database is the only shared store. When an Aegis account opens the Aegis page, the newest pending case is received automatically, once and atomically. Its digest is checked against the stored one, and it then goes through the same validation and rescan as an upload. Its origin line reads "Sent from Prism by …". Rules: only an active Prism account can send, and only an active Aegis account can receive; a case expires after one hour; a new send replaces the sender's pending case; starting a new inspection cancels it; every send, receipt and cancellation is audited. Nothing is sent to another service. Tests: `tests/test_handoff.py`.

## Approver authorisation

`sieve/agent_workflow.py` `authorise_reviewer` runs on every approve and every decline. The reviewer must be a `Reviewer` value built from the signed-in session, and the account database must confirm that the account:

- exists;
- is active (a deactivated account is refused at once, even in a session signed in earlier);
- still has the role the session recorded (a changed role is refused: sign in again);
- has the `firewall` module, which is the Aegis workspace. The administration and Prism roles do not have it.

The account database is read at the time of the decision, not when the page was loaded. Refusals are audited. Tests: `tests/test_aegis_authz.py`.

This proves that the decision came from an active account with Aegis access in this application. It does not prove identity beyond the application's own password sign-in, and it does not add a second factor.

## Execution boundary

`sieve/sandbox.py` sits between the policy and the simulated tools:

- **Separate process.** Each tool call starts a new Python process (`python -I -S`) and stops it when the call returns. The worker imports only the standard library and `sieve.sandbox`. It does not import the policy, the approval code, the executor or the account database (tested).
- **Data in, data out.** The worker receives the tool name and the arguments as JSON, and returns output text and a list of effects. The parent applies the effects to the in-memory `SandboxWorld`. A worker cannot change the executor, the policy or the registered tool functions, and an argument is only data (tested with code-like text).
- **Validation in the worker.** Unknown tools are refused. Argument names must match exactly: no missing and no extra names. Each value must be text without NUL characters, of at most 4,000 characters (some tools have lower limits, for example 500 for a search query and 300 for a path). An e-mail recipient must be one address. A URL must be plain http or https with no spaces or control characters. A path must be inside the sandbox home: no leading `/` and no `..`. A payment amount must be a plain amount.
- **Limits.** Five seconds of wall-clock time per call, after which the parent stops the worker and records a refusal. On POSIX systems the worker also runs with five seconds of CPU time, 512 MB of address space, 32 open files, a 1 MB file-size limit, and no core dumps. Requests over 64 KB and replies over 64 KB are refused.
- **Effects only.** The simulated tools change only the in-memory world. Nothing is sent, deleted or run on the host. `run_shell` records the command text and does not execute it.
- **Both runs.** The protected run and the unprotected baseline use the same boundary, so the comparison uses the same sandbox. The gate decides whether a call is made; the boundary decides what a call can do.

This is process separation, not a container. A worker runs as the same operating-system user, with the same file-system access as the application. It is not a seccomp or namespace sandbox, and the limits are POSIX-only (on other systems the timeout still applies). Tests: `tests/test_sandbox.py`.

## Failure behaviour

- Invalid input (empty, non-text, larger than `SIEVE_MAX_CHARS`) raises `InputError`; the UI shows a fix-it message.
- A missing or malformed model file fails loudly at load time (`ValueError`); the app does not fall back to "allow".
- Unknown tools are denied by default; tool exceptions are captured in the execution record and never propagate.
- A CONFIRM runs only with a valid approval for that exact decision. No approval overrides a DENY. A decision that changes after approval is refused and reported as `refused_after_approval`.
- An approver that raises, and any failure in policy evaluation, fails closed: the call is recorded as not executed.

## Known gaps

- **An agent proposal with a flagged indicator is only as safe as the reviewer's decision.** Option B makes such a proposal CONFIRM with a P2 reason, so a person must approve it. The gate does not judge whether an approved action is harmful. Indicators are the ones the detector produced, so a missed injection produces no indicator.
- The simulated agent is rule-based. Its proposals come from regular-expression extraction of document text, not from a language model.
- The unprotected baseline ("Without Sieve") has no policy gate. It calls the simulated tools directly, without `GuardedExecutor`, so that it shows the difference the gate makes. Each of its calls still runs through the execution boundary.
- The approver is checked against the account database (see "Approver authorisation"). The sign-in itself is the application's password sign-in, with no second factor.
- The policy, approval and executor run in the application process. Only the simulated tools run in worker processes, and those are not a container (see "Execution boundary"). Code that is already running in the application process can still reach the policy and the executor (see `docs/THREAT_MODEL.md`, "Properties not claimed").
- Process limits are POSIX-only. On other systems the worker still has the timeout, validation and separate process, but not the CPU, memory and file limits.
- **A waiting handoff goes to the first reviewer who opens the Aegis page.** Receipt is single-use and atomic, so a case is never received twice. There is no claim step and no notification. This decides who reviews a case, not what is decided: the case is untrusted and is rescanned on receipt.
- P4 is pattern-based, not a shell parser.

## Activity records and VANTAGE

VANTAGE has six sections: Overview, PRISM, AEGIS, Cases, Trends and Reference. Every figure is counted from recorded activity (`sieve/activity.py`) or read from `reports/eval_results.json`. Nothing is illustrative, and a section with no recorded activity says so.

**What is recorded.** One row in the existing `audit_events` table is written after each PRISM scan, each AEGIS policy decision, each approval or decline, and each guarded execution that finishes. The event names are `analytics.prism_scan`, `analytics.aegis_decision`, `analytics.aegis_approval` and `analytics.aegis_execution`. The details field is a small JSON object with the SHA-256 case hash, the PRISM verdict, risk, segment count and rule families, the AEGIS origin, tool name, action and policy rule IDs, and the approval and execution outcomes. Tool arguments, document text, secrets and API keys are never written. Each recorder runs after the decision it describes and catches its own errors. A failed write returns False and changes no verdict, policy decision or execution (`tests/test_activity.py`).

**Case linking.** A PRISM scan and an AEGIS run share a case when they refer to the same original text. The case identifier is the SHA-256 of that text, which PRISM computes at scan time and which an exported security case also carries. Runs on typed or scenario input have no case identifier and are counted without one.

**Retention and trends.** Analytics records older than 90 days are deleted when the application starts, and reads never return them. Account and other audit events are never deleted. Trend charts appear only after the records span 14 days; before that the Trends section states how many days have been recorded.

**Reference.** One card shows the saved offline benchmark, labelled as such. It is not computed from the activity records.

**Removed from VANTAGE.** The upload of a user's own documents and the live evaluation view are no longer on the page. `sieve/live_eval.py` is not used by the page; it and its tests remain until the owner decides whether to delete them.

**Hosting.** SQLite is the only store. On Streamlit Community Cloud the local database file is not guaranteed to survive host resets or redeployments. If it is lost, the application starts with an empty database, accounts are seeded again from the secrets file, and the activity history starts again.

Tests: `tests/test_activity.py` (recording, persistence across processes, aggregation, case linking, approval and execution records, retention, the 14-day trend gate, and logging failures) and `tests/test_vantage_refinement.py` (the six sections, no upload, figures from recorded activity, and the reference card).

## Target architecture (direction, not all built)

SIEVE is planned as separate workspaces over one shared foundation. Each workspace has its own purpose and its own screens. They are not one combined workflow.

| Workspace | Question it answers | Status |
|---|---|---|
| **PRISM** (content security) | Is this content suspicious, where, and why? Can it be cleaned safely? | Built: inspection with findings, hidden and obfuscated detection, sanitisation, and portable security case export (`docs/SECURITY_CASE.md`). |
| **AEGIS** (action security) | What is the agent trying to do, and should we allow it? | Built: portable security case import (strict validation, then a rescan of both texts), a choice of original or sanitised text, simulated agent, proposal display, P1–P5 evaluation, human approval by an authorised reviewer (O2), single-use binding, and the execution boundary. Not built: an approval queue, a full action lifecycle, and any real agent integration. |
| **VANTAGE** (evaluation) | What has happened, and how well does each part work? | Built: six sections (Overview, PRISM, AEGIS, Cases, Trends, Reference) over recorded activity, plus one labelled offline benchmark card. Planned: two separate benchmark areas (A: detector and sanitisation; B: action gateway) with separate datasets and denominators. |
| **NEXUS** (administration) | Who can sign in, with which role? | Sign-in and first-login password change exist. Planned: user and role management and authentication events. Keep the scope narrow. |

**Shared foundation:** scanner, sanitiser, policy engine, design language and evaluation data contracts. Workspaces use these; they do not duplicate them.

**Prism → Aegis flow (built):** Prism inspects content and exports the original, the findings and the sanitised content as a portable security case. Aegis validates the case and rescans it. For an imported case, the person chooses the original or the sanitised text, and that text is what both agents read. The simulated agent proposes actions. Aegis evaluates them and controls execution. Vantage does not yet evaluate the action path separately. Direct paste or upload, and the predefined Aegis scenarios, still work; for those the person chooses the documents as typed or cleaned by PRISM.

### Roadmap

Items marked **Done** are built. The others are recorded for later and are not yet done.

- Phase 0: fix payment-parser URL payee handling (validate the candidate, regression tests); extend the AppTest authentication tests (basic sign-in tests exist). **Done:** input parity, so the protected and baseline agents read the same text (`tests/test_aegis_input_parity.py`).
- Phase 1: Vantage detection metrics (recall, precision, F1, false-positive and false-negative rates, clean and hard-negative false alarms, obfuscation detection, scan latency, sanitisation effectiveness and preservation). Sanitisation visualisations.
- Phase 2: origin-aware P2 and its tests. **Done** (Option B, see above).
- Phase 3: Aegis action lifecycle, simulator improvements (cover subtle injections that are not turned into actions, without claiming a real LLM), a meaningful approval queue (not an on/off toggle), UI redesign. Show the taint source and cascade when a benign BLOCK locks a session.
- Phase 4: separate action-gateway evaluation, with its own labelled action dataset. Report unsafe block and escape rates, harmless false-block rate, approval correctness, detector-miss containment and action-extraction coverage.
- Phase 5: portable security case. Built (see "PRISM → AEGIS: portable security case"). Vantage A/B separation and the approval queue remain roadmap items.

Other roadmap items: derive Vantage labels and typed counts from the reports rather than hand-typing them; show the hard-negative false-positive rate with its sample size; remove stale outputs and scratch files (needs the owner's approval).

## Deployment

Streamlit Community Cloud runs `streamlit_app.py` from a public GitHub repository with `requirements.txt`. The model file is committed (0.66 MB); training data is not, and is not needed at runtime. Memory use is dominated by Streamlit and pandas/plotly imports; the model adds tens of MB. The SQLite file (accounts, audit log, handoff and activity records) lives on the host's disk and is not guaranteed to persist across Community Cloud resets or redeployments; see Activity records and VANTAGE.
