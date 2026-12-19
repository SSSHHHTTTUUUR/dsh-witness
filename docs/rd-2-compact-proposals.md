# R&D track 2: compact proposals and prioritization

This note is intentionally compact: each proposal states the mechanism,
interface/data flow, guardrails, expected gain and cost. None is a default
behavior change; all are candidates for the P2/P3 experimental path.

## Priority summary

| Priority | Proposal | Why now | Effort | Main risk |
| --- | --- | --- | --- | --- |
| 1 | Two-stage review (request local facts → gather → compact second request) | Directly reduces judge tokens and false `missing` on tasks with unobserved local facts; complements addressable evidence and verdict cache. | M | Extra round trip / prompt complexity |
| 2 | Research claim verification (claim → source/span/date) | Replaces whole-answer judging with narrow, auditable checks; matches fixed-source research tasks. | M | Claim decomposition errors |
| 3 | GUI completion check (state/file diff, save/reopen, computable invariants) | Deterministic artifact checks are cheaper and more reliable than multimodal judging; reserve vision for genuinely visual checks. | M/L | Fixture/environment flakiness |
| 4 | Passive `course_check` telemetry in `jev-progress.mjs` | Cheap baseline signal for stalls/deviation without adding judge calls; needed to tune triggers. | S | Privacy and metric misuse |

Ordering rationale: proposals 1–2 improve the existing extraction/judgment
loop (high leverage, mostly prompt/evidence plumbing). Proposal 3 needs a
repeatable GUI artifact harness but removes the most expensive/ambiguous
judge calls. Proposal 4 is a low-cost measurement layer that should run
alongside, not replace, semantic checks.

## 1. Two-stage review

**Mechanism.** Stage 1 does not ask for a verdict. It sends the goal, current
plan/requirements, and a list of already-observed local facts, and asks only:
*which missing local facts, if collected, would determine each unresolved
item?* The bridge collects only allowlisted local facts (workspace file reads,
paths/stat/checksum, existing check output by revision, CI status) and then
sends a compact second request containing those facts as addressable evidence.
If no missing facts are requested or they cannot be gathered (remote/secret/
unavailable), the verdict is `unverified` with an explicit limitation.

**Contract sketch.**

```json
// stage 1 response
{"missing_facts":[{"item_index":0,"kind":"local_file","path":"src/lib.rs","reason":"..."}]}
// stage 2 request
{"kind":"acceptance","requirements":[...],"evidence":[{"requirement_id":"r1",
 "source":"src/lib.rs","revision":"sha256:...","scope":"local_file","text":"..."}]}
```

**Guardrails.** At most one stage-1/stage-2 round per trigger; paths must stay
inside the workspace; secrets are redacted and never read; byte limits from
`selectAddressableEvidence` apply; cache key includes evidence revision and
facts; no fact gathering means no second call.

**Expected gain.** Fewer `missing` verdicts where the fact exists locally but
was not in the worker's context; lower judge prompt size because observations
are clipped and pre-ranked. Measure judge input tokens per accepted decision,
`missing` rate, and false-completion rate on P3 tasks.

## 2. Research claim verification (ALCE-style)

**Mechanism.** Split a research answer into atomic claims (the owning model or
a cheap extractor). For each claim, retrieve candidate spans from the fixed
source pack, then perform a narrow check: `supported | contradicted |
not_enough_information`, requiring `source_id`, `span`, and source `date`.
Claims that require temporal qualification return the relevant date; stale
sources are marked `stale` rather than contradicted. No whole-answer LLM
score is used as the primary signal.

**Guardrails.** Only fixed sources supplied with the task/manifest (no open
web calls by the judge); span offsets/hash validated locally; claims with no
support stay `unverified`, never inferred; cache by
`(sha256(source.text), normalized_claim)`.

**Expected gain.** Auditable citations, lower cost than full-answer review,
and direct alignment with the blind-scored research tasks in
`research/eval_tasks.json`. Measure claim precision/recall against the oracle
key points and citation accuracy.

## 3. GUI completion check

**Mechanism.** First check machine-readable state and artifacts: initial vs.
final state diff, saved file existence/content, save-and-reopen equality, and
computable invariants (e.g., calculator display `12`, form validation errors
empty, table sort order, exported artifact checksum). Only if invariants
cannot express the criterion (layout/visibility/visual label) request a
focused screenshot and use a multimodal check on that crop, never on the whole
screen.

**Guardrails.** Reproducible initial state per task; checks are deterministic
assertions declared before execution; stale check results are invalidated by
a later GUI action/write; save/reopen is required before `verified`; visual
check is `unavailable` if capture fails and ends with an explicit limitation.

**Expected gain.** Cheap verified outcomes for most GUI tasks; vision only
for the subset that needs it. The P3 GUI manifest already separates
deterministic `artifact_checks` from `requires_visual_check` (gui-09/10 are
the current visual candidates).

## 4. Passive `course_check` telemetry in `jev-progress.mjs`

**Mechanism.** Emit local, bounded telemetry records from the existing
progress detector without calling the judge: turn/step counts, repeated
identical tool calls, time since mutation, check outcomes, truncation and
compaction markers, and the local `course_check` decision (aligned/advise/
uncertain) if a passive check is enabled. Records are aggregated locally and
redacted like diagnostic traces.

**Guardrails.** Off by default in production configs until measured; no raw
files/paths/prompts; no external transmission of user journals; bounded ring
buffer; telemetry must not become a hidden judge-call path.

**Expected gain.** A low-cost baseline for tuning stall/deviation triggers
and comparing against semantic checks; measure precision of passive signals
against actual failures and false interventions.

## What not to build now

- Do not add a fifth automatic loop or per-tool LLM judging.
- Do not make multimodal judging the default for all GUI tasks.
- Do not send raw research/agent transcripts to external services for
  scoring; use fixed local fixtures and blind scoring templates.
