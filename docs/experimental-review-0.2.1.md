# Experimental review and addressable evidence (0.2.1 worktree)

Experimental review is opt-in and disabled by default. Local policy,
persistence, manual `jev_*` tools and the `staged` workflow remain available.

The launcher changes **both headless and TUI profiles**, independently of
review mode. Automatic compaction uses `thresholdRatio=0.25`,
`retainTokens=36000` and `maxTokens=16384`. The tool result pruner stays
mounted with `thresholdChars=1000000000`, `headChars=4096` and
`tailChars=1024`. This lets ordinary context pressure trigger summarization
without a shallow reset from pruning alone. The evaluation manifest uses
the same settings across all five arms.

## Observability

- Verdict log rows include `diagnostic_id`, `proxy_version`,
  `proxy_revision` (runtime env `JEV_PROXY_REVISION`, otherwise git HEAD with
  `-dirty`, or `unknown` when no git metadata is available), `workflow_mode`,
  metadata (`bridge_version`, `bridge_revision`, `model`, `reasoning_effort`,
  `compaction`, `profile`).
- `/jev/config` and `/jev/diagnose` accept/echo `diagnostic_id`/metadata.
- Lifecycle traces (hook `diagnostic-trace`) cover `trigger`, `request`,
  `verdict`, `precheck`, `notice_set`, `notice_overwritten`,
  `notice_delivered`, `notice_cancelled`, `next_step`, `compaction_restore`,
  `obligations_restored`, `continuation_requested`, `completion_*`.
- Diagnostic statuses are the six semantic values `verified`, `failed`,
  `unverified`, `not_applicable`, `unavailable`, `stale`.
- `research/summarize.py` distinguishes turn-end states (`completed`,
  `aborted` reasons, `blocked`, `error`, `max-tokens`, `interrupted`,
  `forked`), normalizes `course-check`/`course_check`, full verdict outcomes,
  and `diagnostic-trace` lifecycle events (`diagnostic_traces` and
  `diagnostic_trace/<event>` counters).

### Evidence funnel

With diagnostic tracing enabled, each acceptance emits an `evidence_funnel`
event, including local and cached verdicts. Its JSON detail contains integers
only. The diagnostic ID joins it to the request.

- `tool_results` counts non-Jev result events, including pre-dispatch aborts.
  `eligible` counts dispatched observations and `recorded` counts insertions.
  `dropped_aborted` counts pre-dispatch aborts. `dropped_non_proof` covers
  other results that never entered the evidence store.
- `current` counts active entries at request time after deduplication,
  replacement and invalidation. `selected` is the acceptance payload size.
  `cited` counts distinct selected IDs referenced by verdict items.
- `invalidated_stale` counts invalidations. `evicted_budget` includes storage
  evictions and current entries excluded by the selection budget.
- `research/summarize.py` sums the latest snapshot per diagnostic task under
  `evidence_funnel/`. A restored process starts a fresh evidence window.
  `acceptance_funnel/` sums current, selected and cited over all attempts.

## Evidence and structured requirements

- `bridge/home/tea/config/dsh/jev-evidence.mjs`:
  - hard bounds for selection (≤24 evidence items, ≤12 per context/course,
    ≤24 acceptance items, 24 KB total) with prioritized retention: unique
    requirement coverage → recency → informativeness; successful anchors are
    preferred over matching failures so errors cannot evict confirmations.
  - P1 requirement kinds: `required`, `alternative` (OR), `sequence`,
    `conditional` (`not_applicable`), `prohibition`, `verifiable_outcome`.
  - addressable evidence fields: `requirement_id`, `source`, `scope`
    (`local_file`/`local_read`/`remote_api`/`git_ci`/`gui` etc.), `timestamp`,
    `revision`, `fingerprint`, `artifact`, `status`, `discarded_reason`.
  - targeted invalidation: read-only and read-only Python observations do not
    reset remote API/catalog evidence; docs edits do not stale unrelated code
    checks; code edits stale related checks/builds; GUI actions stale prior
    GUI checks.
  - verdict cache keyed by goal + requirements + evidence revisions; local
    precheck resolves empty evidence, explicit violations and fully bound
    typed proof. Lexical overlap only ranks candidates. Ambiguous results
    go to the judge. An observed action cannot certify a prohibition.
    Explicit review and fact-check items have their own targets and rubrics.
  - `compactObligations`/`planSignature`/`planChangedSignificantly` avoid
    re-reviewing the unchanged extractor plan and status-only todo flips.
  - conditional requirements are `not_applicable` only when an observation
    establishes that the condition did not occur; with no evidence they stay
    `unverified`. `not_applicable`/`unavailable` evidence is never proof of a
    verifiable outcome; sequence steps with only pending observations stay
    `unverified`.
  - read-only Python classification accepts only a single simple Python
    invocation (`-c` or heredoc): shell chains/pipes/redirects and filesystem
    mutators (`touch`, `truncate`, `os.open`, etc.) are treated as mutations
    in both Rust and Node, with shared fixtures.
- Rust `src/diagnostics.rs` accepts `requirement_specs` and
  `experimental_review`, emits kind-specific rubrics and output
  `requirement_id`/`kind`, maps `stale` evidence, and in experimental triage
  runs classification and extraction with `tokio::join!` so a classification
  failure marks the triage `unclassified` while extraction still returns.

## Experimental review flow

Enable with `experimental_review=true` and `workflow_mode="advisory"`, or
`workflow_mode="experimental-review"` (accepted by the Rust config and
normalized to advisory plus the flag); inconsistent `experimental_review=true`
with `off`/`staged` is rejected. `/jev/config` reports effective
`workflow_mode: "experimental-review"`. The bridge:
- never reviews the extractor-synthesized plan when a real plan exists;
- re-reviews a substantially changed real plan, not every status tick;
- restores compact obligations (constraints + open required/sequence) after
  compaction;
- verifies locally first, calls Jev for residual uncertainty, caches
  unchanged verdicts, and records `stale`/`unavailable`/limitations;
- on a fixable defect at turn-stopping steers at most one bounded continuation
  (`continuations < 1`), rechecks affected items, then finishes with an
  explicit limitation; unavailable/timeout settles without steering.
- See `docs/adr-001-pre-finalization-review.md` for DSH hook facts, bounded
  continuation and compatibility risks.

## Shared classifiers

`tests/command-fixtures.json` (`jev-command-fixtures/1`) is consumed by both
`tests/command_fixtures.rs` and `bridge/tests/command-fixtures.test.mjs`. It
covers mutations (`cargo update`, `python -m black`, `python -m ruff check
--fix`), non-test flags (`go test -list`, `make -n`), read-only Python
(`-c`, heredocs), read-only prefixes (`git status && cargo test`), safe output
redirection (`2>&1`, `/tmp`/`.log`) and source-target redirects rejected as
verification (`cargo test > src/main.rs`).
