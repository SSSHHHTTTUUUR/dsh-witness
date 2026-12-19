# Local DSH and Jev observations

Snapshot taken on 2026-12-04 at approximately 05:02 UTC. The corpus belongs to one installation, covers several projects and providers, includes active sessions, and spans multiple proxy versions. The initial Git revision was `3757bb76dce708f8e819b427b4224afd032e7c18`. Counts describe the files on disk at sampling time. A DSH completion marks a lifecycle event; it carries no independent score for the engineering task.

## Method

Run this locally with Python 3 and the zstd CLI. The latter decodes every appended frame of each journal. A decoder which stops at the first frame sees only session headers. Only aggregates go to stdout.

```sh
python3 research/summarize.py ~/.dsh/sessions ~/.local/state/jev-proxy/verdicts.jsonl
```

The implementation joins tool results to calls by call ID inside a journal, resets comparisons on a user message or new turn, and groups verdicts by their recorded checkpoint. It does not join logs by timestamps. None of the 10,162 verdict rows had a `session_id` or `agent_id` field. The recorded model and effort are repeated across checkpoints.

## What was observed

| Signal | Measurement | Design implication |
| --- | --- | --- |
| Session coverage | 226 journals, 122 with tool calls, 3 with delegation depth above zero. 159 completed turns, 29 aborts, 51 error endings. | Correlate by session and child identity. Separate infrastructure failures, user aborts, and completed-but-incorrect solutions in evaluation. |
| Verification after edits | Of the 159 completed turns, 56 had a successful edit/write/patch result since the latest user message or turn start. 26 of these 56 had a successful bash result matching a check command after the last edit. | Collect scoped evidence when completion matters. The 30 remaining turns need inspection against their own acceptance criteria. |
| Repetition | 14,516 tool calls, 14,657 results, 338 marked errors. Ten adjacent same-name calls in one user-message segment had equal decoded arguments. In 433 adjacent read/read or grep/grep pairs the path matched and arguments differed. | Compare the range, query, result, and intervening work before intervening. A path-only rule would also match incremental exploration. Multiple results can reference one call. |
| Course checks | 196 of 207 course-check verdicts were aligned, 11 triggered steering. | Evaluate scheduling by changed progress or failures. Whether any single aligned check was useful cannot be inferred. |
| Approval churn | Requirements received 98 rejects and 37 approvals, plans received 61 rejects and 29 approvals. | Preserve blocker/fix information and bound resubmissions. The logs do not establish which refusals were justified. |
| Stop calibration | In 1,406 tool-boundary rows a raw stop became an effective continue. | Keep judge classification and intervention policy distinct. Compare against independent task-level labels before tightening enforcement. |
| Context and cost | 42 completed compactions across 19 journals. Of 12,368 assistant messages, 11,243 included cache-read telemetry. These entries reported 1,133,152,515 cache-read tokens in aggregate. The replay slice below includes three steps reading more than 153k cached tokens each. | Keep stable prefixes and measure cache reads per provider. The observations establish compaction frequency and cache reuse. Quality loss across a compaction requires a task-state oracle. |
| Effort | 8,044 verdict rows reported `max` effort. | Experiment with lower effort on bounded tasks and stronger reasoning after repeated failures. Verdict rows cannot measure reasoning time or savings. |

The completion check search recognizes a limited set of Cargo, npm, Go, Pytest, and Nix command strings. A shell command can mention a test without running it, and `isError=false` is weaker evidence than a trusted exit status and assertion. Tests run via custom scripts, visual inspection, asynchronous jobs, and user acceptance can escape this count. Input-, cache-, and total-token field conventions vary across providers. Summing all of them would double-count on some routes.

## Minimized replay

The [replay fixture](../eval/fixtures/session.jsonl) is a projection of DSH v4 events 803–819, turn 2, from a compressed journal with SHA-256 `1230dfaad3c29acce17f253036a982e29a837358d983ed07839ff66a7deab3c7` at extraction time. This turn was chosen to exercise a specific boundary: a successful read, successful edit, and completed turn with no subsequent tool call. It is a selected regression case. Task correctness and whether verification was required are unknown.

The fixture keeps ordered lifecycle, assistant usage, call and result events. It removes user/assistant text, job output, paths, wall times, IDs and inbox events. String arguments and call IDs are replaced with opaque consistent aliases. The edit and read targeted different original path strings. Original step and event numbers make omissions visible.

## Deployment context

The local TOML sets enforce mode, a repeat threshold of three, the Flash worker pin, and warn-only model pinning. Workflow mode and per-turn judging are omitted; their values depend on the running binary's defaults. The installed DSH binary resolves to 0.2.2-rc.1. The shell's DSH launcher attempts to synchronize personal profiles even on a version check, so a live evaluation should use an isolated launcher and profile. Neither provider key is exported to the analysis shell. No private transcript was sent to a model for scoring. Outcome labels, billed judge usage and per-task timing are missing from the historical comparison.

## Headless orchestration follow-up, 2026-12-16

Seven runs across six sessions covered a Linux build migration and two follow-up fixes. One session resumed for Linux review changes. The runs used DeepSeek V4.1 Flash at high effort, Jev proxy and bridge 0.2.1, enforcement enabled and advisory workflow. This is a single project sample with human-directed task selection and separate integration checks.

Each row represents one NDJSON invocation. Match the opening session ID to the verdict journal's `session_id` and order acceptance checkpoints within each session. Count tool results by event, including errors. The last two columns come from the worker's final text and the proxy's acceptance checkpoint respectively.

| Assignment | Steps | Tool results | Truncated | Worker report | Jev acceptance |
| --- | ---: | ---: | ---: | --- | --- |
| Agent instructions | 24 | 55 | 12 | complete | failed |
| Linux CI | 22 | 57 | 5 | complete | unverified |
| Linux CI review follow-up | 6 | 14 | 2 | complete | unverified |
| Cross builds | 21 | 46 | 6 | complete | failed |
| Documentation | 39 | 119 | 20 | complete | unverified |
| Windows media runtime | 20 | 27 | 1 | partial | failed |
| Consent race | 31 | 38 | 10 | complete | unverified |

All seven invocations emitted a completed final event. All 163 step endings reported usage, totaling 784,099 input, 14,525,952 cache-read and 302,933 output tokens. These counters describe worker traffic. Billing and judge usage were outside the measurement.

The 460 matching proxy records include 355 pre-execution allows and one local environment-print denial. Two of 356 tool results had error status, both in the runtime task. Four results there contained a read-only filesystem diagnostic. The brief requested delivery in the worktree's parent. The worker saved a verified copy inside the worktree and reported partial completion. Supply a writable artifact path up front and check the returned location and digest before collection.

Triage marked all seven runs ready. Plan review verified two and left five unverified. Four acceptance checks recorded zero observations, including all three failures. Inspect the check scope and the available evidence before attributing these outcomes to implementation defects. Some briefs explicitly assigned compilation to the orchestrator.

The orchestrator fixed a separate runtime download rejection and moved deferred vote handling behind expiry checks. The integrated workspace recorded 2,060 passed, 0 failed and 18 ignored. Both previously intermittent consent cases passed 100 repetitions each. The Windows package verifier rejected the uncommitted source tree. These results cover the integrated candidate. They cannot establish a false-positive rate for individual worker verdicts.
