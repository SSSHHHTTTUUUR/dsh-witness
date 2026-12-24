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

## Headless orchestration follow-up, 2026-12-20

One read-only probe and eight implementation runs across four sessions exercised a multi-crate Rust desktop app. The work covered bounded binary import, normalization, settings and state transitions. DeepSeek V4.1 Flash ran at high effort with dsh 0.3.0-rc.2, Node 24.22.3 and advisory workflow with experimental review off. Proxy and bridge reported 0.2.2 with matching dirty revisions. The isolated home linked to the shared profiles directory. The TUI launcher and profile both reported 0.21.3. All nine processes exited successfully with completed turns and empty stderr. No launcher or native binding failure appeared. This sample covers headless execution on one installation.

The session join and checkpoint order matched all 462 raw tool results, including one error and 55 truncated results. All 354 step endings reported usage. The sums were 1,124,379 input, 47,695,872 cache-read and 511,020 output tokens. Process durations ranged from 14 to 1,616 seconds and summed to 3,514 seconds across overlapping runs.

| Work including follow-ups | Runs | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Stale |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Probe | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| State transitions | 2 | 68 | 54 | 45 | 4 | 4 | 2 | 23 | 41 |
| Import | 2 | 199 | 187 | 166 | 1 | 1 | 0 | 33 | 165 |
| Settings | 4 | 194 | 162 | 152 | 11 | 11 | 5 | 42 | 141 |
| Total | 9 | 462 | 404 | 363 | 16 | 16 | 7 | 99 | 347 |

Aborted drops and budget evictions were zero. Non-proof includes results outside eligibility. Two initial runs ended with zero current evidence despite successful formatting and whitespace checks chained after a formatter write. Advisory invalidation clears all prior evidence on a write. The Cargo verifier recognizes tests, checks and Clippy but omits formatting. A replay should compare separate read-only checks with mixed chains and retain a reason per result before attributing individual drops.

All 462 pre-execution decisions allowed execution. Triage marked nine ready. Plan review verified five and left four unverified. No course checks or review retries appeared. All nine acceptances were unverified, with zero verified or failed. Recorded judge times summed to 43.689 seconds across checkpoints. Compilation and behavioral checks belonged to the integrator. Integration exposed an ownership error, and independent review found a missed state after a transition. The worker corrected both. The verdicts flagged limited evidence without locating either defect. Separate worker obligations from integration gates in future evaluations.

Three compactions reported prompt/output token pairs of 59,272/1,096, 66,436/2,148 and 65,947/704. All three anchors arrived at 2,192, 1,938 and 1,588 bytes respectively. No prune-only event appeared. Russian reports, unpiped checks and Git boundaries held after compaction. A separate uncompacted run used a semicolon chain around a failed formatting check before repeating the check cleanly. Preserve the verifier exit code independently of subsequent log inspection.

## Experimental review in headless orchestration, 2026-12-20

A multi-crate Rust desktop app provided a live sample spanning markup transformations, profile settings, editor controls, localization and layout. The headless preflight passed. The configured workflow was advisory with experimental review enabled, and the matched verdict rows reported effective `experimental-review` mode. Dsh was 0.3.0-rc.2, the TUI launcher and profile were 0.21.3, and Node was 24.22.3.

| Assignment | Exit | Complete final | Raw tool results | Acceptance |
| --- | ---: | --- | ---: | --- |
| Read-only toolchain probe | 0 | Yes | 2 | Two unverified |
| Initial markup transformation | 1 | No | 35 | No checkpoint |
| Initial profile settings | 1 | No | 87 | No checkpoint |

Both initial writer processes encountered temporary-filesystem quota failures. Each NDJSON stream ended with one malformed row. The profile settings run also reported a subprocess spawn failure. The first run left a regression test and scaffold. The second left a settings candidate that the integrator compiled and tested after adding preview action routing. These two passing integration tests belong to the integrator.

| Probe checkpoint | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Aborted | Masked exit | Before write | Additional | Stale | Budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | 1 | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| After continuation | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |

The counters are cumulative within the probe. Both local acceptance checks stopped before the judge. The single continuation repeated the exact successful read-only version check and reached the same evidence classification. This is evidence of unnecessary retry for a version-only task. Probe traffic was 30,267 input, 31,616 cache-read and 693 output tokens. The probe gives no denominator for measuring stale evidence loss in write tasks. The three initial triage judge calls took 7.917 seconds in total.

Two disk-backed writer runs recovered the implementation. Both exited 0 with completed final events and empty stderr. The markup run took 2,547.237 seconds and produced 103 tool results. The interface run took 3,612.845 seconds and produced 408 tool results. Both ran post-edit formatting and whitespace checks and focused tests. The interface run also completed lint and dictionary checks. Its acceptance funnel and verdict were absent from the matched journal despite two successful compactions and a normal completion.

| Markup checkpoint | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Aborted | Masked exit | Before write | Additional | Stale | Budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | 98 | 88 | 66 | 6 | 6 | 2 | 38 | 0 | 0 | 0 | 6 | 57 | 0 |
| After continuation | 103 | 94 | 72 | 4 | 4 | 1 | 38 | 0 | 0 | 0 | 7 | 65 | 0 |

The final markup snapshot recorded 65 stale invalidations out of 72 recorded observations, compared with 347 of 363 in the earlier advisory sample. The observed proportions were 90.3% and 95.6%. Workload and sample sizes differ. This comparison cannot isolate the effect of targeted invalidation. The worker's successful mixed formatter-write, format-verifier, whitespace-verifier and test chain is visible in the raw events. The aggregate funnel retains current observations, with insufficient command-level attribution to identify which clauses survived. The judge failed both markup acceptances, including after a rerun of checks and a focused diff inspection. The run did demonstrate a red-to-green regression test in its raw events. The continuation did not establish a new functional regression.

Across the five sessions there were 635 pre-execution allows and two local environment-print denials. Five triage judge calls and two markup acceptance judge calls took 18.107 seconds in total. Acceptance across the sample was zero verified, two locally unverified and two judge-failed, with two single continuations and no plan or course checkpoint observed. Completed steps across the five invocations reported 1,705,833 input, 55,003,520 cache-read and 417,125 output tokens, a cache-read/input ratio of 32.24.

The interface run had four truncated compaction summaries and two successful summaries. The separate compaction usage events reported prompt/output pairs of 64,729/165 and 81,085/99 with delivered anchors of 1,987 and 2,213 bytes. The successful summary calls reported 214,464/7,268 and 195,985/10,717. There were no prune-only events. The final report remained Russian, and the assigned post-compaction check chains preserved exit status. No Git writes or external posts by workers appeared. Add an end-of-turn acceptance emission invariant across compaction, and emit the recognized verifier and drop reason per shell segment so mixed-chain retention can be compared directly.

The acceptance funnel summed 10 current, 10 selected and 3 cited observations across four checkpoint snapshots. This includes repeated measurements of the same session state. The final snapshots for the two reporting sessions aggregate to 105 results, 96 eligible, 72 recorded, 4 current, 4 selected, 1 cited, 40 non-proof, 7 additional and 65 stale. Aborted, masked-exit, before-write and budget counts were zero. The other three sessions accounted for 530 raw tool results without an evidence funnel.

A focused bridge replay passed for a mixed check chain. The replay verifies that reminders resolve after the checked suffix and that only that suffix is cited. Per-command attribution in the live worker remains unavailable.

The first integrated candidate passed 1,431 application tests and three localization tests. Independent review identified a rendering error when a selected code sample contained fence markers. Visual inspection exposed missing glyphs in the toolbar. Neither issue appeared in a Jev acceptance explanation. These checks and findings belong to the orchestrator and independent reviewer.

The correction assignment started with 47 tool results, then exited 143 without a final event or stderr diagnostic. A resume of the same session exited 0 after about 1,049 seconds, with a completed final, 45 tool results and empty stderr. The signal's cause was unavailable. The worker reproduced the fence failure, then passed 59 markup and 42 interaction tests as well as formatting and whitespace checks. It also bounded edit history and replaced missing glyphs with drawn arrows. Final revision checks remained integrator-owned.

| Correction checkpoint | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Aborted | Masked exit | Before write | Additional | Stale | Budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial stop | 36 | 27 | 2 | 0 | 0 | 0 | 34 | 0 | 1 | 0 | 1 | 2 | 0 |
| Explicit acceptance and final stop, same counts | 43 | 35 | 2 | 0 | 0 | 0 | 42 | 0 | 1 | 0 | 2 | 2 | 0 |
| Latest snapshot per reporting session | 148 | 131 | 74 | 4 | 4 | 1 | 82 | 0 | 1 | 0 | 9 | 67 | 0 |

All three correction acceptance checkpoints and one explicit review were unverified in the local precheck. At both stops, successful verifiers preceded scratch cleanup, which the bridge classified as a mutation. The worker's continuation rebuilt the scratch environment, repeated green checks and cleaned up again. No additional product defect surfaced. A setup command used a masked shell chain, consistent with the new masked-exit tally, while the actual verifiers ran as plain commands or a successful conjunction. An isolated replay of the installed bridge recognized the standalone checks, including environment-prefixed commands, and recognized the checked suffix for reminder purposes. The live aggregate does not establish which individual proof was dropped. Keep scratch cleanup outside acceptance invalidation when it cannot affect the inputs or result of a verifier, and stop recommending a repeat when the only missing evidence is due to such cleanup.

Across all seven invocations in six sessions there were 727 raw tool results, 726 pre-execution allows and three local env-print denials. Seven triage calls and two acceptance judge calls took 28.011 seconds total. No plan or course checkpoint appeared. Acceptance returned zero verified, five unverified and two failed. One additional, explicitly requested review was locally unverified. All three continuations repeated checks without identifying a functional gap. Worker steps reported 2,073,019 input, 62,663,767 cache-read and 472,823 output tokens, with a cache-read/input ratio of 30.23. The resumed assignment recorded no additional compaction.

A second correction addressed focus after leaving a read-only pane, history crossing edits to the same draft from a different input, and a mismatch between an entry tooltip and the default mode. Integrated lint also found redundant test-only borrows. The first invocation returned 143 after about 589 seconds and 45 tool results. The driver reported a closed journal handle. The resume returned 0 after about 666 seconds and 16 results, with empty stderr, green formatting and whitespace checks, 46 interaction tests and three localization tests.

| Second correction checkpoint | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Aborted | Masked exit | Before write | Additional | Stale | Budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial stop | 11 | 10 | 1 | 0 | 0 | 0 | 11 | 0 | 0 | 0 | 1 | 1 | 0 |
| After continuation | 16 | 15 | 1 | 0 | 0 | 0 | 17 | 0 | 0 | 0 | 2 | 1 | 0 |
| Final snapshot per task with a funnel | 164 | 146 | 75 | 4 | 4 | 1 | 99 | 0 | 1 | 0 | 11 | 68 | 0 |

The second correction also had two locally unverified acceptance checkpoints. Its single continuation reran checks without surfacing a new defect. Unlike the prior correction, its successful checks were not followed by scratch cleanup, so cleanup alone cannot explain this outcome. The compaction usage event was 62,869 prompt and 91 output tokens, with a 1,703-byte anchor. The summary call separately reported 206,433 prompt and 5,579 output tokens. No prune-only event appeared. Post-compaction output remained Russian, and the assigned checks and worker Git boundaries held.

Final experiment totals span nine invocations in six sessions. There were 788 raw tool results, 787 pre-execution allows and three local env-print denials. Nine triage and two acceptance judge calls took 37.155 seconds. Plan and course checkpoints remained absent. Seven acceptance checkpoints were unverified and two failed, with zero verified. There were eight local prechecks including the explicit review call, and four single continuations. Worker steps reported 2,404,557 input, 69,253,978 cache-read and 520,984 output tokens, a cache-read/input ratio of 28.80. Final task snapshots include 68 stale invalidations over 75 recorded observations. Integration and independent review found concrete product issues where the judge reported coverage or evidence gaps. Replay the zero-current-evidence path across both fresh and resumed sessions, including silent successful verifiers, and regress acceptance emission after compaction.

The final integrated checks passed with 1,443 application tests, ten ignored, and three localization tests. The visual smoke matrix rendered 196 screenshots. Six additional editor screenshots covered three densities, and interactive preview switching was inspected in a virtual display. Independent review recorded a nonblocking ambiguity involving legacy mixed-width code fences and confirmed the product fixes. These are integrator and reviewer outcomes, separate from the worker acceptance totals.

## Experimental review with parallel cold builds, 2026-12-20

Seven isolated headless invocations in four sessions covered a read-only toolchain probe, a range-aware markup parser, editor modes, localization, interactive editing and corrections in a multi-crate Rust desktop app. Matching clean proxy and bridge builds ran with advisory configuration and experimental review enabled. Telemetry reported experimental-review. Versions were dsh 0.3.0-rc.2, TUI 0.21.3 and Node v24.22.3. All exits were zero with completed finals and empty stderr. Elapsed seconds in dispatch order were 13, 1,334, 2,886, 661, 2,740, 785 and 1,780. Parallel cold builds used disk-backed scratch. No quota or closed-log error appeared and no run directory remained. Signal cleanup was untested.

| Last funnel per assignment | Results | Eligible | Recorded | Current | Selected | Cited | Non-proof | Masked exit | Stale | Budget |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Probe | 2 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| Parser | 28 | 20 | 19 | 7 | 7 | 3 | 7 | 2 | 9 | 0 |
| Modes | 160 | 133 | 124 | 32 | 24 | 2 | 36 | 0 | 92 | 8 |
| Separator correction | 19 | 17 | 16 | 5 | 5 | 1 | 3 | 0 | 10 | 0 |
| Nested markup correction | 12 | 9 | 8 | 5 | 5 | 2 | 4 | 0 | 3 | 0 |
| Interaction correction | 58 | 49 | 43 | 14 | 14 | 2 | 7 | 8 | 26 | 0 |
| Total | 279 | 230 | 210 | 63 | 55 | 10 | 59 | 10 | 140 | 8 |

Aborted, before-write, concurrent, resumed-untracked and additional checks were zero. Class counts were 36 test, 10 fmt, 8 diff, 2 lint and 1 other. All twelve acceptance snapshots summed to 115 current, 107 selected and 19 cited. Initial interaction triage was unavailable and that invocation had no acceptance funnel.

| Evidence segments | Passed | Failed | Masked exit | Non-proof | Pending writer |
| --- | ---: | ---: | ---: | ---: | ---: |
| Test | 19 | 10 | 24 | 5 | 1 |
| Fmt | 8 | 3 | 2 | 0 | 0 |
| Diff | 10 | 0 | 0 | 0 | 0 |
| Lint | 2 | 0 | 0 | 0 | 0 |
| Other | 0 | 0 | 1 | 0 | 0 |

Green test summaries with zero failures produced passing segments. Standalone temporary log removal after checks left seven and eleven current observations at the next stops. Later edits invalidated evidence selectively. Resumed tasks retained current evidence after fresh checks, but the counters alone cannot prove survival of each pre-resume observation.

There were 425 raw results and 425 local pre-execution allows. Seven triage calls and ten acceptance judge calls took 48.525 seconds including unavailable triage. No plan or course review appeared. Acceptance returned zero verified, six unverified (including two local prechecks) and six failed, including three explicit failed calls. Three single continuations fired. The probe repeated a successful version check and stayed locally unverified. Parser review questioned test-first evidence and command form, then moved from failed to unverified after plain checks. Interaction review flagged scope and baseline against preloaded edits and remained failed after repeated green checks. Some intermediate commands did mask exits despite the briefs. No continuation identified a product defect. Independent review caught offset hit testing, formatting after collapse and a false checkbox inside nested code. Integrated lint found four errors. All three review findings were corrected and independently rechecked.

Worker usage was 1,437,103 input, 47,994,596 cache-read and 427,566 output tokens (33.40 cache-read per input), with no missing step samples. Compaction usage was 61,221 prompt / 3,170 output and 61,047 / 853. Summary calls separately reported 210,914 / 4,714 and 211,492 / 3,196. Anchors were 2,203 and 2,622 bytes with four confirmed observations each. One restore reported eighteen open obligations. No prune-only event appeared. Write boundaries and final checks held through compaction. Before a controlled comparison, distinguish inherited changes from worker edits, suppress read-only retries and account for missing acceptance after unavailable triage.

Final integrated formatting and lint passed, as did 1,475 application tests and three localization checks. Ten tests were ignored. The visual smoke matrix produced 196 screenshots. Interactive checks covered four modes at three densities in a virtual display.
