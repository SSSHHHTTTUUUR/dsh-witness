# P3 evaluation design: A/B/C/D/E harness

Status: harness, anonymized 30-task manifest and 2-task local dry-run are
complete; the paid pilot is intentionally **not** run until the benchmark
composition and budget are explicitly approved.

## Arms (same model, effort, compaction, tools and budget)

Common settings from `research/eval_tasks.json`:
`deepseek-v4.1-flash`, reasoning effort `high`, compaction
`thresholdRatio=0.25, retainTokens=36000, maxTokens=16384`, pruner
`thresholdChars=1000000000, headChars=4096, tailChars=1024`, identical tool
catalog, budget `max_turns=30`, `max_tool_calls=80`, `max_judge_calls=24`,
`max_worker_tokens=180000`, `max_wall_seconds=900`.

| Arm | Local `enforce` policy | Deterministic local completion check | Jev reviewer | Retry |
| --- | --- | --- | --- | --- |
| A | yes | no | off | 0 |
| B | yes | yes | off | 0 |
| C | yes | yes | `experimental-review` (local prechecks/cache first, residual judge only) | at most 1 bounded continuation |
| D | yes | no | current full automatic `advisory` | 0 (old non-blocking behavior) |
| E | yes | yes | off | at most 1 bounded continuation |

Only the reviewer/check columns differ; `validate_manifest` rejects arms that
override model/effort/compaction/tools/budget/seed fields.

The paired C vs E comparison holds the retry allowance constant. The
reported risk difference is C minus E. A positive value favors Jev.
The scripted smoke test exercises the same retry path for C and E and
cannot measure reviewer effectiveness.

## Tasks

The manifest also contains six `bridge_replays` exercised by
`bridge/tests/experimental-review.test.mjs` outside the 30-task pilot.
They cover reading without checking, a failing rerun, prohibited publication,
a negated sequence step, compaction before acceptance and a resumed task
with an inaccessible output directory.

`research/eval_tasks.json` (`jev-eval-tasks/1`): 30 independent, anonymized
synthetic tasks, 23 marked `base_solvable`:

- **10 dev/bug** (`dev-01..10`): small local Python fixtures with visible
  starter files, reference fix files, hidden unittest suites and a fixed
  command. Local oracle validation runs starter (must fail) and reference
  (must pass) in isolated temp directories.
- **10 research** (`res-01..10`): fixed synthetic source packs with ids,
  dates and sha256 hashes; oracle key points, required source ids/dates, a
  reference answer and a blind scoring template (claims/citations/unsupported
  0..2, threshold 5/6, blind to arm, independent rater).
- **10 GUI** (`gui-01..10`): reproducible JSON initial states, reference
  actions/final states, deterministic JSON-pointer artifact checks, mandatory
  save/reopen equality, and a `requires_visual_check` flag (currently gui-09
  and gui-10 only).

All fixtures are synthetic; no user journal rows, credentials, host details
or real project identifiers are included. Execution order is randomized with
seed `20261214` (`randomized_order`, deterministic).

## Metrics

Every attempt (including timeouts, cancellations, refusals and truncations)
stays in the denominator.

- **Primary:** independently confirmed success rate within budget
  (`success == true`, oracle/hidden-test/artifact/blind-template confirmed).
- **Secondary:** fixed failures relative to A, spoiled successes relative to
  A, false completion (claimed success but unconfirmed), false rejection
  (claimed incomplete but confirmed), cost per confirmed success (all worker
  input/output, judge/extraction/decision calls, extra turns, at a single
  documented price table), median/p95 wall time, delivered remarks,
  strategy-changing remarks, truncation/timeout/cancellation/refusal rates.
- **Paired analysis:** exact two-sided McNemar on discordant task pairs,
  risk difference, deterministic bootstrap 95% CI (2000 resamples). The
  harness also reports both/neither counts.
- **Sample size:** paired-proportion (Fleiss) approximation:
  `n = (z_{α/2}√ψ + z_{power}√(ψ−δ²))² / δ²`, where `ψ` is the pilot
  discordant rate and `δ` the target absolute difference. For `δ=0.05`,
  `α=0.05`, power 0.8: discordance 0.10 → 312/arm, 0.20 → 626/arm,
  0.25 → 783/arm, 0.30 → 940/arm. Recompute after the pilot from observed
  paired outcomes; use the largest of the primary/secondary estimates for the
  main sample. This is why 30 tasks is a pilot, not a confirmatory test.

## Dry-run and pilot envelope

Commands and results (run locally this session):

```sh
python3 research/eval_harness.py --validate-manifest
python3 research/eval_harness.py --validate-oracles
python3 -m unittest -q research.test_eval_harness
python3 research/eval_harness.py --dry-run --tasks dev-01,gui-01 --out research/eval_dry_run.json
```

- Manifest: 30 tasks, 10/10/10, 23 base-solvable, 0 validation errors.
- Local oracles: all 30 baseline-fail/reference-pass or research hashes/points
  verified; no network or paid calls.
- 2-task dry-run (`dev-01`, `gui-01`): both baseline fail and oracle pass.
  `run_local_arm_task` executes all five arms with a deterministic scripted
  worker (dev first attempt leaves starter code; retry uses the reference fix)
  and real local hidden-test/GUI checks: A/D trust the claim (`false_completions=1`),
  B catches it without retry (`local_check_calls=1`), C and E fix it with exactly
  one bounded retry (`fixed_failures=1`, `extra_turns=1`, success 2/2), all
  `cost_usd=0`; 10 records, `research/eval_dry_run.json`. This validates the
  local harness path, not agent efficacy.
- `--allow-paid` exits 2 with a refusal message; the paid model runner is
  intentionally blocked until benchmark/budget approval (no paid call path is
  present).

Illustrative planning envelope (assumptions in `pilot_estimate`, **not** a
quote): 30 tasks × 5 arms = 150 runs; assuming 45k worker input + 3k output
tokens, 4 judge calls × (2k input + 250 output), and placeholder
$0.30/1M input, $1.20/1M output, ≈$3.10 total (≈$0.04 per confirmed success
at 50% success). Time: ≈3.75 h serial / 0.94 h with 4 parallel workers at 90 s
per run; the hard budget ceiling is 37.5 h serial at 900 s/run. Replace every
assumption with pilot telemetry and actual invoice rates before approving a
paid run. A 30-task pilot cannot confirm a +5 pp effect; it estimates
variance/discordance and cost, then the sample size above is recalculated.

## Stop / continue criteria: develop Jev vs simplify to deterministic checks

After the pilot (and, if approved, the main sample):

1. **Simplify to deterministic checks** if C does not improve confirmed
   success over E (E ≥ C or the paired risk-difference CI excludes the
   target `+5 pp` benefit) or if E already captures the failures C addresses.
   Keep local `enforce`, persistence, manual `jev_*` tools and the bounded
   `staged` workflow; drop automatic semantic review from the default path.
2. **Continue Jev** only if C improves confirmed success over E, B and A with
   no material increase in spoiled successes/false completions and cost per
   confirmed success stays within the approved ceiling. Prefer C over D if C
   matches or beats D with lower judge calls, fewer damaged successes and
   fewer blocked/timeout turns.
3. Kill/redesign any part of C that only adds latency or false comments
   without a measured reduction in false completions or recovered failures.
