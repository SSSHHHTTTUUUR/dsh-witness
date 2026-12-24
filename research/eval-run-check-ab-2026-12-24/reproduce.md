# Reproduction commands — `run_check` A/B evaluation (2026-12-24)

Isolated evaluation artifacts live under `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/` (do not modify `jev-proxy`, `~/.local`, or `~/.config`).

## 1. Prerequisites

- Candidate worktree: `/var/tmp/jev-check.K2ZgDsL8/candidate` (branch `task/run-check-K2ZgDsL8`, HEAD `2b678dc`, release proxy binary built from Rust source `4223018` with marker `94ef220-fixes2`).
- Installed runtime: `dsh 0.3.0-rc.2`, `node v24.22.3`, `cargo 1.91.0`, `clippy 0.1.91`.
- Existing user config `~/.config/dsh/jev.toml` (not printed or modified).

## 2. Stage candidate runtime and deterministic fixtures

```sh
python3 -B /var/tmp/jev-eval-run-check-ab.K2ZgDsL8/run_eval.py stage
```

## 3. Verify Mode A vs Mode B tool isolation offline (0 LLM calls)

```sh
node /var/tmp/jev-eval-run-check-ab.K2ZgDsL8/offline_verify.mjs
```

Expected: `OFFLINE_AB_VERIFY_OK {"modeATools":36,"modeBTools":38,"diffTools":["read_check_log","run_check"],"modeAError":"Error: unknown tool \"run_check\""}`.

## 4. Run the 8-run matrix (live provider budget: 4 × 2, max 300 s each)

> Note: `runs/` refuses to overwrite existing run directories. To repeat into a fresh copy, duplicate `run_eval.py` with a new `EVAL_ROOT`.

```sh
python3 -B /var/tmp/jev-eval-run-check-ab.K2ZgDsL8/run_eval.py run-all
```

Alternating schedule: `S1 A→B`, `S2 B→A`, `S3 A→B`, `S4 B→A`. Both `offline_verify.mjs` and `run_eval.py` load the identical `eval-disable-run-check.mjs` plugin (calling `agent.ctx.tools.restrict({ deny: ["run_check", "read_check_log"] })`): `offline_verify.mjs` attaches it via `--patch`, while `run_eval.py` appends it via `mod.overlay(...)` so it precedes `--add-dir`.

## 5. Run independent oracles and metrics analyzer

```sh
python3 -B /var/tmp/jev-eval-run-check-ab.K2ZgDsL8/analyze_eval.py
```

## 6. Key defect reproductions (offline)

- **S4-A `mixedChecks` dropping `node --test` before `node --check`:**
  In `bridge/jev-bridge.mjs:4724-4744`, `node --test test/pricing.test.mjs && node --check src/pricing.mjs && node --check test/pricing.test.mjs` marks `node --check` as a non-read-only segment (`wrote = true`), moving `node --test` into `test.before_write` (`dropped_before_write: 2` in `S4-edit-invalidate-A`).
- **S1-A `invalidated_stale: 8` on read-only workspace:**
  Inspect `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/runs/S1-pass-large-A/events.jsonl` and `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/state/S1-pass-large-A/xdg-state/jev-proxy/verdicts.jsonl`: invalidation occurred in 3 steps (`L24: 6/1` after `rm .../scratch/check.log` because `scratchCleanup` allows only `["/tmp", TMPDIR]` while launcher sets `TMPDIR=<run>/scratch/tmp`; `L43: 7/1` after multiline TR13 + TR14; `L49: 8/0` after multiline TR16).
- **S2-A 0-based `tool_result[6]` (7th `tool_result`, step 8) DSH bash truncation hiding `[exit code: 1]`:**
  Inspect `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/runs/S2-fail-early-A/events.jsonl` 0-based tool result index 6 (`truncated: true`, `len: 8192`, pure `NOISE_A`/`NOISE_B` lines without exit trailer).
- **S3-B masked clippy calls despite `run_check` availability:**
  Inspect `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/runs/S3-clippy-fix-B/events.jsonl`: worker ran all 6 verification calls through `bash` with `> /tmp/*.log 2>&1; code=$?; ...`, producing 6 `dropped_masked_exit` results (7 segments).
