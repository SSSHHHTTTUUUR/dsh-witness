# Witness (`dsh-witness`)

Deterministic verification execution, fail-closed evidence tracking, and a pure
Rust acceptance kernel (`witness-core`) for
[DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (`dsh`)
coding agents. `witness-proxy` sits locally between `dsh` and OpenCode Go,
enforces safety and workflow policies without trusting model prose, tracks
freshness of structured checks, and optionally delegates semantic review to a
judge model ([Jev](https://openrouter.ai/docs/guides/community/jev) `jev-1.14`
by default).

[Quick start](#quick-start) · [Configuration](config.example.toml) · [Changelog](CHANGELOG.md)

## Architecture

```text
  Coding Agent (dsh / dsh-tui)
         │
         │  tools: run_check, read_check_log, witness_goals, witness_consult
         ▼
  witness-bridge.mjs  (sandboxed hooks, evidence lifecycle, compaction anchor)
         │
         │  HTTP localhost  (/witness/*, x-witness-*)
         ▼
  witness-proxy  (policy gates, workflow state, pure crates/witness-core kernel)
         │                                     │
         ├──▶ OpenCode Go (worker + Jev judge) └──▶ verdicts.jsonl (0600)
         │      (via upstream_proxy, fail-closed)
```

## Capabilities

- **Structured check execution (`run_check`, `read_check_log`):** runs
  verification commands without a shell wrapper, preserving native exit codes
  and signals, confining execution to the workspace sandbox, detecting
  zero-test runs, scrubbing secret environment variables, and writing bounded
  private (`0600`) check logs for targeted inspection.
- **Fail-closed evidence pipeline:** records structured `CheckEvidence`,
  bounded `output_tail`, `read_check_log` excerpts, and edit summaries with
  explicit JS ↔ Rust wire contract parity (`VerificationScope`, `TestOutcome`,
  165-case fixture suite). Pre-edit checks stay retained for history without
  ever satisfying post-edit obligations; edits invalidate prior evidence cleanly.
- **Server-side event ledger & live workspace observer:** host-only lifecycle
  events (`POST /witness/events`, `POST /witness/evaluate`) track task, check,
  writer, mutation, log-read, and report transitions alongside live SHA-256
  `WorkspaceSnapshot` captures (`tree-v1`, supporting both Git and non-Git
  workspaces) with completeness flags and `history_lost` overflow protection.
- **Pure Rust acceptance kernel (`crates/witness-core`):** zero I/O, network,
  process spawning, clock reads, or async runtime. Validates contracts
  (`validate_contract`: non-empty blocking obligations, assumption referential
  integrity), enforces structural `CheckMatcher`, `LogFact.source_goal_id`,
  revision/claim-digest-bound `ReviewRecord`s, conflict precedence, and
  added-line-only `WorkspaceDiffScope` scanning.
- **Split orchestrator/worker auth & explicit acceptance (`acceptance_mode`):**
  `DSH_WITNESS_ORCHESTRATOR_TOKEN` (stripped from the `dsh` child environment)
  authenticates `POST /witness/contracts`, `POST /witness/run-contract`
  (pre-start pending contract with baseline snapshot), and
  `GET /witness/receipt?run_id=<id>`. By default, `acceptance_mode = "shadow"`
  records shadow telemetry only; opting into
  `acceptance_mode = "enforce_explicit"` (or passing `--contract-file <path>`)
  activates server-authoritative `POST /witness/accept` for tasks with a
  registered explicit contract (pinned `task_id` across steering, fail-closed
  config/bind handling, deterministic-first short-circuit, targeted batched
  `SemanticReview` with digest cache and CAS commit, `required_checks[]`,
  `<= 1` auto-continuation).
- **Out-of-context goals and compaction recovery (`witness_goals`):**
  per-`(session_id, agent_id, task_id)` contract state served locally with
  zero LLM calls (`full: true` or delta mode). On compaction, the bridge
  injects a bounded `[witness] Post-compaction anchor` carrying open
  obligations and active assumptions (always a full snapshot, never a delta).
- **Local policy enforcement:** blocks unsafe commands, secret paths, and
  unapproved mutations locally before any model call. Local safety checks stay
  active even after `/witness off`.

## Quick start

Tested on Linux with Node 24.22.3, DSH 0.3.0-rc.2, and `dsh-tui` 0.21.3.
See the [compatibility notes](docs/dsh-0.3.0-audit.md) before upgrading DSH.

### Prerequisites

- C toolchain, Rust (CI uses `1.95.0`), Node.js (`>= 22`), and Python 3.
- Installed `~/.local/bin/dsh` and the DSH profiles you want to use.
- API keys in the environment or private files under `~/.config/dsh/`:
  - `OPENCODE_GO_API_KEY` (`~/.config/dsh/opencode-go-api-key`)
  - `OPENROUTER_API_KEY` (`~/.config/dsh/openrouter-api-key`) — loaded by the
    launcher at startup even when the default Decisions route uses only
    OpenCode Go.
- An HTTP egress proxy at `http://127.0.0.1:1080` (or set
  `DSH_WITNESS_UPSTREAM_PROXY`). All outbound traffic routes through it and
  fails closed if unavailable.

### Build and install

Close running `dsh-witness` and `witness-proxy` sessions, then run from the
checkout:

```sh
scripts/install-local.sh    # builds release, installs to ~/.local, runs dsh-witness --check
dsh-witness --check
dsh-witness tui
```

For one-shot headless execution:

```sh
dsh-witness headless "Review the latest diff"
```

Use `dsh-witness tui --github` (or `headless --github`) only in trusted
workspaces; it exposes your host `gh` CLI login to the session.

### Minimal `~/.config/dsh/witness.toml`

Copy from [`config.example.toml`](config.example.toml) (no API keys belong in
this file):

```toml
mode = "shadow"
worker_model = "deepseek-v4.1-flash"
reasoning_effort = "high"
listen = "127.0.0.1:0"
upstream_proxy = "http://127.0.0.1:1080"
worker_origin = "https://opencode.ai/inference/go"
decisions_route = "opencode-go" # default judge model: jev-1.14
workflow_mode = "off"
automatic_diagnostics = false
per_turn_judge = false
```

### Verification modes

| Mode | Configuration | Behavior |
| --- | --- | --- |
| `shadow` (default) | `mode = "shadow"` | Logs verdicts and streams worker responses unchanged. Local safety checks remain active. |
| `advisory` | `mode = "advisory"` | Adds short supervisor notes on the next turn without rewriting final stops. |
| `enforce` | `mode = "enforce"` | Replaces the next turn on local policy hits or exact loops; final stops stream unmodified. |
| `experimental-review` | `workflow_mode = "advisory"`, `automatic_diagnostics = true`, `experimental_review = true` | Enables structured requirement/evidence acceptance checkpoints with shadow `witness-core` comparison telemetry in `verdicts.jsonl`. |

#### Acceptance mode (`acceptance_mode`)

Separate from proxy policy `mode`, `acceptance_mode` controls `witness-core` evaluation (`--acceptance-mode` or `DSH_WITNESS_ACCEPTANCE_MODE`):

- `off` — disables `witness-core` evaluation (both shadow and enforce).
- `shadow` (default) — shadow telemetry only (`POST /witness/events`, `POST /witness/evaluate`, and `/witness/diagnose` shadow logging); zero live enforcement change.
- `enforce_explicit` — enables server-authoritative `POST /witness/accept` enforcement (deterministic-first short-circuit, targeted batched `SemanticReview` with 6-tuple LRU digest cache and atomic CAS commit, `required_checks[]`, and `MAX_AUTO_CONTINUATIONS = 1`) **only** for tasks with a registered explicit contract (`ContractSource::Explicit`). Tasks without an explicit contract never enforce on heuristic contracts and fall back cleanly to shadow/legacy behavior.

Split orchestrator/worker credentials keep contract mutation and receipt reads out of the worker's reach:

- `DSH_WITNESS_ORCHESTRATOR_TOKEN` (stripped from the `dsh` child environment by the launcher; standalone `DSH_WITNESS_ORCHESTRATOR_TOKEN_FILE` must be a `0600` regular file on Unix) authorizes `POST /witness/run-contract`, `POST /witness/contracts` (with `expected_revision`, `idempotency_key`, and anti-weakening `409`), orchestrator resets, and `GET /witness/receipt` (worker token → `403`).
- `GET /witness/receipt?run_id=<id>` returns the terminal `AcceptanceReceipt` (`schema_version: 1`, `run_id`, `timestamp_ms` stamped in `witness-proxy`) matching that run, or distinguishes `404 {"error":"no_explicit_contract"}`, `404 {"error":"not_finalized"}`, and `409 {"error":"receipt_stale"}`. Headless runs can launch enforced acceptance in one command:

```sh
dsh-witness --acceptance-mode enforce_explicit --contract-file /path/to/contract.json --receipt-file /path/to/receipt.json "task"
```

The launcher validates `--contract-file` (regular non-symlink file, `<= 64 KiB`, valid JSON object; rejects `off`/`shadow` and defaults omitted mode to `enforce_explicit`), generates a per-run `run_id`, registers the pending contract via `POST /witness/run-contract` before spawning `dsh`, strips `--contract-file` / `DSH_WITNESS_CONTRACT_FILE`, `--receipt-file` / `DSH_WITNESS_RECEIPT_FILE`, and `DSH_WITNESS_ACCEPTANCE_MODE` from the worker environment, and passes non-secret `DSH_WITNESS_RUN_ID` / `DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE` to the bridge. On exit, it queries `GET /witness/receipt?run_id=<id>`, writes the JSON receipt atomically (`0600`, dir-fd anchored with `O_DIRECTORY | O_NOFOLLOW` and `fsync` on file and parent directory) with explicit `status` values (`no_explicit_contract`, `not_finalized`, `receipt_stale`, `infrastructure_error`, `invalid_contract`, `contract_registration_failed`), and preserves `dsh`'s native exit code.

Use `/witness status`, `/witness reset`, `/witness off`, and `/witness on`
inside a session. Telemetry is written to
`$XDG_STATE_HOME/witness-proxy/verdicts.jsonl` (default
`~/.local/state/witness-proxy/verdicts.jsonl`) with mode `0600`. Diagnostic
checkpoints live under `~/.local/state/dsh-witness/diagnostics`.

### Environment variables

- `DSH_WITNESS_UPSTREAM_PROXY` — override `upstream_proxy` at launch.
- `DSH_WITNESS_ACCEPTANCE_MODE` — override `acceptance_mode` (`off | shadow | enforce_explicit`).
- `DSH_WITNESS_CONTRACT_FILE` — launcher-only path to an explicit JSON contract (`<= 64 KiB`, non-symlink regular file; stripped from worker env). Requires or defaults `acceptance_mode` to `enforce_explicit`.
- `DSH_WITNESS_RECEIPT_FILE` — launcher-only path for atomic `0600` terminal `receipt.json` (stripped from worker env).
- `DSH_WITNESS_ORCHESTRATOR_TOKEN` — launcher-retained orchestrator capability for `POST /witness/run-contract`, `POST /witness/contracts`, and `GET /witness/receipt` (stripped from worker env; forwarded to `witness-proxy` via a transient `0600` file; standalone `DSH_WITNESS_ORCHESTRATOR_TOKEN_FILE` enforces `0600` on Unix).
- `DSH_WITNESS_RUN_ID`, `DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE` — non-secret per-run metadata propagated by the launcher to the bridge for run-contract binding and fail-closed mode verification.
- `DSH_WITNESS_SCRATCH_DIR` — private `0700` base dir for run scratch and
  check logs (default `/var/tmp/dsh-witness-<uid>`).
- `DSH_WITNESS_CHECK_LOG_DIR`, `DSH_WITNESS_DIAGNOSTIC_DIR` — explicit log and
  checkpoint roots.
- `DSH_WITNESS_BRIDGE_REVISION`, `WITNESS_PROXY_REVISION` — build/runtime
  revision markers.
- `DSH_WITNESS_DEBUG=1` — print added worker environment variable names (not
  values).

### Semantic judge backend

The default Decisions route uses `jev-1.14` on OpenCode Go. Set
`decisions_route = "openrouter"` to use `typesafe/jev-1.14` on OpenRouter.
Decisions never fall back across providers on failure.

## Renaming from `jev-proxy` / `dsh-jev`

Version `0.3.0` performs a clean cutover rename from `jev-proxy` / `dsh-jev` /
`attest-core` to **Witness** (`witness-proxy` / `dsh-witness` /
`witness-core`), with `/witness/*` routes, `x-witness-*` headers,
`DSH_WITNESS_*` env vars, `witness_*` tools (`witness_goals`,
`witness_consult`, etc.), and `~/.config/dsh/witness.toml`. No legacy dual
routes or env fallbacks are retained. Historical benchmark logs under
`research/` and `eval/results/` keep their original `dsh-jev` names.

## Development and checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
node --test bridge/tests/*.test.mjs research/test_*.mjs
python3 -B -m unittest discover -s research
bash scripts/tests/test-opencode-review.sh
```

See [`.github/workflows/ci.yml`](.github/workflows/ci.yml) for the full CI
matrix and [`docs/threat-model.md`](docs/threat-model.md) for safety
boundaries.

## Further reading

- [Bridge modules and shared parity fixtures](bridge/README.md)
- [Safety boundaries](docs/threat-model.md) and [permissions](docs/permission-architecture.md)
- [Historical `0.2.x` deployment notes](docs/dsh-jev-deployment-current.md)
- [License](LICENSE) (MIT)
