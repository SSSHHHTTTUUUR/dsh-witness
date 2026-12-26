# Changelog

All notable changes to `witness-proxy`, `witness-core`, and the `dsh-witness`
launcher are recorded here. Versions follow semantic versioning.
`scripts/opencode-review` has an independent interface version and is not
coupled to this number.

## [0.4.1] - 2026-12-26

### Added

- Launcher `--contract-file <path>` (`DSH_WITNESS_CONTRACT_FILE`, stripped from
  the `dsh` child environment) with pre-start validation (non-symlink regular
  file, `<= 64 KiB`, valid JSON object; rejects `off`/`shadow` and defaults
  omitted mode to `enforce_explicit`), per-run `run_id` (`secrets.token_hex(16)`),
  and pre-launch registration via `POST /witness/run-contract` before spawning
  `dsh`.
- Server-side pending run contracts (`POST /witness/run-contract`,
  orchestrator-only, baseline `WorkspaceManifest` captured before `dsh` starts)
  and one-shot worker binding (`POST /witness/run-bind`, idempotent for the
  first `(session_id, agent_id)` scope and rejecting scope theft with `409`),
  plus `--run-id` / `DSH_WITNESS_RUN_ID` and `has_run_contract` on
  `GET /witness/config`.
- Run-scoped `GET /witness/receipt?run_id=<id>` with `run_id` stamped on
  `AcceptanceReceipt` and distinct failure responses:
  `404 {"error":"no_explicit_contract"}`, `404 {"error":"not_finalized"}`, and
  `409 {"error":"receipt_stale"}`.
- Self-contained CI integration coverage in `scripts/witness-launcher-test.py`
  exercising `--contract-file` -> `witness-proxy` -> real `witness-bridge.mjs`
  -> `/witness/run-bind` -> `run_check` -> `/witness/accept` -> `0600` receipt
  without requiring an external `dsh` binary, and simplified
  `scripts/witness-enforce-probe.py` to use `--contract-file` directly.

### Changed

- Pinned `task_id` across steering, clarifications, and new turns whenever a
  server-registered explicit run contract is active (`pinnedTaskId` preserved in
  bridge checkpoints and never re-derived from `goal + turn`), disabled
  bridge-local reminder steers from short-circuiting `turn-stopping` before
  `POST /witness/accept`, and passed `DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE` /
  `DSH_WITNESS_RUN_ID` so `/witness/config` failures, mode mismatches, or
  `/witness/run-bind` errors fail closed without degrading to `shadow`.
- Hardened `write_receipt_atomic` in `scripts/dsh-witness-launcher.py` with
  directory-fd anchoring (`O_DIRECTORY | O_NOFOLLOW`), `0600` temp creation,
  `fsync` on both file and parent directory, unsafe workspace-target checks, and
  explicit error receipt statuses (`invalid_contract`,
  `contract_registration_failed`, `no_explicit_contract`, `not_finalized`,
  `receipt_stale`, `infrastructure_error`).
- Enforced `0600` non-symlink regular-file checks on standalone
  `DSH_WITNESS_ORCHESTRATOR_TOKEN_FILE` on Unix in `src/config.rs`.
- Pinned Node.js 22 and Python 3.12 before `cargo test` in
  `.github/workflows/ci.yml`, validated strict SemVer before `rm -rf` and
  honored `CARGO_TARGET_DIR` in `scripts/package-release.sh`, guarded early-exit
  `log.seek(0)` when `log is None` in `scripts/dsh-witness-launcher.py`, and
  bound the launcher test mock server directly to port `0`.
- Bumped `witness-proxy`, `witness-core`, and `BRIDGE_VERSION` to `0.4.1`.

### Fixed

- Separated preview accept calls (`consume_continuation: false`) from terminal
  receipt commits, invalidated `latest_receipt` on subsequent ledger/contract/reset
  or finalization attempts, allocated `receipt_seq` only on atomic final receipt
  commit, and verified freshness against live on-disk workspace digests on
  `GET /witness/receipt`.
- Preserved monotonic server `start_seq` on checks so concurrent or
  mixed-sequence `Pass` results never mask `Fail`, decoupled `zero_tests` from
  `Freshness::Unknown`, and propagated unverified `Assumption`s through
  `LogFact.source_goal_id` chains (blocking and non-blocking dependents).
- Pinned canonical check invocations at `check_started`, cross-checked and
  re-classified `check_finished` server-side (rejecting client-supplied
  `spec_id` with `409`), tightened `CheckMatcher` canonical selector and filter
  validation (allowing `python -m pytest` and benign display flags), and
  rejected `Baseline`/`PreEdit` explicit `SemanticReview` obligations (`400`).
- Enforced `host_policy.blocked_paths` before stat/open/read/diff in
  `WorkspaceObserver` and semantic payloads, excluded `.git` directories at any
  depth while keeping `target` excluded only at workspace root (`src/target/`
  remains tracked), preserved `untrackedWriter` state across checkpoints, and
  prevented `unknown check_id` errors on `read_check_log` from triggering
  `history_lost`.
- Restricted `verified_evidence.checks` to surviving `CheckPass`/`CheckExpectFail`
  evidence, separated `untrusted_report_text` from judge evidence digests, failed
  closed to `Inconclusive` when `diff_truncated == true`, tracked monotonic
  `task_instance_id` in CAS, and enriched `required_checks[]` hints with
  `require_non_zero_tests` and selector details.

## [0.4.0] - 2026-12-26

### Added

- Opt-in `acceptance_mode` (`off | shadow | enforce_explicit`, default `shadow`)
  separate from proxy policy `mode`, configurable in `witness.toml`, via
  `--acceptance-mode`, or via `DSH_WITNESS_ACCEPTANCE_MODE` and exposed
  read-only via `GET /witness/config`.
- Server-authoritative `POST /witness/accept` (active only under
  `enforce_explicit` with a registered `ContractSource::Explicit` contract):
  deterministic-first short-circuit (`0` judge calls when deterministic checks
  suffice or any deterministic blocker is open/failed), single batched targeted
  `SemanticReview` for pending claims (bounded scrubbed diffs `<= 8 KiB`/file
  and `<= 64 KiB` total, cited or strictly current passing `verified_evidence`,
  fail-closed `blockers` parsing), 6-tuple LRU digest cache, atomic CAS commit
  (`review_commit_epoch`, `ledger.version`, `state_key`, fresh disk snapshot),
  `required_checks[]` hints, and server-enforced `MAX_AUTO_CONTINUATIONS = 1`.
- Orchestrator-only `GET /witness/receipt` (worker token → `403`, ordered by
  monotonic `receipt_seq`, `timestamp_ms` stamped outside `witness-core`) and
  launcher `--acceptance-mode` / `--receipt-file <path>`
  (`DSH_WITNESS_RECEIPT_FILE`, stripped from worker env, atomic `0600` JSON
  write refusing symlink targets and parent dirs, native `dsh` exit code
  preserved).
- Per-task server event ledger (`src/ledger.rs`, `POST /witness/events`,
  `POST /witness/evaluate`) tracking `task_started`, `check_started`,
  `check_finished`, `log_read`, `mutation_observed`, `writer_started`,
  `writer_finished`, and `report_submitted` with idempotent receipts, monotonic
  `workspace_generation`, mid-check write detection, and `history_lost` / memory
  budget overflow protection.
- Live SHA-256 `WorkspaceSnapshot` observer (`src/workspace_observer.rs`,
  `src/sha256.rs`, `tree-v1`) covering Git and non-Git workspaces (including
  pre-existing dirty and untracked files in baseline), symlink-safe hashing
  without traversal, bounded unified hunks, and explicit completeness flags.
- Split orchestrator/worker auth (`DSH_WITNESS_ORCHESTRATOR_TOKEN` scrubbed from
  `dsh` and passed to `witness-proxy` via a transient `0600` file), requiring
  `expected_revision`, optional `idempotency_key`, and anti-weakening `409` on
  `POST /witness/contracts`, while pinning active explicit contracts against
  eviction.
- Isolated offline E2E probes (`scripts/witness-shadow-probe.py` across
  `headless`/`standard`/`lean` and `scripts/witness-enforce-probe.py` for
  `enforce_explicit` with `--receipt-file`), plus integration suites in
  `tests/enforce_acceptance.rs` and `bridge/tests/enforce-acceptance.test.mjs`.

### Changed

- Unified `VerificationScope` (`CompileOnly`, `Format`, `Diff`) and explicit
  `TestOutcome` (`NonZero`, `Zero`, `Unknown`, `NotApplicable`) across
  `bridge/witness-verifier.mjs`, `bridge/witness-evidence.mjs`, `src/check.rs`,
  `src/acceptance_replay.rs`, and `crates/witness-core`, backed by a
  165-fixture end-to-end JS/Rust parity suite (`tests/check-fixtures.json`).
- Enforced `validate_contract` admission rules requiring at least one blocking
  engineering obligation and valid `assumptions` references, alongside
  structural `CheckMatcher`, `LogFact.source_goal_id`, and `ReviewRecord`
  revision/claim-digest binding.
- Scanned `WorkspaceDiffScope` `forbidden_diff_patterns` strictly against added
  lines in current unified diffs with explicit `changed_files_complete` and
  `diff_scan_complete` flags and bounded regex compilation.
- Kept `bridge/witness-bridge.mjs` thin under `enforce_explicit`: emits ordered
  ledger events (including scrubbed `report_text` forwarding into shadow
  evaluation), routes terminal acceptance through `POST /witness/accept` before
  local prechecks or `/witness/diagnose` (60 KiB JSON cap), awaits
  `agent/turn-stopping` in TUI, and fails closed on errors or invalid HTTP 200
  shapes.
- Renamed test and fixture files to domain names (`tests/shadow_acceptance.rs`,
  `tests/enforce_acceptance.rs`, `bridge/tests/evidence-wire.test.mjs`,
  `bridge/tests/goals-and-compaction.test.mjs`,
  `bridge/tests/enforce-acceptance.test.mjs`,
  `bridge/tests/fixtures/evidence-wire-contract.json`) and bumped workspace
  crates and `BRIDGE_VERSION` to `0.4.0`.

### Fixed

- Fixed conflict precedence so stale or conflicting reviews yield `Incomplete`
  instead of `Rejected`, prevented positive `ReviewRecord`s from masking failed
  or stale deterministic checks, and blocked `LogFact` from crediting
  mismatched parent check revisions.
- Fixed `+++ ` header handling inside unified diff hunks in
  `crates/witness-core/src/workspace.rs` so added lines beginning with `+++ `
  are scanned instead of dropped as file headers.
- Protected non-blocking log-parent obligations referenced by blocking
  `LogFact` goals from assumption weakening (`409`) during contract amendment.
- Fixed fail-closed handling across `POST /witness/accept` and
  `/witness/events`: rejected malformed/non-array/non-string `blockers`,
  prevented late `Pass` from overwriting cached `Fail`, filtered stale/failed
  checks out of `verified_evidence.checks`, preserved `history_lost` on failed
  `report_submitted`, orphan `409` events, and `507 snapshot capacity exhausted`
  from `Ledger::new()`, and blocked oversized escaped bodies from bypassing
  enforcement.
- Hardened workspace hashing and receipt writing against TOCTOU swaps and
  symlink traversal (refusing symlink targets and symlinked parent directories
  for atomic `0600` receipt writes), and updated `witness_goals` projections
  directly from ledger events without requiring `/witness/diagnose`.
- Fixed `scripts/package-release.sh` so `assets/SHA256SUMS` matches the
  published release tarball layout and plain `sha256sum -c SHA256SUMS` passes
  without `--ignore-missing`.

## [0.3.0] - 2026-12-24

### Breaking Changes

- Clean cutover rename from `jev-proxy` / `dsh-jev` / `attest-core` to
  **Witness** (`witness-proxy` / `dsh-witness` / `crates/witness-core`).
  No legacy dual routes, env var fallbacks, or dual tool names are kept.
- Renamed install and state paths to `~/.local/bin/dsh-witness`,
  `~/.local/lib/dsh-witness/`, `~/.config/dsh/witness.toml`, and
  `~/.local/state/dsh-witness/`.
- Renamed HTTP routes from `/jev/*` to `/witness/*`, headers from `x-jev-*` to
  `x-witness-*`, env vars from `DSH_JEV_*` / `JEV_PROXY_REVISION` to
  `DSH_WITNESS_*` / `WITNESS_PROXY_REVISION`, slash command from `/jev` to
  `/witness`, notices from `[jev]` / `[jev:` to `[witness]` / `[witness:`,
  bridge modules to `bridge/witness-*.mjs`, scripts to
  `scripts/dsh-witness-launcher.py` and `scripts/witness-launcher-test.py`,
  and supervisor tools to `witness_*` (`witness_goals`, `witness_consult`,
  etc.). The default semantic judge model name remains `Jev` (`jev-1.14` on
  OpenCode Go, `typesafe/jev-1.14` on OpenRouter).

### Added

- Structured non-shell `run_check` and bounded `read_check_log` tools with
  workspace confinement, native exit-code/signal preservation, zero-test
  detection, secret-env scrubbing, and private `0600` check logs.
- Structured evidence transport across `witness-bridge.mjs` and
  `src/diagnostics.rs` (`CheckEvidence`, bounded secret-scrubbed
  `output_tail`, `read_check_log` excerpts as non-proof inspection, bounded
  edit summaries, and JS ↔ Rust wire contract tests).
- Pure deterministic acceptance kernel `crates/witness-core` (zero I/O,
  network, process spawning, clock reads, or async) with ReDoS-bounded
  `forbidden_diff_patterns`, phase-isolated `SemanticReview` and `LogFact`
  evaluation, property-based invariant tests, and self-contained offline
  replay fixtures.
- Shadow evaluation inside `POST /witness/diagnose` (`std::panic::catch_unwind`
  isolated) appending optional `shadow_acceptance` /
  `shadow_acceptance_error` comparison telemetry to `verdicts.jsonl` without
  changing live verdicts or continuations.
- Out-of-context per-`(session_id, agent_id, task_id)` contract store with
  `POST /witness/contracts` (single-header `x-witness-contract-role: orchestrator`
  check, monotonic revisions, anti-weakening `409`), read-only
  `GET`/`POST /witness/goals` (`8 KiB` body limit, full & delta modes, `0` LLM
  calls), `witness_goals` tool, and full post-compaction anchor restoration.

### Fixed

- Retained pre-edit `run_check` records alongside post-edit runs instead of
  overwriting them, while preventing stale/pre-edit evidence from satisfying
  post-edit obligations.
- Fixed false `local_check` scope classification on `ls`/`cat`/`sha256sum`,
  `failedCheck` continuation on read-only expected-failure diagnostics, and
  `TMPDIR` portability across host and launcher scratch roots.
- Fixed missing word boundaries (`\b`) in `src/diagnostics.rs` and
  `src/state.rs` secret redaction so identifiers like `task-shadow-1` are not
  falsely redacted.
- Hardened `witness_goals` / compaction delivery against cross-task
  `lastFullGoals` cache poisoning, concurrent `deliver()` races, and
  `agent.id !== session.id` scoping mismatches.
- Sanitized local hostname/user/ephemeral path references in public docs,
  test fixtures, and `research/eval-run-check-ab-2026-12-24/`.

## 0.2.2 — 2026-12-20

### Added

- Rust and the bridge now recognize `cargo fmt --check`, `cargo fmt -- --check`,
  `rustfmt --check`, and `git diff --check` as read-only verification commands.
  Formatter runs without a check flag still invalidate prior evidence.
- The evidence funnel reports `dropped_masked_exit`, `dropped_before_write`,
  and `additional_checks` as numeric counters. The research summary treats
  missing counters in older logs as zero.
- `build.rs` embeds `JEV_PROXY_REVISION` into `jev-proxy` at compile time so
  runtime checks never inspect the live git checkout; `scripts/install-local.sh`
  and `scripts/package-release.sh` also write a `0600` `revision` marker file
  under `~/.local/lib/dsh-jev/` read safely by both the launcher and the bridge.
- `scripts/install-local.sh`: idempotent local installer that refuses to run
  while `dsh-jev` or `jev-proxy` is active, builds release with a matching
  `JEV_PROXY_REVISION`, replaces all runtime artifacts atomically via
  `install` + `mv`, writes `revision`, prints SHA-256 digests, and runs
  `dsh-jev --check`.
- Configurable top-level `jev.toml` settings: `worker_model`,
  `reasoning_effort` (alias `reasoningEffort`), `upstream_proxy`,
  `blocked_paths`, and `blocked_commands` (extending Linux defaults).
  `/jev/config` exposes effective settings and `host_policy` to the launcher
  and bridge.
- Opt-in `--github` launcher flag exposing the caller's `gh` login and
  selected Git identity/signing settings inside isolated worker sessions.
- Separate `opencode-go-fast` route (`deepseek-v4.1-flash-fast`) while
  resetting TUI startup selection to the configured primary `worker_model`.
- Persistent session invariants across compaction via `system-prompt` (headless)
  and `preset-patch` (TUI presets, including `liangshen` compatibility handling).
- Shared DSH `profiles/` tree between real and isolated homes while keeping
  session transcripts, credentials, and `.dsh-tui/` isolated.
- `docs/dsh-0.3.0-audit.md` checklist covering the upcoming Node 24+ and
  `dsh 0.3.0-rc.x` upgrade audit.

### Changed

- Flattened bridge sources from `bridge/<user-config>/dsh/` to `bridge/`,
  removed host-specific `/etc/sing-box`, `nixos-rebuild`, and `nix flake check`
  rules from code, and replaced fixed user paths in tests and docs.
- `dsh-jev --check` now prints both `proxy=<rev>` and `bridge=<rev>`.

### Fixed

- A successful `&&` chain now invalidates prior evidence at the last write
  and records each subsequent check separately. Only checks after that write
  can clear the dirty flag. Chains containing `;`, `||`, or pipes still
  invalidate evidence on writes but cannot prove that a check passed.
- `detectRevision()` in `bridge/jev-bridge.mjs` now resolves the repository
  root relative to `bridge/` (`../`) instead of the removed nested layout.
- `proxy_revision` in installed binaries is no longer relabeled `-dirty` by
  subsequent edits in the source checkout.
- Installed `~/.local/bin/dsh-jev` no longer reports `bridge_revision: unknown`
  when running outside the repository checkout.

### Removed

- Retired historical `docs/dsh-jev-deployment.md` and
  `bridge/changes-vs-installed.patch`.

## 0.2.1 — 2026-12-13

### Fixed

- A plain `cargo test 2>&1` is a verifier: `2>&1` is stripped before the
  `&&` scan instead of being read as a background separator. A piped or
  redirected verifier remains non-proof and still clears earlier positives
  on failure.
- `go test -list` and `npm test -- --listTests` no longer count as passing
  checks; they list tests without executing them.

### Release

- Package `jev-proxy-v0.2.1-linux-x86_64.tar.gz`, individual assets and
  `SHA256SUMS`; install files and the launcher are unchanged in layout.

## 0.2.0 — 2026-12-13

### Added

- Opt-in automatic DSH diagnostics (`automatic_diagnostics = true` plus
  `workflow_mode = "advisory"`): an owner task is classified, requirements
  and a plan are extracted, and a final acceptance decision is recorded after
  submission. No diagnostic decision grants permission or rewrites a worker
  message.
- Scoped, stateless `POST /jev/diagnose` for triage, plan review, course
  checks, acceptance, review, fact checking, context selection and search
  relevance. The route uses the configured control token when present.
- `jev_acceptance`, `jev_fact_check`, `jev_review`, `jev_context` and
  `jev_search_relevance` bridge tools. Tool arguments cannot add proof.
- Evidence-backed acceptance with per-requirement freshness: possible writes
  invalidate earlier results; rerun checks supersede older outcomes;
  background writers that cannot be resolved prevent new positive proof.
- Private checkpoints under `~/.local/state/dsh-jev/diagnostics` (0600 in a
  0700 directory) for goal, requirements, plans, progress digests, counters
  and citation IDs. Observation text, notices, jobs and authority are not
  persisted. A restored task must obtain fresh observations.
- `jev-progress.mjs`, a local accessibility/image progress detector that can
  deliver a course-check correction after repeated failed or identical
  reads. It adds no image requests.
- Paired evaluation harness (`eval/live_pairs.mjs`,
  `eval/summarize_pairs.py`), a fullscreen PTY probe (`eval/tui_probe.py`),
  and an offline journal replay (`research/replay_bridge_progress.py`).
- Release packaging: a Linux x86-64 tarball with the proxy, launcher, bridge
  modules, example config and an idempotent installer, plus individual
  assets and `SHA256SUMS`.

### Changed

- Evidence selection can send 12 to 24 observations for acceptance, review
  and fact checking. Failed checks are reserved first, so passing anchors
  cannot fill the cap and hide a regression. Every obligation gets a
  bounded head+tail excerpt, then the remaining 24,000-byte budget is
  filled with checks and other results. Wide tasks no longer starve later
  obligations or lose a decisive tail line.
- A failed check now clears earlier positives even when a pipe or redirect
  hid the verifier's own exit status, while a failed status/network command
  does not. A successful unknown command is treated as a possible workspace
  write; recognized build, staging, read-only and verifier commands preserve
  proof.
- Read-only short forms (`prettier -c`, `gofmt -d`, `rustfmt --emit stdout`)
  no longer invalidate proof, and a failed `curl` without an output target
  no longer erases an unrelated green check.
- The `/jev/diagnose` transport limit is 256 KiB. The decoded schema limits
  (24 obligations, 24 items, 24 observations, 24,000 bytes of observation
  text) are unchanged and remain the binding caps.
- The launcher resolves the host ELF loader from `/lib64` or
  `/lib/x86_64-linux-gnu` instead of assuming Fedora's `/usr/lib64` path.
- `eval/tui_probe.py` and `research/replay_bridge_progress.py` resolve the
  account home even when `HOME` is isolated for a dsh-jev session. Both
  accept explicit overrides and fail with a clear message when the
  journals or installed profile are absent.
- CI now runs the Node bridge/research tests, a release build, the launcher
  fixture and the Python 3.15 research suite in addition to formatting,
  Clippy, Rust tests and the review-wrapper tests.

### Fixed

- A review with the maximum allowed obligations, items and observations
  could be rejected by the HTTP body limit even though it was valid under
  the schema.
- A restored task could be accepted without an explicit owner continuation
  and with empty evidence; it now requires both a continuation (`Continue`,
  `Продолжай`, ...) and a fresh observation. Pending background writer IDs
  are checkpointed and released only by an observed completion.
- `str_replace_editor` and other known edit/write tools, plus unknown
  copy/upload/migrate-style MCP tools, now invalidate stale proof. Known
  read-only checks (`tsc --noEmit`, `mypy`, `ruff check`, `black --check`,
  `go vet`, `just test`, ...) do not.
- Credential redaction now handles quoted JSON, `Authorization: Basic ...`,
  cookies and passphrases without redacting ordinary security prose such
  as "add a password reset screen".
- `/jev off` and `/jev reset` apply locally when the proxy is unreachable;
  `/jev status` still reports local state. Extraction accepts a JSON object
  inside prose or a code fence instead of discarding it.
- The bridge read `approval_assist_scope` objects from `/jev/config` while
  `jev-proxy` emits the roots as `approval_assist_scope_roots` strings; every
  scope grant therefore delegated. Both wire shapes are now accepted.
- The Node patch-roundtrip test assumed a fixed user profile path and
  failed on a clean runner. It now resolves the host dsh-tui profile and
  skips with a reason when that optional package is absent.
- `research/replay_bridge_progress.py` without a usable journal directory
  crashed with a `KeyError`; it now explains the missing journals and exits.
- `eval/tui_probe.py` failed under a substituted `HOME`; it now finds the
  account installation.

### Security

- Diagnostics are fail-closed: an unavailable judge, unknown writer or
  unreadable checkpoint never produces a pass. `/jev off` is checkpointed
  and blocks new automatic tasks; an unreadable opt-out pauses diagnostics
  until an explicit `/jev on` or `/jev reset`.
- Checkpoints reject symlinks, hard links, foreign ownership, group/other
  permissions, oversized data and invalid schemas. Control commands report
  when a persistence change applies only to the current session. The
  checkpoint directory is same-uid readable by the DSH worker by design; it
  is documented as a kept cross-session channel, not a secrecy boundary.
- No new network origin, dependency or authorization path was added.

### Limitations

- Automatic supervision functions end to end, but a statistically
  significant improvement of real agent sessions is **not proven**. In the
  paired series the solve rates were 0/4 → 0/4 (pilot), 1/4 → 1/4
  (development), 1/4 → 2/4 (holdout), 0/4 → 2/4 (followup) and 0/4 → 1/4
  (confirmation); every exact sign-test p was 0.5 or 1.0. Every final
  verdict was `incomplete`, including one optimal confirmation submission
  with four missing labels. The samples are small and correlated.
- The holdout arm was below 10% time overhead, but confirmation with an
  explicit draft review was +25.64%. No latency service guarantee follows.
- The installed `dsh-tui` 0.21.2 print adapter validates DSH only through
  0.2.1-rc.5 and rejects DSH 0.2.2-rc.5 with `ADAPTER_UNAVAILABLE`. That
  gate is third-party; use `dst dsh` or the headless profile.
- The offline detector replay found 4 TP, 1 FP, 1 FN and 104 TN on 110
  scored checkpoints. On the curated held-out windows it found 0 of 2
  labeled positives. Real GUI benefit remains unmeasured.
- A piped or redirected verifier (`cargo test 2>&1 | tail`) is not positive
  proof because its exit status may be the filter's; a failed such command
  does clear earlier positives and is sent as a failed observation.
- Python tooling requires Python 3.15 (`compression.zstd`); the Rust proxy
  and Node bridge do not.

[0.4.1]: https://github.com/SSSHHHTTTUUUR/dsh-witness/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/SSSHHHTTTUUUR/dsh-witness/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/SSSHHHTTTUUUR/dsh-witness/compare/v0.2.2...v0.3.0
