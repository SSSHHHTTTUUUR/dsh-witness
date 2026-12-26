# DSH-Witness bridge

The bridge, evidence manager, check engine, verifier, and progress detector
that run beside `witness-proxy` in the `dsh-witness` launcher. Tests import
the modules directly from `bridge/`. The launcher passes the effective host
policy at startup and the bridge refreshes it with the other flags from
`/witness/config`.

## Modules

- `witness-bridge.mjs` — the DSH plugin: hard policy forwarding, staged
  workflow hooks, diagnostics lifecycle, `run_check` / `read_check_log` /
  `witness_goals` tool registration, evidence-backed acceptance, checkpoint
  restore, opt-out handling, and the optional approval-assist answerer.
- `witness-check.mjs` — structured non-shell check execution engine with
  sandbox confinement, secret env scrubbing, and bounded private (`0600`) logs.
- `witness-verifier.mjs` — structured verifier invocation classifier and
  proof-eligibility rules.
- `witness-evidence.mjs` — observation ranking, per-obligation selection with
  a bounded citation for every target, UTF-8 clipping, and the private
  checkpoint store.
- `witness-progress.mjs` — local accessibility, image-identity, and
  repeated-probe signals. It adds no image requests and only advises.
- `tests/witness.test.mjs` — lifecycle, hook, diagnostics, resume/off, and
  policy tests.
- `tests/evidence.test.mjs`, `tests/evidence-wire.test.mjs` — ranking,
  freshness, budget, structured check wire transport, and schema rejection.
- `tests/goals-and-compaction.test.mjs` — `witness_goals` read-only contract,
  delta/full modes, compaction recovery, and concurrency races.
- `tests/enforce-acceptance.test.mjs` — `enforce_explicit` routing to
  `POST /witness/accept`, continuation steer handling, payload bounds, and
  fail-closed behavior.
- `tests/parity-fixtures.test.mjs` — fixture parity and the approval-assist
  answerer, including the real `/witness/config`
  `approval_assist_scope_roots` wire shape.
- `scripts/witness-dsh-patch.mjs` — `!!js` scalar roundtrip helper used by the
  patch test; it is not required at runtime.

## Shared policy fixtures

The bridge and Rust suites read the same `tests/policy-fixtures.json` at the
repository root (schema `witness-policy-fixtures/2`): shell/FS cases stored
pre-split so the file never contains a contiguous needle. Expectations carry
per-implementation verdicts, so a Rust/bridge divergence fails on either side.

## Running the tests

```console
node --test bridge/tests/*.test.mjs research/test_*.mjs
```

Node 22 or newer. The patch roundtrip needs the host `dsh-tui` `yaml` package;
set `DSH_TUI_YAML_DIR` to its directory or let the test skip. The
image-context research test runs only when an installed `dsh` is on `PATH`.
No npm install is required for the other tests.

## Runtime install

The launcher runs the modules from `~/.local/lib/dsh-witness/`. Install all
five (`witness-bridge.mjs`, `witness-evidence.mjs`, `witness-progress.mjs`,
`witness-verifier.mjs`, `witness-check.mjs`) with mode `0600` (owner-writable
only) next to `witness-proxy`; see the repository README,
`scripts/install-local.sh`, and `scripts/package-release.sh`.
