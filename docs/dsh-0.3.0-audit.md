# DSH 0.3.0 Upgrade & Audit Checklist

Prepared on 2026-12-20 before upgrading Node.js and `@deepseek-ai/dsh`.

## Current Blockers (Verified 2026-12-20)

| Component | Installed | Required / Available |
| --- | --- | --- |
| Node.js | `v22.23.4` (`/usr/bin/node`) | `nodejs24` `1:24.22.3-1.fc45` in Fedora 45 `updates` |
| `@deepseek-ai/dsh` | `0.2.2-rc.5` (requires `node >=24.9.0`) | `0.3.0-rc.4` (requires `node ^24.22.3 \|\| >=26.13.1`) |
| `@deepseek-harness-tui/dsh-tui` (global) | `0.21.0` | `0.21.3` (matches shared profile) |
| `@deepseek-harness-tui/dsh-tui` (profile) | `0.21.3` | Peer ranges list through `@deepseek-ai/dsh-*` `0.3.0-rc.2` |

> [!WARNING]
> Check `@deepseek-harness-tui/dsh-tui` peer ranges before upgrading `dsh` to `0.3.0-rc.4`: `dsh-tui@0.21.3` currently lists peer compatibility up to `0.3.0-rc.2`.

## Pre-Upgrade Steps

1. Install Node.js 24 (`sudo dnf swap nodejs22 nodejs24` or install `nodejs24` per Fedora packaging) and verify `node -v` reports `>=24.22.3`.
2. Align global `dsh-tui` launcher with the shared profile (`0.21.3`).
3. Upgrade `@deepseek-ai/dsh` in a test/staging run before relying on it for live worker tasks, and record the exact version in `docs/dsh-jev-deployment-current.md`.

## Post-Upgrade Audit Items

### 1. New built-in tools (especially Computer Use / CUA)

- Enumerate every registered tool name and argument schema exposed by headless and TUI profiles in `dsh 0.3.0-rc.x`.
- Verify none can bypass `tools.guard` / `tools/pre-execute` in [jev-bridge.mjs](../bridge/jev-bridge.mjs) or `policy::is_fs_or_search_tool` / `policy::is_shell_tool` in [src/policy.rs](../src/policy.rs) and [src/enforce.rs](../src/enforce.rs).
- Check whether new tools should be added to `READ_ONLY_TOOLS` or treated as mutating in [jev-bridge.mjs](../bridge/jev-bridge.mjs) (`WRITE_NAME`, `READ_ONLY_TOOLS`, `EDIT_TOOLS`, `FS_SEARCH_TOOLS`) so mutation epoch tracking and evidence invalidation stay accurate.
- Run `eval/runtime_policy_probe.mjs` and `eval/runtime_probe.mjs` against the upgraded `dsh`.

### 2. `compactPressure` and `tool-result-pruner`

- Inspect `compaction-basic` in the upgraded `@deepseek-ai/dsh-*` packages to see whether prune-only early exit before summarization is fixed.
- Currently [scripts/dsh-jev-launcher.py](../scripts/dsh-jev-launcher.py) sets `pruner.thresholdChars = 1_000_000_000` so every threshold crossing summarizes down to `retainTokens`.
- If fixed, replace `1e9` with a real threshold, update assertions in [scripts/jev-launcher-test.py](../scripts/jev-launcher-test.py), and verify compaction anchor delivery and telemetry in a real long session.

### 3. Recalibrate `retainTokens`

- Currently [scripts/dsh-jev-launcher.py](../scripts/dsh-jev-launcher.py) clamps `retainTokens` to `36000` to work around pi-ai image token counting.
- Verify the pi-ai version bundled in `dsh 0.3.0-rc.x` and re-run `research/capture_dsh_image_context.mjs` / `research/test_image_context.mjs` plus a compaction probe with image attachments.
- Adjust `retainTokens` (and update `expected_compaction` in [scripts/jev-launcher-test.py](../scripts/jev-launcher-test.py)) only after verifying actual request sizes and token counts.

### 4. Remove `liangshen` compatibility when dropped

- Track `dsh-tui 0.22.0`. Once `presets/liangshen/agent.cordis.yml` is removed, delete the `liangshen` branch in `tui_presets()` / `preset_config()` inside [scripts/dsh-jev-launcher.py](../scripts/dsh-jev-launcher.py) and its corresponding cases in [scripts/jev-launcher-test.py](../scripts/jev-launcher-test.py).

### 5. Local environment cleanup

- Confirm any pending edits to `~/.codex/skills/orchestrate-agents/` match the `0.2.2` launcher (`/jev/config` readiness, configurable `jev.toml` model/effort/host policy, `revision` file).
- After a couple of successful `dsh-jev` runs on the shared profile layout, remove `~/.dsh/jev-profiles-backup.*`.
