# DSH 0.3.0 Upgrade & Audit Checklist

Prepared on 2026-12-20; static source audit executed against staged
`@deepseek-ai/dsh@0.3.0-rc.4` (`@earendil-works/pi-ai@1.10.0`) after upgrading
the host runtime to Node `v24.22.3` (`nodejs24-bin` / `nodejs24-npm-bin`).

## Current Environment & Compatibility (Verified 2026-12-20)

| Component | Installed | Required / Available |
| --- | --- | --- |
| Node.js | `v24.22.3` (`/usr/bin/node`) | Satisfies both `0.2.2-rc.5` (`>=24.9.0`) and `0.3.0-rc.4` (`^24.22.3 \|\| >=26.13.1`) |
| npm | `11.19.1` (`/usr/bin/npm`) | Bundled via `nodejs24-npm-bin` |
| `@deepseek-ai/dsh` | `0.2.2-rc.5` (live) | `0.3.0-rc.4` audited in scratch (not yet installed globally) |
| `@deepseek-harness-tui/dsh-tui` | `0.21.3` (global launcher & profile) | Peer ranges list through `@deepseek-ai/dsh-*` `0.3.0-rc.2` |

> [!WARNING]
> Check `@deepseek-harness-tui/dsh-tui` peer ranges before upgrading global `dsh` to `0.3.0-rc.4`: `dsh-tui@0.21.3` currently lists peer compatibility up to `0.3.0-rc.2`.

## Static Audit Findings on `dsh 0.3.0-rc.4`

### 1. New built-in tools & `pre-execute` / mutation tracking

- `dsh-base` replaced `dsh-tool-executor-native`/`ptc` with
  `dsh-tool-registry-native`/`ptc`, removed `dsh-tool-working-directory`, and
  added `dsh-agent-preset-registry` (also enabled explicitly in
  `dsh-headless/cordis.patch.yml`), `dsh-session-store`,
  `dsh-session-data-persisted`, `dsh-working-directory-context`,
  `dsh-upstream-skills`, `dsh-cli-account`, and `dsh-deepseek-auth`.
- New tool packages / names found in `0.3.0-rc.4`:
  - `dsh-cua`: `cua_run_code` (runs arbitrary TypeScript against global `cua`
    and hooks `tools/execute` for held-input cleanup).
  - `dsh-cua-mcp`: `cua_get_api_reference`, `cua_reset`.
  - `dsh-tool-document`: `document_render`, `document_convert`,
    `document_recalculate`.
  - `dsh-tool-exec-host`: `list_host`, `change_host` (switches target host,
    e.g., SSH via `dsh-exec-host-ssh`, for subsequent tool calls).
  - `dsh-tool-session-control`: `session_send_message`.
- `dsh-tools` still gates registered tools through `tools/pre-execute` and
  guards (only `UNKNOWN_TOOL` fails before `tools/pre-execute`).
- Policy/mutation impact in [jev-bridge.mjs](../bridge/jev-bridge.mjs):
  - `cua_run_code` does not match `isShell`, `FS_SEARCH_TOOLS`, `EDIT_TOOLS`,
    or `WRITE_NAME`, so `localDenyDetail` does not inspect its TypeScript body;
    `readOnlyToolName` returns `false`, so it is conservatively treated as a
    possible mutator.
  - `change_host` can reroute later tool calls to a remote host; keep it out of
    unreviewed allow-lists and audit its runtime behavior before enabling
    `dsh-tool-exec-host`.
  - `document_render`, `document_convert`, `document_recalculate`,
    `cua_reset`, and `session_send_message` are conservatively treated as
    non-read-only; `cua_get_api_reference` and `list_host` match read-only
    prefixes/infixes.
- Remaining runtime step after upgrading `dsh`: run
  `eval/runtime_policy_probe.mjs` and `eval/runtime_probe.mjs` against the
  upgraded binary and inspect live tool lists for headless and TUI profiles.

### 2. `compactPressure` and `tool-result-pruner` — **NOT fixed yet**

- In `dsh-compaction-basic/lib/index.js` (`compactPressure`, lines 999–1004),
  `0.3.0-rc.4` still calls `prune.pruneSession(agent.session)`, re-measures,
  and returns `null` early if `measurement.totalTokens < spec.thresholdTokens`.
- **Action:** keep `pruner.thresholdChars = 1_000_000_000` in
  [scripts/dsh-jev-launcher.py](../scripts/dsh-jev-launcher.py) until upstream
  removes the prune-only early exit.

### 3. `retainTokens` and `pi-ai` image token counting — **Fixed in `0.3.0-rc.4`**

- `@earendil-works/pi-ai` moved from `1.8.0` to `1.10.0`.
- `dsh-llm-pi-ai` now implements `imageRequestPricing()` / `priceImages()`
  (absent in `0.2.2-rc.5`) using
  `estimateTextAndImageContentTokens([{ type: "image", mimeType: "image/png", data: "" }])`
  (`Math.ceil(4800 / 3.5) = 1372` visual tokens per retained image, `0` when
  offloaded or text-only).
- `dsh-token-meter` bumped `contextBreakdown` `stateVersion` from `6` to `7`
  and now sums every surviving system message rather than only the last one.
- **Action:** after upgrading global `dsh`, re-run
  `research/capture_dsh_image_context.mjs` / `research/test_image_context.mjs`
  and a real image compaction probe before raising `retainTokens` above
  `36000` (and updating `expected_compaction` in
  [scripts/jev-launcher-test.py](../scripts/jev-launcher-test.py)).

### 4. `liangshen` compatibility — **Keep for now**

- `dsh-tool-subagent-control` in `0.3.0-rc.4` still does not export
  `./list-agents`.
- `@deepseek-harness-tui/dsh-tui` latest on npm is still `0.21.3` (`0.22.0`
  is not released yet).
- **Action:** keep the `liangshen` branch in `tui_presets()` /
  `preset_config()` inside [scripts/dsh-jev-launcher.py](../scripts/dsh-jev-launcher.py)
  until `dsh-tui 0.22.0` removes `presets/liangshen/agent.cordis.yml`.

### 5. Local environment cleanup

- `~/.codex/skills/orchestrate-agents/` updated for `0.2.2` on 2026-12-20.
- After a couple of successful `dsh-jev` runs on the shared profile layout,
  remove `~/.dsh/jev-profiles-backup.*`.
