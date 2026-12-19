# jev-proxy

A local supervisor for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)
(DSH). It streams requests to OpenCode Go, blocks unsafe tool calls locally,
and lets [Jev](https://openrouter.ai/docs/guides/community/jev) review plans
and results at specific checkpoints.

For example, if the agent runs tests and then edits the code, the old test
result can no longer prove the change works. With automatic diagnostics on,
`/jev status` shows which requirements still need evidence.

[Quick start](#quick-start) · [Configuration](config.example.toml) · [Changelog](CHANGELOG.md)

## Quick start

Tested on Linux with Node 24.22.3, DSH 0.3.0-rc.2 and dsh-tui 0.21.3.
See the [compatibility notes](docs/dsh-0.3.0-audit.md) before upgrading DSH.

1. Install a C toolchain, Rust (CI uses 1.95.0) and Python 3. The launcher
   expects `~/.local/bin/dsh` and the DSH profiles you want to use.
   Include `~/.local/bin` in your `PATH`.
2. Provide `OPENCODE_GO_API_KEY` and `OPENROUTER_API_KEY` in the environment
   or in private files named `opencode-go-api-key` and `openrouter-api-key`
   under `~/.config/dsh/`. The 0.2.2 launcher reads both keys at startup,
   even though the default proxy route uses only OpenCode Go.
3. Start an HTTP proxy at `http://127.0.0.1:1080` or set
   `DSH_JEV_UPSTREAM_PROXY`. All worker and judge traffic goes through it.
   If it fails, requests fail closed.

Close running `dsh-jev` and `jev-proxy` sessions, then run from the checkout.

```sh
scripts/install-local.sh    # builds, installs under ~/.local and runs dsh-jev --check
dsh-jev tui
```

For a single task, run `dsh-jev headless "Review the latest diff"`.
Use `dsh-jev tui --github` only in trusted workspaces. It gives session
tools access to your host GitHub CLI account, including write permissions.

## What runs by default?

The proxy starts in `shadow` mode. It logs verdicts and streams worker
responses unchanged. Local safety checks stay active even after `/jev off`.
Per-turn judging and automatic diagnostics are off by default.

Edit [`~/.config/dsh/jev.toml`](config.example.toml) and restart `dsh-jev`.

| Goal | Setting |
| --- | --- |
| Choose the worker | `worker_model` and `reasoning_effort` |
| Extend local protections | `blocked_paths` and `blocked_commands` |
| Require plan approval for complex tasks | `workflow_mode = "staged"` |
| Review every turn | `per_turn_judge = true` with `mode = "advisory"` for notes or `"enforce"` for corrections |

Host rules match absolute paths and literal commands. They do not resolve
symlinks. When upgrading, add any machine-specific rules you rely on.

## Automatic DSH diagnostics

To track requirements, plans and evidence without judging every turn,
set these top-level values in `jev.toml`.

```toml
workflow_mode = "advisory"
automatic_diagnostics = true
per_turn_judge = false
```

Use `/jev status` to inspect evidence and `/jev reset` to clear the current
checkpoint. After a restart, continue in the same session and run a fresh
check. A restored verdict records earlier work.

**Privacy.** Task text and selected observations can reach the judge.
Redaction is best effort. The bridge sends up to 24 observations within
a 24,000-byte budget. Checkpoints in `~/.local/state/dsh-jev/diagnostics`
can retain goals and plans indefinitely. The worker runs as your user and
can read them. Keep secrets out of prompts and use `/jev off` before
sensitive tasks to disable automatic diagnostics.

## Jev transport

The default Decisions route uses `jev-1.14` on OpenCode Go.
`decisions_route = "openrouter"` selects `typesafe/jev-1.14` on OpenRouter.
Decisions never switch providers on failure. See the [route settings](config.example.toml)
for model overrides, timeouts and optional document review fallback.

## Verdict diagnostics

Inspect `$XDG_STATE_HOME/jev-proxy/verdicts.jsonl` (default
`~/.local/state/jev-proxy/verdicts.jsonl`). Compare `raw_action` with
`action` to see what the judge suggested and what the proxy actually did.
Use `session_id` and `agent_id` to isolate a run.

## Further reading

- [Deployment, evaluation results and limitations](docs/dsh-jev-deployment-current.md)
- [Safety boundaries](docs/threat-model.md) and [permissions](docs/permission-architecture.md)
- [v0.2.2 API reference](https://github.com/SSSHHHTTTUUUR/jev-proxy/blob/v0.2.2/README.md#active-steering) and [verdict fields](https://github.com/SSSHHHTTTUUUR/jev-proxy/blob/v0.2.2/README.md#secrets)
- [Build and test commands](.github/workflows/ci.yml)
