# ADR-001: Pre-finalization review and bounded continuation in the DSH bridge

Date: 2026-12-14
Status: Accepted only for opt-in `experimental-review`; the default and the
existing `advisory` path are unchanged. Base: `817f040`, reference DSH
`0.2.2-rc.5`.

## Context

Automatic supervision must check a completion candidate before the user treats
the turn as finished, while never growing an unbounded workflow loop. We
inspected the installed DSH agent loop and the existing bridge hooks instead of
assuming a pre-finalization API exists.

Facts observed in the installed runtime:

- `~/.local/lib/node_modules/@deepseek-ai/dsh/node_modules/@deepseek-ai/dsh-agent-loop/lib/index.js`
  - lines 698–710: `agent/pre-step` is a `dispatch.waterfall` that runs before
    a model request, not after the model has produced a final answer.
  - lines 780–811: after a step finishes, the driver awaits the serial
    `agent/turn-stopping` dispatch (804–807), then checks whether
    `inbox.nextStep` is non-empty (808–811). `agent.steer()` splices a message
    into that next-step inbox; when it is non-empty the loop continues
    instead of stopping.
  - lines 962–971: the assistant message is committed to the session before
    the turn-stopping dispatch runs.
- Bridge hooks already present in `bridge/home/tea/config/dsh/jev-bridge.mjs`:
  `agent/pre-step` (injects notices for the next model request) and
  `agent/turn-stopping` (finishes diagnostics; advisory/TUI path was
  deliberately non-blocking).
- `agent/turn-stopping` payload is `{agent, turn, signal}`; `agent.steer()` is
  a public agent API and was verified to be followed by the driver's next-step
  check.

Consequences:

1. `agent/pre-step` cannot revive a turn that has already stopped. Using it as
   a completion gate would only affect the next independent user turn (wrong
   timing and cross-turn interference).
2. `agent/turn-stopping` + `agent.steer()` can guarantee **one** additional
   model step. The bridge owns the bound: it increments a persisted
   `continuations` counter and only steers while `continuations < 1`.
3. There is no bridge hook that can reject or rewrite the already committed
   final assistant message. The bridge can make the next step fix the defect
   or disclose the limitation, and can record a verdict/limitation trace, but
   a non-cooperative model can still leave a misleading final message on the
   first stop. That residual risk is why the feature is experimental.

## Decision

For `workflow_mode=experimental-review` / `experimental_review=true`:

1. Run local deterministic verification first (tests/build/files/CI by SHA/
   artifacts/addressable evidence). Call Jev only for residual uncertainty,
   stale evidence, concrete structured violations, or changed plans.
2. At `agent/turn-stopping`, await `diagnostics.finish(agent)` before the
   driver checks the queue, so a fixable `failed`/`unverified` verdict can
   steer one continuation in both headless and TUI sessions.
3. Bound continuation to exactly one (`max_continuation = 1`): on a fixable
   defect with allowance left, set the notice, clear the pending-notice copy,
   call `agent.steer(...)`, increment `continuations`, and reset the task for
   the follow-up step. On the second stop the affected items are rechecked
   without any further steer and `limitation` is recorded.
4. If the verdict is `unavailable` or times out, do not steer: settle the
   task, record `limitation = review_unavailable: ...`, and let the turn end
   without blocking. If a defect persists after the allowed continuation,
   settle with `limitation = unresolved_after_1_continuations`.
5. Keep `advisory` behavior, manual `jev_*` tools, `staged` gates, local
   `enforce` policy, checkpoints and verdict logs untouched. The experimental
   mode is enabled only by explicit config/flag.

## Alternatives rejected

- **Gate in `agent/pre-step`**: too early for a completion candidate and
  cannot restart a stopped turn; would also leak state into unrelated turns.
- **Modify DSH core** to add a pre-finalization veto hook: no changes to the
  installed DSH packages are allowed, and it would break compatibility with
  the supported `0.2.2-rc.5` runtime.
- **Loop until all items verify**: unbounded automatic growth, the exact
  failure mode this change is meant to stop.
- **Block the turn indefinitely on judge latency**: fails closed on slow or
  unavailable models and harms interactive sessions; fail-open recording a
  limitation is safer than hanging.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Judge latency blocks turn-stopping (up to the 30 s client timeout) | Local prechecks/cache avoid most calls; fail-open `unavailable`; timeout is bounded; experimental only. Future: pass turn `signal` into the request and lower completion-check timeout. |
| Duplicate continuation after restart/reconnect | `continuations`, `limitation` and structured requirement specs are persisted in the task checkpoint and validated on load; task resume keeps the counter and the one-continuation bound. |
| Already-committed assistant text cannot be rewritten | The first continuation can fix the defect or state the limitation; traces/status/checkpoint always record the outcome. If DSH later exposes a pre-commit hook, migrate the check there. |
| TUI shows the first answer before the follow-up notice | Follow-up notice is visible in the transcript; `status` shows `limitation` and `continuations=n/1`; experimental only. |
| Headless teardown races async diagnostic posts | Experimental `turn-stopping` returns the finish promise so the driver awaits settlement; advisory preserves the old non-blocking behavior. |
| False completion/regression vs. deterministic checks | P3 harness compares B (deterministic only) with C (experimental review) and D (old automatic advisory) before any default promotion. |

## Compatibility and rollout

- No DSH package changes; relies on the public `agent/turn-stopping` and
  `agent.steer()` APIs observed in `0.2.2-rc.5`.
- Config: `experimental_review = true` with `workflow_mode = "advisory"` (or
  direct `workflow_mode = "experimental-review"` in a bridge config); the
  effective mode is reported and logged as `experimental-review`.
- Rollout gate: continue past experimental only if P3 paired evaluation shows
  a meaningful confirmed-success gain over B without a material increase in
  spoiled successes, false completions or cost per confirmed success.
- Follow-up work: pass cancellation signals to judge requests, add
  pre-commit hook support if DSH adds one, and measure continuation/timeout
  rates from diagnostic traces.
