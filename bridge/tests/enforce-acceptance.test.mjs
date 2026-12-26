import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { apply } from "../witness-bridge.mjs";

function makeCtx() {
  const hooks = new Map();
  const tools = new Map();
  const commands = new Map();
  return {
    hooks, toolsMap: tools, commandsMap: commands,
    tools: {
      guard() {},
      register(def, opts) { tools.set(def.name, { def, opts }); return () => tools.delete(def.name); },
    },
    commands: { register(def) { commands.set(def.name, def); } },
    on(event, handler) { hooks.set(event, handler); },
  };
}

function makeAgent(id = "enforce-worker") {
  return { id, session: { id }, steered: [], steer(msg) { this.steered.push(msg); } };
}

const ROOT_CWD = process.cwd();

async function setupEnv(t) {
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "witness-enforce-ws-")));
  const diagDir = mkdtempSync(join(tmpdir(), "witness-enforce-diag-"));
  const prevDiag = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  process.chdir(workspace);
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = diagDir;
  t.after(() => {
    process.chdir(ROOT_CWD);
    if (prevDiag === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = prevDiag;
    rmSync(workspace, { recursive: true, force: true });
    rmSync(diagDir, { recursive: true, force: true });
  });
  return workspace;
}

test("enforce_explicit calls /witness/accept before local precheck and /witness/diagnose, and respects continuation_allowed", async (t) => {
  const workspace = await setupEnv(t);
  const calls = [];
  let acceptMode = "continue";

  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    calls.push({ path, body });
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "experimental-review",
        experimental_review: true,
        automatic_diagnostics: true,
        acceptance_mode: "enforce_explicit",
      });
    }
    if (path === "/witness/accept") {
      if (acceptMode === "continue") {
        return Response.json({
          enforced: true,
          acceptance_mode: "enforce_explicit",
          contract_id: "c1",
          contract_revision: 1,
          status: "incomplete",
          blocking: { total: 1, satisfied: 0 },
          remaining: [{ id: "tests", status: "unresolved", reason: "missing_evidence", blocking: true }],
          required_checks: [{
            goal_id: "tests",
            phase: "post_edit",
            verifier_kind: "test",
            required_scope: "filtered",
            require_non_zero_tests: true,
            matcher: { package: "pkg", target_kind: "test", target: "smoke", cwd_rel: "sub" },
            reason: "missing_evidence",
          }],
          semantic_calls: 0,
          continuations_used: 1,
          continuation_allowed: true,
        });
      }
      if (acceptMode === "stop") {
        return Response.json({
          enforced: true,
          acceptance_mode: "enforce_explicit",
          contract_id: "c1",
          contract_revision: 1,
          status: "incomplete",
          blocking: { total: 1, satisfied: 0 },
          remaining: [{ id: "tests", status: "unresolved", reason: "missing_evidence", blocking: true }],
          required_checks: [],
          semantic_calls: 0,
          continuations_used: 1,
          continuation_allowed: false,
        });
      }
      return new Response("conflict", { status: 409 });
    }
    if (path === "/witness/diagnose") {
      if (body?.kind === "triage") return Response.json({ status: "ready", requirements: ["Run node --test"] });
      throw new Error("legacy /witness/diagnose must not be called when enforced: true or errored");
    }
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker = makeAgent();
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Fix code and run tests." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  // 1. continuation_allowed: true -> steers once citing remaining & required_checks.
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.filter((c) => c.path === "/witness/accept").length, 1);
  assert.equal(calls.filter((c) => c.path === "/witness/diagnose" && c.body?.kind === "acceptance").length, 0);
  assert.equal(worker.steered.length, 1);
  const steerText = JSON.stringify(worker.steered[0]);
  assert.match(steerText, /run_check tests/);
  assert.match(steerText, /non_zero_tests=true/);
  assert.match(steerText, /pkg=pkg/);
  assert.match(steerText, /target_kind=test/);
  assert.match(steerText, /target=smoke/);
  assert.match(steerText, /cwd=sub/);
  assert.match(steerText, /missing_evidence/);

  // 2. continuation_allowed: false -> stops cleanly without steering again.
  acceptMode = "stop";
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.filter((c) => c.path === "/witness/accept").length, 2);
  assert.equal(worker.steered.length, 1);

  // Reset task.finished via a new turn and verify 409/error fails closed without /witness/diagnose.
  acceptMode = "error";
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Second task." }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.filter((c) => c.path === "/witness/diagnose" && c.body?.kind === "acceptance").length, 0);
  assert.equal(worker.steered.length, 1);
});

test("enforce_explicit with enforced=false falls back to legacy flow without duplicate report_submitted", async (t) => {
  const workspace = await setupEnv(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    calls.push({ path, body });
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "experimental-review",
        experimental_review: true,
        automatic_diagnostics: true,
        acceptance_mode: "enforce_explicit",
      });
    }
    if (path === "/witness/accept") {
      return Response.json({ enforced: false, acceptance_mode: "enforce_explicit", reason: "no_explicit_contract" });
    }
    if (path === "/witness/diagnose") {
      if (body?.kind === "triage") return Response.json({ status: "ready", requirements: ["Run tests"] });
      return Response.json({ status: "verified", summary: "ok", items: [] });
    }
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker = makeAgent("fallback-worker");
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Ad-hoc task." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.filter((c) => c.path === "/witness/accept").length, 1);
  // With no explicit contract, experimental_review's existing path runs (local_precheck -> /witness/evaluate).
  const evalCalls = calls.filter((c) => c.path === "/witness/evaluate");
  assert.equal(evalCalls.length, 1);
  assert.equal(evalCalls[0].body.evaluation_source, "local_precheck");
  const reports = calls.filter((c) => c.path === "/witness/events" && c.body?.type === "report_submitted");
  assert.equal(reports.length, 1);
});

test("enforce_explicit enforces even when workflow_mode is off (no triage call)", async (t) => {
  const workspace = await setupEnv(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    calls.push({ path, body });
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "off",
        experimental_review: false,
        automatic_diagnostics: false,
        acceptance_mode: "enforce_explicit",
      });
    }
    if (path === "/witness/accept") {
      return Response.json({
        enforced: true,
        acceptance_mode: "enforce_explicit",
        contract_id: "off-wf",
        contract_revision: 1,
        status: "accepted",
        blocking: { total: 1, satisfied: 1 },
        remaining: [],
        required_checks: [],
        semantic_calls: 0,
        continuations_used: 0,
        continuation_allowed: false,
      });
    }
    if (path === "/witness/diagnose") throw new Error("/witness/diagnose must not run");
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker = makeAgent("wf-off-worker");
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Run explicit contract." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.filter((c) => c.path === "/witness/accept").length, 1);
  assert.equal(calls.filter((c) => c.path === "/witness/diagnose").length, 0);
  assert.equal(worker.steered.length, 0);
});

test("enforce_explicit awaits turn-stopping in TUI, trims oversized payloads, fails closed on history_lost and invalid 200", async (t) => {
  const workspace = await setupEnv(t);
  const prevBackend = process.env.DSH_TUI_BACKEND;
  process.env.DSH_TUI_BACKEND = "dsh";
  t.after(() => {
    if (prevBackend === undefined) delete process.env.DSH_TUI_BACKEND;
    else process.env.DSH_TUI_BACKEND = prevBackend;
  });

  const seenAccepts = [];
  let failEvents = true;
  let eventResponse = () => (failEvents ? new Response("err", { status: 500 }) : Response.json({}));
  let acceptReply = () => Response.json({
    enforced: true,
    status: "accepted",
    remaining: [],
    required_checks: [],
    continuations_used: 0,
    continuation_allowed: false,
  });

  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "off",
        experimental_review: false,
        automatic_diagnostics: false,
        acceptance_mode: "enforce_explicit",
      });
    }
    if (path === "/witness/events") {
      return eventResponse();
    }
    if (path === "/witness/accept") {
      const raw = init.body || "";
      seenAccepts.push({ bytes: Buffer.byteLength(raw, "utf8"), body: JSON.parse(raw) });
      return acceptReply();
    }
    if (path === "/witness/diagnose") throw new Error("must not call /witness/diagnose");
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "dsh-tui" },
  });
  const worker = makeAgent("tui-enforce-worker");
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  // Oversized escaped quotes in goal push raw size above 64 KiB unless bounded.
  const hugeGoal = `"`.repeat(4000) + "я".repeat(2000);
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: hugeGoal }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  const ret = hook("agent/turn-stopping", { agent: worker });
  assert.ok(ret && typeof ret.then === "function", "TUI enforce_explicit must await turn-stopping");
  await ret;
  assert.equal(seenAccepts.length, 1);
  assert.ok(seenAccepts[0].bytes <= 60 * 1024, `payload too large: ${seenAccepts[0].bytes}`);
  assert.equal(seenAccepts[0].body.history_lost, true);

  // Invalid HTTP 200 shape ({}) fails closed instead of bypassing.
  failEvents = false;
  acceptReply = () => Response.json({});
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Next task." }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  await hook("agent/turn-stopping", { agent: worker });
  assert.equal(seenAccepts.length, 2);

  // HTTP 507 from Ledger::new() ("snapshot capacity exhausted") must not suppress history_lost.
  eventResponse = () => new Response("snapshot capacity exhausted", { status: 507 });
  acceptReply = () => Response.json({
    enforced: true,
    status: "blocked",
    remaining: [],
    required_checks: [],
    continuations_used: 0,
    continuation_allowed: false,
  });
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Snapshot cap task." }],
    step: 1,
    turn: 3,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  await hook("agent/turn-stopping", { agent: worker });
  assert.equal(seenAccepts.length, 3);
  assert.equal(seenAccepts[2].body.history_lost, true);
});

test("pinned task_id survives steering/new turns and local reminders cannot short-circuit turn-stopping", async (t) => {
  const workspace = await setupEnv(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    calls.push({ path, body });
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "off",
        experimental_review: false,
        automatic_diagnostics: false,
        acceptance_mode: "enforce_explicit",
        run_id: "run-pin-1",
        has_run_contract: true,
      });
    }
    if (path === "/witness/run-bind") {
      return Response.json({
        run_id: "run-pin-1",
        task_id: "run-pinned-abc",
        contract_id: "c-pin",
        contract_revision: 1,
        bound: true,
      });
    }
    if (path === "/witness/accept") {
      return Response.json({
        enforced: true,
        acceptance_mode: "enforce_explicit",
        contract_id: "c-pin",
        contract_revision: 1,
        status: "accepted",
        blocking: { total: 1, satisfied: 1 },
        remaining: [],
        required_checks: [],
        semantic_calls: 0,
        continuations_used: 0,
        continuation_allowed: false,
      });
    }
    if (path === "/witness/diagnose") throw new Error("must not call /witness/diagnose");
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: true,
    runId: "run-pin-1",
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker = makeAgent("pin-worker");
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  // Turn 1 binds once and records task_started with pinned task_id.
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Fix bug and verify tests." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  // Steering / clarification on turn 2 must keep the pinned task_id without re-binding or duplicating task_started.
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Also keep API compatible." }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  // Turn stopping goes straight to POST /witness/accept with pinned task_id (no local reminder steer).
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(calls.filter((c) => c.path === "/witness/run-bind").length, 1);
  const starts = calls.filter((c) => c.path === "/witness/events" && c.body?.type === "task_started");
  assert.equal(starts.length, 1);
  assert.equal(starts[0].body.task_id, "run-pinned-abc");
  const accepts = calls.filter((c) => c.path === "/witness/accept");
  assert.equal(accepts.length, 1);
  assert.equal(accepts[0].body.task_id, "run-pinned-abc");
  assert.equal(worker.steered.length, 0);
});

test("expected enforce_explicit fails closed on /witness/config mismatch, failure, or run-bind 409", async (t) => {
  const workspace = await setupEnv(t);
  for (const scenario of ["mismatch", "config_down", "bind_409"]) {
    const calls = [];
    t.mock.method(globalThis, "fetch", async (url) => {
      const path = new URL(url).pathname;
      calls.push(path);
      if (path === "/witness/config") {
        if (scenario === "config_down") return new Response("down", { status: 500 });
        return Response.json({
          workflow_mode: "experimental-review",
          experimental_review: true,
          automatic_diagnostics: true,
          acceptance_mode: scenario === "mismatch" ? "shadow" : "enforce_explicit",
          run_id: `run-${scenario}`,
          has_run_contract: scenario === "bind_409",
        });
      }
      if (path === "/witness/run-bind") return new Response("stolen", { status: 409 });
      if (path === "/witness/diagnose") throw new Error(`${scenario}: must never call /witness/diagnose`);
      return Response.json({});
    });
    const ctx = makeCtx();
    apply(ctx, {
      baseURL: "http://127.0.0.1:9999",
      controlToken: "fixture",
      verificationReminders: true,
      runId: `run-${scenario}`,
      expectedAcceptanceMode: "enforce_explicit",
      hasRunContract: scenario === "bind_409",
      host_policy: { workspace_root: workspace },
      metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
    });
    const worker = makeAgent(`fc-${scenario}`);
    const hook = (name, ...args) => ctx.hooks.get(name)(...args);
    await hook("agent/pre-step", {
      agent: worker,
      messages: [{ source: { kind: "user" }, content: "Fix code." }],
      step: 1,
      turn: 1,
    }, () => ({ kind: "enter", messages: [] }));
    await new Promise((resolve) => setImmediate(resolve));
    await hook("agent/turn-stopping", { agent: worker });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(calls.filter((p) => p === "/witness/diagnose").length, 0, scenario);
    assert.equal(calls.filter((p) => p === "/witness/accept").length, 0, scenario);
    assert.equal(worker.steered.length, 0, scenario);
    t.mock.restoreAll();
  }
});

test("cross-run checkpoint does not leak pinnedTaskId and config/bind gaps fail closed", async (t) => {
  const workspace = await setupEnv(t);
  // Seed checkpoint from run-1.
  let boundRun = "run-1";
  let configReply = () => Response.json({
    workflow_mode: "off",
    acceptance_mode: "enforce_explicit",
    run_id: boundRun,
    has_run_contract: true,
  });
  let bindReply = (rid) => Response.json({
    run_id: rid,
    task_id: `task-${rid}`,
    contract_id: "c",
    contract_revision: 1,
    bound: true,
  });
  const seenAcceptTaskIds = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    if (path === "/witness/config") return configReply();
    if (path === "/witness/run-bind") return bindReply(body.run_id);
    if (path === "/witness/accept") {
      seenAcceptTaskIds.push(body.task_id);
      return Response.json({
        enforced: true, status: "accepted", remaining: [], required_checks: [],
        continuations_used: 0, continuation_allowed: false,
      });
    }
    if (path === "/witness/diagnose") throw new Error("must not call /witness/diagnose");
    return Response.json({});
  });

  const makeRun = async (id, extraCfg = {}) => {
    const ctx = makeCtx();
    apply(ctx, {
      baseURL: "http://127.0.0.1:9999",
      controlToken: "fixture",
      verificationReminders: true,
      host_policy: { workspace_root: workspace },
      metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
      ...extraCfg,
    });
    const worker = makeAgent("reuse-worker");
    await ctx.hooks.get("agent/pre-step")({
      agent: worker,
      messages: [{ source: { kind: "user" }, content: `Goal for ${id}` }],
      step: 1,
      turn: 1,
    }, () => ({ kind: "enter", messages: [] }));
    await new Promise((r) => setImmediate(r));
    await ctx.hooks.get("agent/turn-stopping")({ agent: worker });
    await new Promise((r) => setImmediate(r));
    return worker;
  };

  // Run 1 pins task-run-1; Run 2 must bind task-run-2 (not reuse task-run-1).
  await makeRun("run-1", { runId: "run-1", expectedAcceptanceMode: "enforce_explicit", hasRunContract: true });
  boundRun = "run-2";
  await makeRun("run-2", { runId: "run-2", expectedAcceptanceMode: "enforce_explicit", hasRunContract: true });
  assert.deepEqual(seenAcceptTaskIds, ["task-run-1", "task-run-2"]);

  // Run 3 without runId must not reuse run-2's pinnedTaskId from checkpoint.
  configReply = () => Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit" });
  await makeRun("no-run");
  assert.equal(seenAcceptTaskIds.length, 3);
  assert.notEqual(seenAcceptTaskIds[2], "task-run-2");

  // Missing run_id in /witness/config with hasRunContract=true fails closed.
  configReply = () => Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit", has_run_contract: true });
  await makeRun("missing-rid", { runId: "run-miss", expectedAcceptanceMode: "enforce_explicit", hasRunContract: true });
  assert.equal(seenAcceptTaskIds.length, 3);

  // Invalid /witness/run-bind 200 shape (missing task_id) fails closed.
  configReply = () => Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit", run_id: "run-bad200", has_run_contract: true });
  bindReply = () => Response.json({ run_id: "run-bad200", bound: true });
  await makeRun("bad-200", { runId: "run-bad200", expectedAcceptanceMode: "enforce_explicit", hasRunContract: true });
  assert.equal(seenAcceptTaskIds.length, 3);

  // Mid-run enforce_explicit (no --contract-file) skips local reminder steer before /witness/accept.
  configReply = () => Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit" });
  const wMid = await makeRun("mid-run");
  assert.equal(seenAcceptTaskIds.length, 4);
  assert.equal(wMid.steered.length, 0);
});

test("pinned task preserves deliveryFailed across clarification turn, emits turn_started, and binds new run_id on continue", async (t) => {
  const workspace = await setupEnv(t);
  const events = [];
  const accepts = [];
  const binds = [];
  let dropNextEvents = false;
  let currentRun = "run-loss-1";

  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "off",
        acceptance_mode: "enforce_explicit",
        run_id: currentRun,
        has_run_contract: true,
      });
    }
    if (path === "/witness/run-bind") {
      binds.push(body.run_id);
      return Response.json({
        run_id: body.run_id,
        task_id: `task-${body.run_id}`,
        contract_id: "c-loss",
        contract_revision: 1,
        bound: true,
      });
    }
    if (path === "/witness/events") {
      events.push(body);
      if (dropNextEvents) return new Response("network loss", { status: 503 });
      return Response.json({ ok: true });
    }
    if (path === "/witness/accept") {
      accepts.push(body);
      return Response.json({
        enforced: true,
        status: body.history_lost ? "incomplete" : "accepted",
        remaining: [],
        required_checks: [],
        continuations_used: 0,
        continuation_allowed: false,
      });
    }
    return Response.json({});
  });

  const statusFile = join(workspace, "..", `witness-status-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  t.after(() => { try { rmSync(statusFile, { force: true }); } catch {} });
  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: true,
    statusFile,
    runId: "run-loss-1",
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker = makeAgent("loss-worker");
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);

  // Turn 1: bind + deliver Pass event.
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Fix code and run tests." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));

  // Simulate two failed event deliveries (Fail check_started + check_finished) during turn 1.
  ctx.get = (name) => ({
    sandboxPolicy: { resolve: () => ({ mode: "workspace-write", workspaceRoot: workspace }) },
    sandbox: { confine: (argv) => argv },
    subprocess: {
      spawn() {
        const stdout = new PassThrough();
        const stderr = new PassThrough();
        stdout.end();
        stderr.end("fail\n");
        const done = Promise.resolve({ exitCode: 1, signal: null });
        return { stdout, stderr, done, terminate() {}, waitForExit() { return done; } };
      },
    },
  })[name];
  dropNextEvents = true;
  const runCheck = ctx.toolsMap.get("run_check").def;
  const execFail = {
    callId: "fail-1",
    name: "run_check",
    arguments: { program: "node", args: ["--test"], workdir: workspace },
    agent: worker,
    session: worker.session,
    workingDirectory: workspace,
  };
  await hook("tools/execute", execFail, () => Promise.resolve({}));
  const resFail = await runCheck.execute(execFail.arguments, execFail);
  await hook("tools/result", execFail, { status: "completed", value: resFail });
  await new Promise((r) => setImmediate(r));

  // Turn 2 clarification arrives on the same pinned task while deliveryFailed is true.
  // With dropNextEvents still true, turn_started cannot be confirmed: pre-step MUST
  // reject, statusFile MUST latch infrastructure_error, and turn-stopping MUST fail
  // closed without calling /witness/accept.
  const step2 = await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Clarification: keep formatting intact." }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));

  assert.equal(step2?.kind, "reject");
  assert.equal(step2?.reason, "turn_start_unavailable");
  const turnEvents = events.filter((e) => e.type === "turn_started" && e.task_id === "task-run-loss-1");
  assert.equal(turnEvents.length, 1);
  assert.equal(turnEvents[0].history_lost, true);
  const latched = JSON.parse(readFileSync(statusFile, "utf8"));
  assert.equal(latched.status, "infrastructure_error");
  assert.equal(latched.run_id, "run-loss-1");

  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((r) => setImmediate(r));
  assert.equal(accepts.length, 0);

  // Subsequent launch with a new run_id receiving "continue" must NOT skip /witness/run-bind.
  currentRun = "run-loss-2";
  const ctx2 = makeCtx();
  apply(ctx2, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: true,
    runId: "run-loss-2",
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const worker2 = makeAgent("loss-worker");
  await ctx2.hooks.get("agent/pre-step")({
    agent: worker2,
    messages: [{ source: { kind: "user" }, content: "continue" }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(binds, ["run-loss-1", "run-loss-2"]);
});

test("turn_started recovery with history_lost enters turn and failed rerun on 503 latches fault", async (t) => {
  const workspace = await setupEnv(t);
  const statusRecover = join(workspace, "..", `witness-recover-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  const statusRerun = join(workspace, "..", `witness-rerun-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  t.after(() => {
    try { rmSync(statusRecover, { force: true }); } catch {}
    try { rmSync(statusRerun, { force: true }); } catch {}
  });
  const failingServices = {
    sandboxPolicy: { resolve: () => ({ mode: "workspace-write", workspaceRoot: workspace }) },
    sandbox: { confine: (argv) => argv },
    subprocess: {
      spawn() {
        const stdout = new PassThrough();
        const stderr = new PassThrough();
        stdout.end();
        stderr.end("fail\n");
        const done = Promise.resolve({ exitCode: 1, signal: null });
        return { stdout, stderr, done, terminate() {}, waitForExit() { return done; } };
      },
    },
  };

  let dropEvents = false;
  let dropAccept = false;
  let activeRun = "run-recover-1";
  const accepts = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    if (path === "/witness/config") {
      return Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit", run_id: activeRun, has_run_contract: true });
    }
    if (path === "/witness/run-bind") {
      return Response.json({ run_id: body.run_id, task_id: `task-${body.run_id}`, contract_id: "c-503", contract_revision: 1, bound: true });
    }
    if (path === "/witness/events") {
      if (dropEvents) return new Response("unavailable", { status: 503 });
      return Response.json({ ok: true });
    }
    if (path === "/witness/accept") {
      if (dropAccept) return new Response("unavailable", { status: 503 });
      accepts.push(body);
      return Response.json({
        enforced: true,
        status: body.history_lost ? "incomplete" : "accepted",
        remaining: [],
        required_checks: [],
        continuations_used: 0,
        continuation_allowed: false,
      });
    }
    return Response.json({});
  });

  // Case 1: event lost during turn 1, then connection recovers before turn 2 turn_started.
  const ctx1 = makeCtx();
  ctx1.get = (name) => failingServices[name];
  apply(ctx1, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    statusFile: statusRecover,
    runId: activeRun,
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const w1 = makeAgent("recover-worker");
  const h1 = (name, ...args) => ctx1.hooks.get(name)(...args);
  await h1("agent/pre-step", { agent: w1, messages: [{ source: { kind: "user" }, content: "Initial task" }], step: 1, turn: 1 }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));
  dropEvents = true;
  const rc1 = ctx1.toolsMap.get("run_check").def;
  const exec1 = { callId: "r-fail-1", name: "run_check", arguments: { program: "node", args: ["--test"], workdir: workspace }, agent: w1, session: w1.session, workingDirectory: workspace };
  await h1("tools/execute", exec1, () => Promise.resolve({}));
  const res1 = await rc1.execute(exec1.arguments, exec1);
  await h1("tools/result", exec1, { status: "completed", value: res1 });
  await new Promise((r) => setImmediate(r));
  dropEvents = false;
  const step2 = await h1("agent/pre-step", { agent: w1, messages: [{ source: { kind: "user" }, content: "Try again" }], step: 1, turn: 2 }, () => ({ kind: "enter", messages: [] }));
  assert.equal(step2?.kind, "enter");
  await h1("agent/turn-stopping", { agent: w1 });
  await new Promise((r) => setImmediate(r));
  assert.equal(accepts.length, 1);

  // Case 2: failed rerun while both /witness/events and /witness/accept return 503.
  activeRun = "run-rerun-1";
  const ctx2 = makeCtx();
  ctx2.get = (name) => failingServices[name];
  apply(ctx2, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    statusFile: statusRerun,
    runId: activeRun,
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const w2 = makeAgent("rerun-worker");
  const h2 = (name, ...args) => ctx2.hooks.get(name)(...args);
  await h2("agent/pre-step", { agent: w2, messages: [{ source: { kind: "user" }, content: "Run tests" }], step: 1, turn: 1 }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));
  dropEvents = true;
  dropAccept = true;
  const rc2 = ctx2.toolsMap.get("run_check").def;
  const exec2 = { callId: "r-fail-2", name: "run_check", arguments: { program: "node", args: ["--test"], workdir: workspace }, agent: w2, session: w2.session, workingDirectory: workspace };
  await h2("tools/execute", exec2, () => Promise.resolve({}));
  const res2 = await rc2.execute(exec2.arguments, exec2);
  await h2("tools/result", exec2, { status: "completed", value: res2 });
  await h2("agent/turn-stopping", { agent: w2 });
  await new Promise((r) => setImmediate(r));
  const fault = JSON.parse(readFileSync(statusRerun, "utf8"));
  assert.equal(fault.status, "infrastructure_error");
  assert.equal(fault.run_id, "run-rerun-1");
});

test("resumed pinned task via continue confirms turn_started on both begin() and inject() paths", async (t) => {
  const workspace = await setupEnv(t);
  const statusFile = join(workspace, "..", `witness-resume-${Date.now()}-${Math.random().toString(16).slice(2)}.json`);
  t.after(() => { try { rmSync(statusFile, { force: true }); } catch {} });
  let dropEvents = false;
  const events = [];
  let turnStartCount = 0;

  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    if (path === "/witness/config") {
      return Response.json({ workflow_mode: "off", acceptance_mode: "enforce_explicit", run_id: "run-resume-1", has_run_contract: true });
    }
    if (path === "/witness/run-bind") {
      return Response.json({ run_id: body.run_id, task_id: "task-resume-1", contract_id: "c-res", contract_revision: 1, bound: true });
    }
    if (path === "/witness/events") {
      events.push(body);
      if (dropEvents) return new Response("unavailable", { status: 503 });
      if (body.type === "turn_started") turnStartCount += 1;
      return Response.json({ ok: true });
    }
    if (path === "/witness/accept") {
      return Response.json({ enforced: true, status: "accepted", remaining: [], required_checks: [], continuations_used: 0, continuation_allowed: false });
    }
    return Response.json({});
  });

  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    statusFile,
    runId: "run-resume-1",
    expectedAcceptanceMode: "enforce_explicit",
    hasRunContract: true,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  const agent = makeAgent("resume-worker");

  // Turn 1 binds, accepts, and persists checkpoint.
  await hook("agent/pre-step", {
    agent,
    messages: [{ source: { kind: "user" }, content: "Complete task" }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((r) => setImmediate(r));
  await hook("agent/turn-stopping", { agent });
  await new Promise((r) => setImmediate(r));

  // Dispose and resume via begin() with "continue": turn_started must be confirmed before returning enter.
  await hook("agent/disposed", { agent });
  const restoredA = makeAgent("resume-worker");
  const beginStep = await hook("agent/pre-step", {
    agent: restoredA,
    messages: [{ source: { kind: "user" }, content: "continue" }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  assert.equal(beginStep?.kind, "enter");
  assert.equal(turnStartCount, 1);

  // Dispose and resume via inject() with "continue" on a changed turn number (turn 3):
  // turn_started must still be emitted and confirmed before returning enter.
  await hook("agent/disposed", { agent: restoredA });
  const restoredC = makeAgent("resume-worker");
  const injectNewTurnStep = await hook("agent/pre-step", {
    agent: restoredC,
    messages: [],
    step: 1,
    turn: 3,
  }, () => ({ kind: "enter", messages: [{ source: { kind: "user" }, content: "continue" }] }));
  assert.equal(injectNewTurnStep?.kind, "enter");
  assert.equal(turnStartCount, 2);
  assert.equal(events.filter((e) => e.type === "turn_started").at(-1)?.turn, 3);

  // Dispose and resume via inject() with "continue" on another changed turn while /witness/events returns 503.
  await hook("agent/disposed", { agent: restoredC });
  dropEvents = true;
  const restoredB = makeAgent("resume-worker");
  const injectStep = await hook("agent/pre-step", {
    agent: restoredB,
    messages: [],
    step: 1,
    turn: 4,
  }, () => ({ kind: "enter", messages: [{ source: { kind: "user" }, content: "continue" }] }));
  assert.equal(injectStep?.kind, "reject");
  assert.equal(injectStep?.reason, "turn_start_unavailable");
  const latched = JSON.parse(readFileSync(statusFile, "utf8"));
  assert.equal(latched.status, "infrastructure_error");
  assert.equal(latched.error, "turn_start_unavailable");
  assert.ok(events.filter((e) => e.type === "turn_started").length >= 3);
});
