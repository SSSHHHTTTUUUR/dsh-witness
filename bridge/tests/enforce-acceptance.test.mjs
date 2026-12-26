import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
    metadata: { bridge_version: "0.4.0", model: "deepseek-v4.1-flash", profile: "headless" },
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
    metadata: { bridge_version: "0.4.0", model: "deepseek-v4.1-flash", profile: "headless" },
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
    metadata: { bridge_version: "0.4.0", model: "deepseek-v4.1-flash", profile: "headless" },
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
    metadata: { bridge_version: "0.4.0", model: "deepseek-v4.1-flash", profile: "dsh-tui" },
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
