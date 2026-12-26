import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { apply, buildCompactionAnchor } from "../witness-bridge.mjs";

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

function makeAgent(id = "goals-worker") {
  return { id, session: { id }, steered: [], steer(msg) { this.steered.push(msg); } };
}

const ROOT_CWD = process.cwd();

test("witness_goals is unconditionally registered, read-only, supports delta/full, and leaves evidence_funnel clean", async (t) => {
  const calls = [];
  const traces = [];
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "witness-goals-ws-")));
  const diagDir = mkdtempSync(join(tmpdir(), "witness-goals-diag-"));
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
  let goalsCallCount = 0;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    if (path === "/witness/config") {
      return Response.json({ workflow_mode: "experimental-review", experimental_review: true, automatic_diagnostics: true });
    }
    if (path === "/witness/diagnostic-event") {
      traces.push(JSON.parse(init.body));
      return Response.json({});
    }
    if (path === "/witness/goals") {
      goalsCallCount += 1;
      const body = JSON.parse(init.body);
      calls.push({ path, body, role: init.headers?.["x-witness-contract-role"] || init.headers?.get?.("x-witness-contract-role") });
      if (!body.full && goalsCallCount > 1) {
        return Response.json({
          task_id: body.task_id || "t1", contract_revision: 2, contract_source: "explicit",
          workspace_revision: 1, total: 2, satisfied: 1, proof_status: "incomplete",
          report_status: "not_applicable", status: "incomplete", delta: true, unchanged: true,
          snapshot_hash: "fnv1a128:abc", remaining: [], assumptions: [],
        });
      }
      return Response.json({
        task_id: body.task_id || "t1", contract_revision: 2, contract_source: "explicit",
        workspace_revision: 1, total: 2, satisfied: 1, proof_status: "incomplete",
        report_status: "not_applicable", status: "incomplete", delta: false, unchanged: false,
        snapshot_hash: "fnv1a128:abc",
        remaining: [{ id: "g-api", status: "unresolved", reason: "review_pending", blocking: true, invalidated_by: "contract_amended" }],
        assumptions: [{ id: "a-env", claim: "offline API_KEY=secret-token-xyz", status: "unverified", reason: "sandbox", affects_obligations: ["g-api"] }],
      });
    }
    if (path === "/witness/diagnose") {
      const body = JSON.parse(init.body);
      calls.push({ path, body });
      if (body.kind === "triage") return Response.json({ status: "ready", requirements: ["Run tests"] });
      return Response.json({ status: "unverified", items: [] });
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
  // Registered unconditionally (no `when` condition gating first model request).
  const registered = ctx.toolsMap.get("witness_goals");
  assert.ok(registered);
  assert.equal(registered.opts, undefined);
  assert.ok(ctx.toolsMap.has("run_check"));
  assert.ok(ctx.toolsMap.has("read_check_log"));

  const worker = makeAgent();
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Fix src/lib.rs and run tests." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  const first = await registered.def.execute({ full: true }, { agent: worker });
  assert.equal(first.delta, false);
  assert.equal(first.remaining.length, 1);
  assert.equal(first.remaining[0].invalidated_by, "contract_amended");
  assert.equal(calls.find((c) => c.path === "/witness/goals").role, "worker");

  const second = await registered.def.execute({ since_revision: 2, since_hash: "fnv1a128:abc" }, { agent: worker });
  assert.equal(second.delta, true);
  assert.equal(second.remaining.length, 0);

  // Calling witness_goals must not record anything in evidence_funnel.
  await hook("tools/result", { name: "witness_goals", agent: worker, arguments: {} }, { content: [], value: second, isError: false });

  // Also record one passing check so legacy finish() does not steer for empty evidence.
  const rcExec = { name: "run_check", agent: worker, arguments: { program: "node", args: ["--test"], workdir: workspace }, callId: "rc-goals" };
  await hook("tools/execute", rcExec, () => undefined);
  hook("tools/result", rcExec, {
    content: [{ type: "text", text: "node --test" }],
    isError: false,
    value: {
      check_id: "rc-goals-1", check_seq: 1, status: "passed", exit_code: 0, signal: null,
      output_tail: "ok", log_status: "complete", log_complete: true,
      workspace_revision: 0, start_revision: 0, end_revision: 0,
      verifier_kind: "test", verification_scope: "full", proof_eligible: true,
      freshness: "fresh", zero_tests: false, authorization: "allowed",
      normalized_invocation: { program: "node", args: ["--test"] }, workdir: workspace,
      cleanup_incomplete: false, process_spawned: true,
    },
  });

  // Compaction fetches FULL snapshot (never delta!) and scrubs secrets inside byte cap.
  const emitEvent = ctx.hooks.get("session/event");
  emitEvent(worker.session, { type: "compaction/start", data: { compactionId: "cmp-goals" } });
  emitEvent(worker.session, { type: "compaction/summary", data: { compactionId: "cmp-goals", summary: [{ type: "text", text: "sum" }] } });
  emitEvent(worker.session, { type: "compaction/end", data: { compactionId: "cmp-goals" } });
  const preStepRes = await hook("agent/pre-step", {
    agent: worker,
    messages: [],
    step: 2,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  const lastGoalCall = calls.filter((c) => c.path === "/witness/goals").at(-1);
  assert.equal(lastGoalCall.body.full, true);
  const anchorMsg = (preStepRes?.messages || []).at(-1);
  const anchorText = Array.isArray(anchorMsg?.content) ? anchorMsg.content.map((b) => b?.text || "").join("\n") : "";
  assert.match(anchorText, /Open obligations \(full snapshot rev=2\)/);
  assert.match(anchorText, /g-api: review_pending/);
  assert.match(anchorText, /Active assumptions:/);
  assert.doesNotMatch(anchorText, /secret-token-xyz/);
  assert.ok(Buffer.byteLength(anchorText, "utf8") <= 3500);

  // Turn stopping runs shadow goals without altering stop/steer behavior.
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise((resolve) => setImmediate(resolve));
  const funnel = JSON.parse(traces.find((e) => e.event === "evidence_funnel").detail);
  assert.equal(funnel.recorded, 1);
  assert.equal(funnel.current, 1);
  assert.equal(worker.steered.length, 0);
});

test("buildCompactionAnchor ignores delta goals snapshots and enforces 3500B cap", () => {
  const deltaAnchor = buildCompactionAnchor({
    compactionId: "c1",
    task: { goal: "Do work" },
    goals: {
      delta: true,
      contract_revision: 3,
      remaining: [{ id: "should-ignore", reason: "delta", blocking: true }],
      assumptions: [],
    },
  });
  assert.doesNotMatch(deltaAnchor.text, /should-ignore/);

  const hugeGoals = {
    delta: false,
    contract_revision: 4,
    remaining: Array.from({ length: 40 }, (_, i) => ({
      id: `goal-${i}`, reason: "missing_evidence", blocking: true,
    })),
    assumptions: Array.from({ length: 10 }, (_, i) => ({
      id: `asm-${i}`, claim: "sk-secret123456 " + "x".repeat(120), affects_obligations: [`goal-${i}`],
    })),
  };
  const capped = buildCompactionAnchor({ compactionId: "c2", task: { goal: "Big task" }, goals: hugeGoals });
  assert.ok(Buffer.byteLength(capped.text, "utf8") <= 3500);
  assert.doesNotMatch(capped.text, /sk-secret123456/);
  assert.match(capped.text, /\+30 more open obligations/);
  assert.match(capped.text, /\[goals truncated\]/);
  assert.match(capped.text, /Plan:/);
  assert.match(capped.text, /Confirmed evidence/);
});

test("witness_goals prevents cross-task cache poisoning, preserves agent scope in queueAnchor, and handles concurrent deliver()", async (t) => {
  let resolveSlow = null;
  const seenGoalsHeaders = [];
  const worker = { id: "agent-distinct-9", session: { id: "session-distinct-1" }, steered: [], steer(m) { this.steered.push(m); } };
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "witness-goals-race-ws-")));
  const diagDir = mkdtempSync(join(tmpdir(), "witness-goals-race-diag-"));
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

  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    if (path === "/witness/config") {
      return Response.json({ workflow_mode: "experimental-review", experimental_review: true, automatic_diagnostics: true });
    }
    if (path === "/witness/diagnose") {
      return Response.json({ status: "ready", requirements: ["Req"] });
    }
    if (path === "/witness/goals") {
      const body = JSON.parse(init.body);
      seenGoalsHeaders.push({
        agent: init.headers?.["x-witness-agent"] || init.headers?.get?.("x-witness-agent"),
        session: init.headers?.["x-witness-session"] || init.headers?.get?.("x-witness-session"),
        taskId: body.task_id,
      });
      await new Promise((resolve) => { resolveSlow = resolve; });
      return Response.json({
        task_id: body.task_id, contract_revision: 5, contract_source: "explicit",
        workspace_revision: 0, total: 1, satisfied: 0, proof_status: "incomplete",
        report_status: "not_applicable", status: "incomplete", delta: false, unchanged: false,
        snapshot_hash: "fnv1a128:race",
        remaining: [{ id: "g-refreshed", status: "unresolved", reason: "missing_evidence", blocking: true, invalidated_by: "" }],
        assumptions: [],
      });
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
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Initial task A" }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));

  const emitEvent = ctx.hooks.get("session/event");
  emitEvent(worker.session, { type: "compaction/start", data: { compactionId: "cmp-race" } });
  emitEvent(worker.session, { type: "compaction/summary", data: { compactionId: "cmp-race", summary: [{ type: "text", text: "sum" }] } });
  emitEvent(worker.session, { type: "compaction/end", data: { compactionId: "cmp-race" } });

  // queueAnchor must send the real agent.id, not session.id.
  assert.equal(seenGoalsHeaders.length, 1);
  assert.equal(seenGoalsHeaders[0].session, "session-distinct-1");
  assert.equal(seenGoalsHeaders[0].agent, "agent-distinct-9");

  // Fire two concurrent deliver() calls while /witness/goals is still in flight;
  // also replace task A with task B before resolving so task B stays unpoisoned.
  const d1 = hook("agent/pre-step", { agent: worker, messages: [], step: 2, turn: 1 }, () => ({ kind: "enter", messages: [] }));
  const d2 = hook("agent/pre-step", { agent: worker, messages: [], step: 3, turn: 1 }, () => ({ kind: "enter", messages: [] }));
  const d3 = hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Brand new task B" }],
    step: 1,
    turn: 2,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  resolveSlow();
  const [res1, res2] = await Promise.all([d1, d2, d3]);
  const text1 = (res1?.messages || []).flatMap((m) => m?.content || []).map((b) => b?.text || "").join("\n");
  const text2 = (res2?.messages || []).flatMap((m) => m?.content || []).map((b) => b?.text || "").join("\n");
  assert.match(text1, /g-refreshed/);
  assert.doesNotMatch(text2, /g-refreshed/);

  // Trigger compaction on task B with /witness/goals failing: task B must NOT carry task A's g-refreshed snapshot.
  t.mock.method(globalThis, "fetch", async (url) => {
    const path = new URL(url).pathname;
    if (path === "/witness/goals") return new Response("offline", { status: 503 });
    return Response.json({});
  });
  emitEvent(worker.session, { type: "compaction/start", data: { compactionId: "cmp-b" } });
  emitEvent(worker.session, { type: "compaction/summary", data: { compactionId: "cmp-b", summary: [{ type: "text", text: "sum-b" }] } });
  emitEvent(worker.session, { type: "compaction/end", data: { compactionId: "cmp-b" } });
  const resB = await hook("agent/pre-step", { agent: worker, messages: [], step: 2, turn: 2 }, () => ({ kind: "enter", messages: [] }));
  const textB = (resB?.messages || []).flatMap((m) => m?.content || []).map((b) => b?.text || "").join("\n");
  assert.doesNotMatch(textB, /g-refreshed/);
});
