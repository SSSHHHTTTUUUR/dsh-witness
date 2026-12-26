import assert from "node:assert/strict";
import { test } from "node:test";
import {
  apply, buildCompactionAnchor, classifyAnchorEvidence,
} from "../witness-bridge.mjs";

function makeCtx() {
  const hooks = new Map();
  const commands = new Map();
  const tools = new Map();
  return {
    hooks,
    commandsMap: commands,
    tools: {
      guard() {},
      register(definition, options) {
        tools.set(definition.name, definition);
        return () => tools.delete(definition.name);
      },
    },
    commands: { register(definition) { commands.set(definition.name, definition); } },
    on(event, handler) { hooks.set(event, handler); },
  };
}

function makeAgent(id) {
  return {
    id,
    session: { id },
    steered: [],
    steer(message) { this.steered.push(message); },
  };
}

async function fixture(t, { flags = {}, telemetry = true, respond = null } = {}) {
  const worker = makeAgent("compaction-session");
  const other = makeAgent("compaction-other");
  const ctx = makeCtx();
  const traces = [];
  const diagnoses = [];
  const allCalls = [];
  const previousDir = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  if (telemetry) process.env.DSH_WITNESS_DIAGNOSTIC_DIR = "/tmp/witness-compaction-test-diagnostics";
  else delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  t.after(() => {
    if (previousDir === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = previousDir;
  });
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const pathname = new URL(url).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    allCalls.push({ pathname, body, headers: init?.headers });
    if (pathname === "/witness/config") {
      return Response.json({
        workflow_mode: "staged",
        automatic_diagnostics: false,
        ...flags,
      });
    }
    if (pathname === "/witness/diagnostic-event") {
      traces.push(body);
      return new Response(null, { status: 204 });
    }
    if (pathname === "/witness/diagnose") {
      diagnoses.push(body);
      if (typeof respond === "function") return Response.json(await respond(body));
      return Response.json({ status: "pass", items: [] });
    }
    return Response.json({});
  });
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    metadata: {
      bridge_version: "0.4.1",
      model: "deepseek-v4.1-flash",
      compaction: { thresholdRatio: 0.25, retainTokens: 36000, maxTokens: 16384 },
      profile: "headless",
    },
  });
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  const step = async (text = "", number = 1, subject = worker, turn = 1) => {
    const messages = text ? [{ source: { kind: "user" }, content: text }] : [];
    return hook("agent/pre-step", { agent: subject, messages, step: number, turn }, () => ({
      kind: "enter", messages,
    }));
  };
  const run = async (subject, name, args, text, value, isError = false) => {
    const exec = { name, agent: subject, arguments: args, callId: `call-${allCalls.length}-${name}` };
    await hook("tools/execute", exec, () => undefined);
    const result = { content: [{ type: "text", text }], value, isError };
    await hook("tools/post-execute", exec, result, async () => ({}));
    hook("tools/result", exec, result);
  };
  const event = (subject, type, seq, data) => {
    hook("session/event", subject.session, { type, seq, data });
  };
  const compact = (subject, id, baseSeq = 100, options = {}) => {
    event(subject, "compaction/prune", baseSeq, {
      shadowedRange: { start: 1, end: 20 },
      shadowedSeqs: [1, 2, 3],
      shadowedTokenCount: options.shadowedTokens ?? 1200,
    });
    event(subject, "tool/result", baseSeq + 1, {});
    event(subject, "compaction/start", baseSeq + 2, { compactionId: id, turn: 1 });
    event(subject, "compaction/summary", baseSeq + 3, {
      compactionId: id,
      summary: [{ type: "text", text: options.summaryText ?? "PRIVATE SUMMARY TEXT" }],
      rawOutput: { text: "PRIVATE RAW OUTPUT" },
      shadowedRange: { start: 1, end: 20 },
      shadowedSeqs: [1, 2, 3],
      shadowedTokenCount: options.shadowedTokens ?? 1200,
      provider: "test-provider",
      model: "test-model",
      maxTokens: 4096,
      usage: { inputTokens: 5000, cacheReadTokens: 20000, outputTokens: 300, totalTokens: 25300 },
    });
    event(subject, "user/message", baseSeq + 4, {
      source: { kind: "compact-checkpoint", compactionId: id },
      content: [{ type: "text", text: "PRIVATE CHECKPOINT TEXT" }],
    });
    event(subject, "compaction/end", baseSeq + 5, {
      compactionId: id,
      ...(options.error ? { error: options.error } : {}),
    });
  };
  await step("Initial goal", 0, worker, 1);
  await new Promise((resolve) => setImmediate(resolve));
  return { ctx, worker, other, hook, step, run, event, compact, traces, diagnoses, allCalls };
}

test("prune-only compaction emits telemetry and never queues an anchor", async (t) => {
  const f = await fixture(t);
  await f.step("Refactor the export path without changing behavior");
  f.event(f.worker, "compaction/prune", 10, {
    shadowedRange: { start: 1, end: 9 }, shadowedSeqs: [1, 2], shadowedTokenCount: 1000,
  });
  f.event(f.worker, "tool/result", 11, {});
  f.event(f.worker, "compaction/prune", 12, {
    shadowedRange: { start: 10, end: 12 }, shadowedSeqs: [10], shadowedTokenCount: 500,
  });
  f.event(f.worker, "tool/result", 13, {});
  f.event(f.worker, "image/offload", 13.5, { targets: [{}, {}] });
  f.event(f.worker, "assistant/message", 14, {
    message: { role: "assistant", content: [{ type: "text", text: "Continuing." }] },
    usage: { inputTokens: 200, outputTokens: 10, totalTokens: 210 },
  });
  await new Promise((resolve) => setImmediate(resolve));

  const pruneTraces = f.traces.filter(entry => entry.event === "compaction_prune_only");
  assert.equal(pruneTraces.length, 1);
  const trace = pruneTraces[0];
  assert.equal(trace.diagnostic_id, "compaction");
  assert.equal(trace.kind, "compaction");
  assert.equal(trace.trigger, "session_event");
  assert.match(trace.reason, /prunes=2 shadowed_tokens=1500/);
  assert.match(trace.detail, /first_seq=10 last_seq=12 offloads=2/);
  assert.equal(trace.metadata.compaction.retainTokens, 36000);
  const call = f.allCalls.find(entry => entry.pathname === "/witness/diagnostic-event");
  assert.equal(call.headers["x-witness-session"], "compaction-session");
  assert.equal(call.headers["x-witness-agent"], "compaction-session");
  assert.equal(call.headers["x-witness-control-token"], "fixture");
  assert.doesNotMatch(JSON.stringify(trace), /Refactor the export path/);

  const next = await f.step("", 1, f.worker, 1);
  assert.equal(next.messages.length, 0);
  assert.equal(f.traces.filter(entry => entry.event === "compaction_anchor").length, 0);
  assert.equal(f.traces.filter(entry => entry.event === "compaction_summary").length, 0);
});

test("successful summary compacts into one bounded anchor with goal, plan, evidence and dead ends", async (t) => {
  const f = await fixture(t);
  await f.step("Fix the export bug and verify it");
  const args = { command: "node verify.mjs bad.mjs" };
  await f.run(f.worker, "bash", args, "SyntaxError: unexpected token", { exitCode: 1 }, true);
  await f.run(f.worker, "read", { path: "src/lib.rs" }, "export const value = 1;", undefined, false);
  await f.run(f.worker, "bash", { command: "node verify.mjs lib.mjs" }, "ok", { exitCode: 0 });
  await f.run(f.worker, "todo_write", {
    todos: [
      { content: "Fix the export", status: "in_progress" },
      { content: "Run the syntax check", status: "pending" },
    ],
  }, "plan recorded");

  f.compact(f.worker, "cmp-bad", 20, { error: "provider timeout" });
  await new Promise((resolve) => setImmediate(resolve));
  const failedEnd = await f.step("", 1, f.worker, 1);
  assert.equal(failedEnd.messages.length, 0);
  const failedSummary = f.traces.find(entry => entry.event === "compaction_summary" && /ok=0/.test(entry.detail));
  assert.ok(failedSummary);
  assert.match(failedSummary.detail, /error=provider timeout/);
  assert.equal(f.traces.filter(entry => entry.event === "compaction_anchor").length, 0);

  f.compact(f.worker, "cmp-ok", 40, { summaryText: "PRIVATE SUMMARY TEXT" });
  await new Promise((resolve) => setImmediate(resolve));
  const summaries = f.traces.filter(entry => entry.event === "compaction_summary");
  const okSummary = summaries.at(-1);
  assert.match(okSummary.detail, /ok=1/);
  assert.match(okSummary.detail, /shadowed_tokens=1200/);
  assert.match(okSummary.detail, /shadowed_nodes=3/);
  assert.match(okSummary.detail, /summary_chars=20/);
  assert.match(okSummary.detail, /prunes=1 prune_tokens=1200/);
  assert.match(okSummary.detail, /start_seq=42 summary_seq=43 end_seq=45/);
  assert.match(okSummary.detail, /prompt_tokens=25000/);
  assert.match(okSummary.detail, /cache_read_tokens=20000/);
  assert.match(okSummary.detail, /output_tokens=300 total_tokens=25300/);
  assert.match(okSummary.detail, /provider=test-provider model=test-model max_tokens=4096/);
  assert.doesNotMatch(JSON.stringify(okSummary), /PRIVATE SUMMARY|PRIVATE CHECKPOINT|PRIVATE RAW|Fix the export bug/);

  f.event(f.worker, "assistant/message", 50, {
    message: { role: "assistant", content: [{ type: "text", text: "Resuming." }] },
    usage: { inputTokens: 5000, cacheReadTokens: 20000, outputTokens: 300, totalTokens: 25300 },
  });
  await new Promise((resolve) => setImmediate(resolve));
  const usage = f.traces.find(entry => entry.event === "compaction_usage");
  assert.ok(usage);
  assert.match(usage.detail, /compaction_id=cmp-ok/);
  assert.match(usage.detail, /prompt_tokens=25000/);
  assert.match(usage.detail, /output_tokens=300/);

  const delivered = await f.step("", 2, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  const message = delivered.messages[0];
  assert.equal(message.role, "user");
  assert.equal(message.source.kind, "witness-bridge");
  assert.equal(message.source.form, "compaction-anchor");
  const text = message.content[0].text;
  assert.match(text, /\[witness\] Post-compaction anchor \(compaction cmp-ok\)/);
  assert.match(text, /Goal: Fix the export bug and verify it/);
  assert.match(text, /Obligations:\n- Complete the current goal: Fix the export bug/);
  assert.match(text, /Plan:\n- \[in_progress\] Fix the export\n- \[pending\] Run the syntax check/);
  assert.match(text, /Confirmed evidence \(current workspace\):/);
  assert.match(text, /node verify\.mjs lib\.mjs \[exit 0\] — ok/);
  assert.match(text, /read src\/lib\.rs/);
  assert.match(text, /Dead ends \/ do not repeat without new evidence:\n- \[failed check\] \[bash\] node verify\.mjs bad\.mjs \[exit 1\]/);
  assert.match(text, /Open checks:\n- \(none recorded\)/);
  assert.ok(Buffer.byteLength(text, "utf8") <= 3500);
  assert.doesNotMatch(text, /PRIVATE SUMMARY|PRIVATE CHECKPOINT/);

  const anchorTrace = f.traces.find(entry => entry.event === "compaction_anchor");
  assert.ok(anchorTrace);
  assert.match(anchorTrace.reason, /delivered/);
  assert.match(anchorTrace.detail, /delivered=1 compaction_id=cmp-ok/);
  assert.match(anchorTrace.detail, /bytes=\d+ obligations=1 confirmed=2 dead_ends=1 open_checks=0/);
  assert.doesNotMatch(JSON.stringify(anchorTrace), /Fix the export bug|node verify|bad\.mjs|lib\.mjs|SyntaxError/);

  const second = await f.step("", 3, f.worker, 1);
  assert.equal(second.messages.length, 0);
  assert.equal(f.traces.filter(entry => entry.event === "compaction_anchor").length, 1);
});

test("a workspace write clears old evidence but keeps dead ends until the same check passes or FIFO evicts", async (t) => {
  const f = await fixture(t);
  await f.step("Rewrite the parser");
  await f.run(f.worker, "bash", { command: "node verify.mjs broken.mjs" }, "old syntax error", { exitCode: 1 }, true);
  await f.run(f.worker, "bash", { command: "node verify.mjs parser.mjs" }, "ok before edit", { exitCode: 0 });
  await f.run(f.worker, "edit", { path: "parser.mjs" }, "Edited parser.mjs", undefined, false);
  f.compact(f.worker, "cmp-write", 60);
  await new Promise((resolve) => setImmediate(resolve));
  const delivered = await f.step("", 1, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  const text = delivered.messages[0].content[0].text;
  assert.match(text, /Confirmed evidence \(current workspace\):\n- \[change\] \[edit\] changed parser\.mjs/);
  assert.doesNotMatch(text, /ok before edit/);
  assert.doesNotMatch(text, /node verify\.mjs parser\.mjs \[exit 0\]/);
  assert.match(text, /Dead ends \/ do not repeat without new evidence:\n- \[failed check\] \[bash\] node verify\.mjs broken\.mjs \[exit 1\]/);

  // Passing the same check clears its dead end from the FIFO failures list.
  await f.run(f.worker, "bash", { command: "node verify.mjs broken.mjs" }, "fixed", { exitCode: 0 });
  f.compact(f.worker, "cmp-fixed", 80);
  await new Promise((resolve) => setImmediate(resolve));
  const fixed = await f.step("", 2, f.worker, 1);
  assert.equal(fixed.messages.length, 1);
  const fixedText = fixed.messages[0].content[0].text;
  assert.match(fixedText, /node verify\.mjs broken\.mjs \[exit 0\]/);
  assert.match(fixedText, /Dead ends \/ do not repeat without new evidence:\n- \(none recorded\)/);
  assert.doesNotMatch(fixedText, /\[failed check\] \[bash\] node verify\.mjs broken\.mjs/);

  // MAX_FAILURES=6: the oldest dead end is evicted by newer failures.
  await f.run(f.worker, "bash", { command: "node verify.mjs oldest.mjs" }, "old failure", { exitCode: 1 }, true);
  for (let i = 0; i < 6; i += 1) {
    await f.run(f.worker, "read", { path: `missing-${i}.txt` }, "not found", undefined, true);
  }
  f.compact(f.worker, "cmp-fifo", 100);
  await new Promise((resolve) => setImmediate(resolve));
  const fifo = await f.step("", 3, f.worker, 1);
  assert.equal(fifo.messages.length, 1);
  const fifoText = fifo.messages[0].content[0].text;
  assert.doesNotMatch(fifoText, /oldest\.mjs/);
  assert.match(fifoText, /missing-5\.txt/);
});

test("stale checks and not_applicable entries stay out of anchor confirmed and dead ends", async (t) => {
  const f = await fixture(t, {
    flags: { workflow_mode: "experimental-review" },
    respond: (body) => {
      if (body.kind === "triage") {
        return {
          status: "ready", classification: "unclassified",
          requirements: ["Check report"],
          requirement_specs: [{ id: "r1", kind: "required", text: "Check report" }],
        };
      }
      return { status: "verified", items: [] };
    },
  });
  await f.step("Check report", 1, f.worker, 1);
  await new Promise((resolve) => setImmediate(resolve));
  await f.run(f.worker, "bash", { command: "node verify.mjs stale.mjs" }, "stale checker output", { exitCode: 0 });
  await f.run(f.worker, "edit", { path: "stale.mjs" }, "Edited stale.mjs", undefined, false);
  f.compact(f.worker, "cmp-stale", 150);
  await new Promise((resolve) => setImmediate(resolve));
  const delivered = await f.step("", 2, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  const text = delivered.messages[0].content[0].text;
  assert.doesNotMatch(text, /node verify\.mjs stale\.mjs/);
  assert.doesNotMatch(text, /stale checker output/);

  const { confirmed, deadEnds } = classifyAnchorEvidence([
    { tool: "bash", text: "stale check", ok: false, status: "stale" },
    { tool: "bash", text: "condition did not occur", ok: false, status: "not_applicable" },
    { tool: "bash", text: "judge unavailable", ok: false, status: "unavailable" },
    { tool: "bash", text: "passed check", ok: true, status: "verified" },
    { tool: "bash", text: "failed check", ok: false, status: "failed" },
  ]);
  assert.deepEqual(confirmed.map(entry => entry.text), ["passed check"]);
  assert.deepEqual(deadEnds.map(entry => entry.text), ["failed check"]);
});

test("buildCompactionAnchor prioritizes critical obligations ahead of ordinary requirements", () => {
  const { text } = buildCompactionAnchor({
    compactionId: "cmp-priority",
    task: {
      goal: "Keep the release safe",
      requirements: [
        { id: "r1", kind: "required", text: "Inspect files" },
        { id: "r2", kind: "verifiable_outcome", text: "Report output matches" },
        { id: "r3", kind: "alternative", text: "Either use A or B" },
        { id: "r4", kind: "prohibition", text: "Do not force push" },
        { id: "r5", kind: "conditional", text: "If lockfile changes, refresh lockfile" },
      ],
    },
  });
  assert.match(text, /Obligations:\n- r4: Do not force push \(prohibition\)\n- r5: If lockfile changes, refresh lockfile \(conditional\)/);
});

test("sessions are isolated and the newest compaction supersedes an undelivered anchor", async (t) => {
  const f = await fixture(t);
  await f.step("Goal for alpha", 1, f.worker, 1);
  await f.run(f.worker, "bash", { command: "node verify.mjs alpha.js" }, "alpha ok", { exitCode: 0 });
  await f.step("Goal for beta", 1, f.other, 1);
  await f.run(f.other, "bash", { command: "node verify.mjs beta.js" }, "beta ok", { exitCode: 0 });

  f.compact(f.worker, "cmp-alpha-1", 100);
  await new Promise((resolve) => setImmediate(resolve));
  f.compact(f.worker, "cmp-alpha-2", 120);
  await new Promise((resolve) => setImmediate(resolve));
  const overwrite = f.traces.find(entry => entry.event === "compaction_anchor" && /overwritten/.test(entry.reason));
  assert.ok(overwrite);
  assert.match(overwrite.detail, /compaction_id=cmp-alpha-1 superseded_by=cmp-alpha-2/);

  const alpha = await f.step("", 2, f.worker, 1);
  assert.equal(alpha.messages.length, 1);
  const alphaText = alpha.messages[0].content[0].text;
  assert.match(alphaText, /\(compaction cmp-alpha-2\)/);
  assert.match(alphaText, /Goal: Goal for alpha/);
  assert.match(alphaText, /node verify\.mjs alpha\.js/);
  assert.doesNotMatch(alphaText, /Goal for beta|beta\.js|cmp-alpha-1/);

  const betaBefore = await f.step("", 2, f.other, 1);
  assert.equal(betaBefore.messages.length, 0);
  f.compact(f.other, "cmp-beta", 200);
  await new Promise((resolve) => setImmediate(resolve));
  const beta = await f.step("", 3, f.other, 1);
  assert.equal(beta.messages.length, 1);
  const betaText = beta.messages[0].content[0].text;
  assert.match(betaText, /Goal: Goal for beta/);
  assert.match(betaText, /node verify\.mjs beta\.js/);
  assert.doesNotMatch(betaText, /Goal for alpha|alpha\.js/);
});

test("active diagnostic task obligations, evidence and open checks feed the anchor", async (t) => {
  const f = await fixture(t, {
    flags: { workflow_mode: "advisory", automatic_diagnostics: true },
    telemetry: false,
    respond: ({ kind }) => {
      if (kind === "triage") {
        return { status: "ready", classification: "staged", requirements: ["Fix export", "Run check"], plan: "Fix and verify" };
      }
      if (kind === "plan_review") return { status: "pass", items: [] };
      if (kind === "acceptance") {
        return {
          status: "unverified",
          summary: "Missing verification",
          items: [{ item: "Run check", status: "unverified", evidence: [], feedback: "no check observed" }],
        };
      }
      return { status: "pass", items: [] };
    },
  });
  f.traces.length = 0;
  await f.step("Fix export and run check", 1, f.worker, 1);
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(f.diagnoses.some(call => call.kind === "triage"));
  await f.run(f.worker, "bash", { command: "node verify.mjs bad.mjs" }, "SyntaxError", { exitCode: 1 }, true);
  await f.run(f.worker, "bash", { command: "node verify.mjs lib.mjs" }, "ok", { exitCode: 0 });
  await f.hook("agent/turn-stopping", { agent: f.worker });
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  f.compact(f.worker, "cmp-task", 300, { summaryText: "PRIVATE TASK SUMMARY" });
  await new Promise((resolve) => setImmediate(resolve));
  const delivered = await f.step("", 2, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  const text = delivered.messages[0].content[0].text;
  assert.match(text, /\(compaction cmp-task\)/);
  assert.match(text, /Obligations:\n- r1: Fix export/);
  assert.match(text, /- r2: Run check/);
  assert.match(text, /Plan:\n- Fix and verify/);
  assert.match(text, /Confirmed evidence \(current workspace\):/);
  assert.match(text, /node verify\.mjs lib\.mjs/);
  assert.match(text, /Dead ends \/ do not repeat without new evidence:/);
  assert.match(text, /node verify\.mjs bad\.mjs/);
  assert.match(text, /Open checks:\n- unverified: Run check — no check observed/);
  assert.doesNotMatch(text, /PRIVATE TASK SUMMARY/);
  // Telemetry stays off when DSH_WITNESS_DIAGNOSTIC_DIR is absent.
  assert.equal(f.allCalls.filter(entry => entry.pathname === "/witness/diagnostic-event").length, 0);
});

test("anchor is delivered without telemetry when DSH_WITNESS_DIAGNOSTIC_DIR is unset", async (t) => {
  const f = await fixture(t, { telemetry: false });
  await f.step("Keep working offline");
  f.compact(f.worker, "cmp-offline", 400);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(f.allCalls.filter(entry => entry.pathname === "/witness/diagnostic-event").length, 0);
  const delivered = await f.step("", 1, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  assert.match(delivered.messages[0].content[0].text, /Goal: Keep working offline/);
});

test("anchor stays under 3500 UTF-8 bytes even with long requirements and evidence", async (t) => {
  const f = await fixture(t);
  await f.step("Очень длинная цель ".repeat(120));
  for (let i = 0; i < 6; i += 1) {
    await f.run(f.worker, "bash", { command: `node verify.mjs file${i}.js` }, "ok ".repeat(200), { exitCode: 0 });
    await f.run(f.worker, "bash", { command: `node verify.mjs broken${i}.js` }, "error ".repeat(200), { exitCode: 1 }, true);
  }
  f.compact(f.worker, "cmp-long", 500);
  await new Promise((resolve) => setImmediate(resolve));
  const delivered = await f.step("", 1, f.worker, 1);
  assert.equal(delivered.messages.length, 1);
  const text = delivered.messages[0].content[0].text;
  assert.ok(Buffer.byteLength(text, "utf8") <= 3500);
  assert.match(text, /^\[witness\] Post-compaction anchor/);
});
