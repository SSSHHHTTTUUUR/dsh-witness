import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { apply } from "../witness-bridge.mjs";

function makeCtx() {
  const hooks = new Map();
  const tools = new Map();
  const whens = new Map();
  const commands = new Map();
  return {
    hooks, toolsMap: tools, whensMap: whens, commandsMap: commands,
    tools: {
      guard() {},
      register(def, options) {
        tools.set(def.name, def);
        if (options?.when) whens.set(def.name, options.when);
        return () => { tools.delete(def.name); whens.delete(def.name); };
      },
    },
    commands: { register(def) { commands.set(def.name, def); } },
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

async function experimentalFixture(t, respond, flags = {}) {
  const calls = [];
  const traces = [], shadow = [];
  const worker = makeAgent("experimental");
  const ctx = makeCtx();
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    if (path === "/witness/config") {
      return Response.json({
        workflow_mode: "experimental-review",
        experimental_review: true,
        automatic_diagnostics: true,
        ...flags,
      });
    }
    if (path === "/witness/diagnostic-event") {
      traces.push(JSON.parse(init.body));
      return Response.json({});
    }
    if (["/witness/events", "/witness/evaluate"].includes(path)) shadow.push(JSON.parse(init.body));
    if (path !== "/witness/diagnose") return Response.json({});
    calls.push({ headers: init.headers, redirect: init.redirect, ...JSON.parse(init.body) });
    return Response.json(await respond(calls.at(-1), calls));
  });
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999", controlToken: "fixture",
    verificationReminders: false,
    metadata: { bridge_version: "0.4.1", model: "deepseek-v4.1-flash", compaction: { thresholdRatio: 0.25 }, profile: "headless" },
  });
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  const step = (text, number = 1, subject = worker, turn = 1) => {
    const messages = text ? [{ source: { kind: "user" }, content: text }] : [];
    return hook("agent/pre-step", { agent: subject, messages, step: number, turn }, () => ({ kind: "enter", messages }));
  };
  const run = async (name, args, text, value, isError = false) => {
    const exec = { name, agent: worker, arguments: args, callId: "exp-" + calls.length + "-" + name };
    await hook("tools/execute", exec, () => undefined);
    const result = { content: [{ type: "text", text }], value, isError };
    await hook("tools/post-execute", exec, result, async () => ({}));
    hook("tools/result", exec, result);
  };
  const stop = async () => {
    const pending = hook("agent/turn-stopping", { agent: worker });
    await pending;
    await new Promise(resolve => setImmediate(resolve));
  };
  const status = async () => (await ctx.commandsMap.get("witness").handler({ agent: worker, rawInput: "status" })).text;
  return { ctx, calls, traces, shadow, worker, hook, step, run, stop, status };
}

test("experimental review skips extractor plans and sends unbound observations to the judge", async (t) => {
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return {
        status: "ready", classification: "unclassified",
        requirements: ["Read report", "Run tests"], plan: "Extractor synthesized plan",
      };
    }
    return { status: "verified", items: [] };
  });
  const { calls, step, run, stop, status } = fixture;
  await step("Read the report and run tests");
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.map(call => call.kind), ["triage"]);
  const triage = calls[0];
  assert.equal(triage.experimental_review, true);
  assert.match(await status(), /plan=pending/);

  await run("read", { path: "docs/report.md" }, "report shows all checks green");
  await run("bash", { command: "cargo test" }, "tests passed", { exitCode: 0 });
  await stop();
  assert.deepEqual(calls.map(call => call.kind), ["triage", "acceptance"]);
  assert.deepEqual(calls[1].requirement_specs.map(r => r.text), ["Read report", "Run tests"]);
  assert.match(await status(), /acceptance=verified/);
  assert.equal(fixture.worker.steered.length, 0);
});

test("experimental completion asks for evidence once, never calls the judge for insufficient evidence, then records the limitation", async (t) => {
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Add feature"], plan: "auto plan" };
    }
    throw new Error("no evidence must not reach the judge");
  });
  const { calls, step, stop, status, worker } = fixture;
  await step("Add the feature");
  await new Promise(resolve => setImmediate(resolve));
  await stop();
  assert.deepEqual(calls.map(call => call.kind), ["triage"]);
  assert.equal(worker.steered.length, 1);
  const noticeText = worker.steered[0].content[0].text;
  assert.match(noticeText, /Review attempt 1 of 1/);
  assert.match(noticeText, /Add feature/);
  assert.match(await status(), /continuations=1\/1/);

  await stop();
  assert.equal(worker.steered.length, 1);
  assert.match(await status(), /limitation=unresolved_after_1_continuations/);
  assert.match(await status(), /acceptance=unverified/);
  assert.deepEqual(calls.map(call => call.kind), ["triage"]);
});

test("experimental residual uncertainty uses the judge, caches unchanged verdicts and still allows one continuation", async (t) => {
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Deploy release"], plan: "auto plan" };
    }
    if (kind === "acceptance") {
      return {
        status: "failed", summary: "Release is not deployed",
        items: [{ item: "Deploy release", status: "failed", evidence: [], feedback: "no deployment observed" }],
      };
    }
    return { status: "verified", items: [] };
  });
  const { calls, step, run, stop, status, worker } = fixture;
  await step("Deploy the release");
  await new Promise(resolve => setImmediate(resolve));
  await run("read", { path: "notes.txt" }, "some unrelated observation");
  await stop();
  assert.deepEqual(calls.map(call => call.kind), ["triage", "acceptance"]);
  assert.equal(calls[1].evidence[0].status, "verified");
  assert.equal(calls[1].evidence[0].scope.kind, "local_file");
  assert.ok(calls[1].evidence[0].fingerprint);
  assert.equal(worker.steered.length, 1);
  assert.match(worker.steered[0].content[0].text, /Release is not deployed/);

  await stop();
  // Same goal and evidence: the second acceptance is served from the cache,
  // not a second judge call. Exactly one continuation was made.
  assert.deepEqual(calls.map(call => call.kind), ["triage", "acceptance"]);
  assert.equal(worker.steered.length, 1);
  assert.match(await status(), /limitation=unresolved_after_1_continuations/);
});

test("experimental unavailable judge finishes without a continuation and records the limitation", async (t) => {
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Deploy release"], plan: "auto plan" };
    }
    return { status: "unavailable", summary: "Jev diagnostic unavailable" };
  });
  const { calls, step, run, stop, status, worker } = fixture;
  await step("Deploy the release");
  await new Promise(resolve => setImmediate(resolve));
  await run("read", { path: "notes.txt" }, "some unrelated observation");
  await stop();
  assert.deepEqual(calls.map(call => call.kind), ["triage", "acceptance"]);
  assert.equal(worker.steered.length, 0);
  const text = await status();
  assert.match(text, /limitation=review_unavailable/);
  assert.match(text, /acceptance=unavailable/);
});

test("experimental targeted invalidation retains read-only evidence and stales related checks only", async (t) => {
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Inspect catalog", "Check docs"], plan: "auto plan" };
    }
    return { status: "verified", items: [] };
  });
  const { step, run, status } = fixture;
  await step("Inspect the catalog and docs");
  await new Promise(resolve => setImmediate(resolve));
  await run("bash", { command: "cat catalog.json" }, "catalog model 1214", { exitCode: 0 });
  assert.match(await status(), /evidence=1/);
  await run("bash", {
    command: "python3 - <<'PY'\nimport json\nprint(json.load(open('catalog.json')))\nPY",
  }, "catalog model 1214", { exitCode: 0 });
  // The Python read is another observation, but both catalog observations
  // stay active: a read-only script never invalidates the earlier proof.
  assert.match(await status(), /evidence=2/);

  await run("read", { path: "docs/guide.md" }, "guide text");
  await run("read", { path: "src/lib.rs" }, "source text");
  await run("bash", { command: "cargo test" }, "tests passed", { exitCode: 0 });
  assert.match(await status(), /evidence=5/);
  await run("edit", { path: "docs/guide.md" }, "Edited");
  // Docs edit stales only the docs observation; the source read, the local
  // check and the catalog observations stay active.
  assert.match(await status(), /evidence=4/);
  await run("edit", { path: "src/lib.rs" }, "Edited");
  // Code edit stales the related source observation and local checks, but
  // never the remote catalog or read-only Python observations.
  assert.match(await status(), /evidence=2/);
});

test("experimental real plan review deduplicates ticks, rechecks material todos and restores obligations after compaction", async (t) => {
  let planReviews = 0;
  const fixture = await experimentalFixture(t, ({ kind, plan }) => {
    if (kind === "triage") {
      return {
        status: "ready", classification: "staged",
        requirements: ["Build feature", "Do not force push", "Run verification"],
        plan: "Extractor auto plan",
      };
    }
    if (kind === "plan_review") {
      planReviews += 1;
      assert.match(plan, /Inspect|Publish/);
      return planReviews === 1
        ? { status: "unverified", summary: "Add a verification step" }
        : { status: "verified", summary: "Plan is sound" };
    }
    return { status: "verified", items: [] };
  });
  const { calls, step, run, hook } = fixture;
  await step("Build the feature");
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.map(call => call.kind), ["triage"]);

  const initialTodos = JSON.stringify([
    { content: "Inspect files", status: "pending" },
    { content: "Run tests", status: "pending" },
  ]);
  await run("todo_write", { todos: JSON.parse(initialTodos) }, "todos updated");
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.map(call => call.kind), ["triage", "plan_review"]);
  assert.equal(calls[1].plan, initialTodos);
  assert.equal(calls[1].requirement_specs.length, 3);
  const delivered = await step("", 2);
  assert.match(delivered.messages.at(-1).content[0].text, /Add a verification step/);

  // Status-only flips are not a new plan.
  await run("todo_write", {
    todos: [
      { content: "Inspect files", status: "completed" },
      { content: "Run tests", status: "completed" },
    ],
  }, "todos updated");
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls.filter(call => call.kind === "plan_review").length, 1);

  // A material todo change after the remark triggers one re-review.
  const changedTodos = JSON.stringify([
    { content: "Inspect files", status: "completed" },
    { content: "Run tests", status: "completed" },
    { content: "Publish release", status: "pending" },
  ]);
  await run("todo_write", { todos: JSON.parse(changedTodos) }, "todos updated");
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(calls.map(call => call.kind), ["triage", "plan_review", "plan_review"]);
  assert.equal(calls[2].plan, changedTodos);

  const compactEvent = (type, seq, data) => hook("session/event", fixture.worker.session, { type, seq, data });
  compactEvent("compaction/prune", 100, {
    shadowedRange: { start: 1, end: 20 }, shadowedSeqs: [1, 2, 3], shadowedTokenCount: 1200,
  });
  compactEvent("compaction/start", 102, { compactionId: "cmp-exp", turn: 1 });
  compactEvent("compaction/summary", 103, {
    compactionId: "cmp-exp",
    summary: [{ type: "text", text: "PRIVATE SUMMARY TEXT" }],
    shadowedRange: { start: 1, end: 20 }, shadowedSeqs: [1, 2, 3], shadowedTokenCount: 1200,
  });
  compactEvent("user/message", 104, {
    source: { kind: "compact-checkpoint", compactionId: "cmp-exp" },
    content: [{ type: "text", text: "PRIVATE CHECKPOINT TEXT" }],
  });
  compactEvent("compaction/end", 105, { compactionId: "cmp-exp" });
  await new Promise(resolve => setImmediate(resolve));
  const restored = await step("", 3);
  assert.equal(restored.messages.length, 1);
  const restoredText = restored.messages[0].content[0].text;
  assert.match(restoredText, /^\[witness\] Post-compaction anchor \(compaction cmp-exp\)/);
  assert.match(restoredText, /Obligations:\n- r2: Do not force push \(prohibition\)/);
  assert.doesNotMatch(restoredText, /Compaction restored critical obligations/);
  assert.doesNotMatch(restoredText, /PRIVATE SUMMARY TEXT|PRIVATE CHECKPOINT TEXT/);

  compactEvent("compaction/start", 110, { compactionId: "cmp-failed", turn: 1 });
  compactEvent("compaction/summary", 111, {
    compactionId: "cmp-failed",
    summary: [{ type: "text", text: "PRIVATE SUMMARY TEXT" }],
    shadowedRange: { start: 1, end: 20 }, shadowedSeqs: [1, 2], shadowedTokenCount: 900,
  });
  compactEvent("compaction/end", 113, { compactionId: "cmp-failed", error: "provider timeout" });
  await new Promise(resolve => setImmediate(resolve));
  const failed = await step("", 4);
  assert.equal(failed.messages.length, 0);
});

test("experimental trace chain records identical-text notice overwrite and next-step events", async (t) => {
  const oldDir = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = "/tmp/witness-experimental-trace-test";
  t.after(() => {
    if (oldDir === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = oldDir;
  });
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Build feature"], plan: "auto plan" };
    }
    if (kind === "plan_review") return { status: "unverified", summary: "same gap" };
    return { status: "verified", items: [] };
  });
  const { traces, step, run, hook, worker } = fixture;
  await step("Build the feature");
  await new Promise(resolve => setImmediate(resolve));
  const submitPlan = async (name, plan) => {
    const exec = { name: "exit_plan_mode", agent: worker, arguments: { plan }, callId: "plan-" + plan };
    await hook("tools/execute", exec, () => undefined);
    await hook("tools/post-execute", exec, { isError: false, content: [] }, async () => ({}));
    hook("tools/result", exec, { isError: false, content: [] });
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));
  };
  await submitPlan("plan1", "Plan one");
  const firstSet = traces.find(entry => entry.event === "notice_set" && entry.kind === "plan_review");
  assert.ok(firstSet?.diagnostic_id);
  // Same summary text but a new diagnostic id still overwrites the pending notice.
  await submitPlan("plan2", "Plan two");
  const overwritten = traces.find(entry => entry.event === "notice_overwritten");
  assert.equal(overwritten?.diagnostic_id, firstSet.diagnostic_id);
  assert.equal(overwritten?.reason, "replaced_by:plan_review");
  // Deliver the current notice, then queue a new one before the next step.
  const deliveredStep = await step("", 2);
  assert.match(deliveredStep.messages.at(-1).content[0].text, /same gap/);
  const delivered = traces.filter(entry => entry.event === "notice_delivered").at(-1);
  assert.ok(delivered?.diagnostic_id);
  await submitPlan("plan3", "Plan three");
  await step("", 3);
  const next = traces.find(entry => entry.event === "next_step" && entry.diagnostic_id === delivered.diagnostic_id);
  assert.equal(next?.reason, "after_notice");
  // Trigger/request/verdict share the diagnostic id prefix of their decision.
  assert.ok(traces.some(entry => entry.event === "trigger" && entry.kind === "plan_review"));
  assert.ok(traces.some(entry => entry.event === "request" && entry.kind === "plan_review"));
  assert.ok(traces.some(entry => entry.event === "verdict" && entry.kind === "plan_review"));
});


test("checkpoint restore keeps the one-continuation bound and limitation", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "witness-exp-restore-"));
  const previous = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = dir;
  t.after(() => {
    if (previous === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  });
  const fixture = await experimentalFixture(t, ({ kind }) => {
    if (kind === "triage") {
      return { status: "ready", classification: "staged", requirements: ["Deploy release"], plan: "auto plan" };
    }
    if (kind === "acceptance") {
      return {
        status: "failed", summary: "Release is not deployed",
        items: [{ item: "Deploy release", status: "failed", evidence: [], feedback: "no deployment observed" }],
      };
    }
    return { status: "verified", items: [] };
  });
  const { hook, step, run, stop, status, worker } = fixture;
  await step("Deploy the release");
  await new Promise(resolve => setImmediate(resolve));
  await run("read", { path: "notes.txt" }, "some unrelated observation");
  await stop();
  assert.equal(worker.steered.length, 1);
  assert.match(await status(), /continuations=1\/1/);

  // Simulate process restart with the same session/agent checkpoint.
  hook("agent/disposed", { agent: worker });
  worker.session = { id: worker.id };
  await step("continue", 1, worker, 2);
  assert.match(await status(), /continuations=1\/1/);
  await run("read", { path: "notes.txt" }, "fresh observation after restart");
  await stop();
  assert.equal(worker.steered.length, 1);
  const text = await status();
  assert.match(text, /continuations=1\/1/);
  assert.match(text, /limitation=unresolved_after_1_continuations/);
});

test("manual fact_check and review use the supplied claims in both specs and findings", async t => {
  const items = ["Windows package is signed"];
  const { ctx, worker, calls, step, run } = await experimentalFixture(t, ({ kind }) =>
    kind === "triage" ? { status: "ready", requirements: ["Run cargo test"] } :
      { status: "unverified", items: [{ item: items[0], status: "unverified" }] });
  await step("Run cargo test");
  await run("bash", { command: "cargo test" }, "passed", { exitCode: 0 });
  for (const kind of ["fact_check", "review"]) {
    const answer = await ctx.toolsMap.get("witness_" + kind).execute({ items }, { agent: worker });
    assert.equal(calls.at(-1).kind, kind);
    assert.deepEqual(calls.at(-1).items, items);
    assert.deepEqual(calls.at(-1).requirement_specs.map(r => r.text), items);
    assert.equal(answer.verdict, "unverified");
    assert.deepEqual(answer.findings.map(i => i.item), items);
  }
});

function isolateDiagnostics(t) {
  const dir = mkdtempSync(join(tmpdir(), "witness-funnel-"));
  const old = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = dir;
  t.after(() => {
    if (old === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = old;
    rmSync(dir, { recursive: true, force: true });
  });
}

test("acceptance funnel counts distinct selected citations and emits only counters", async t => {
  isolateDiagnostics(t);
  const { traces, step, run, stop, hook, worker } = await experimentalFixture(t, ({ kind, evidence }) =>
    kind === "triage" ? { status: "ready", requirements: ["Check release"] } :
      { status: "verified", items: [{ evidence: [evidence[0].id, evidence[0].id, "unknown"] }] });
  await step("Check release");
  hook("tools/result", { name: "witness_review", agent: worker }, {});
  hook("tools/result", { name: "read", agent: worker }, { errorCode: "ABORTED_BEFORE_DISPATCH" });
  await run("read", { path: "src/lib.rs" }, "old source");
  await run("edit", { path: "src/lib.rs" }, "changed");
  for (let i = 0; i < 13; i++) await run("read", { path: "file" + i }, "private " + i);
  await stop();
  const events = traces.filter(e => e.event === "evidence_funnel");
  assert.equal(events.length, 1);
  assert.deepEqual(JSON.parse(events[0].detail), {
    tool_results: 16, eligible: 14, recorded: 14, current: 13, selected: 12, cited: 1,
    dropped_masked_exit: 0, dropped_before_write: 0, additional_checks: 0,
    dropped_non_proof: 1, dropped_aborted: 1, invalidated_stale: 1, evicted_budget: 1,
  });
});

for (const [command, prior, masked, before, current] of [
  ["cargo fmt && cargo fmt -- --check && git --no-pager diff --check", true, 0, 0, 2],
  ["cargo test && cargo fmt", true, 0, 1, 0],
  ["cargo test && cargo fmt && cargo fmt --check && rustfmt src/lib.rs && git diff --check", true, 0, 2, 1],
  ["cargo fmt -- --check > /tmp/f.log 2>&1; tail -n 10 /tmp/f.log", false, 1, 0, 0],
  ["cargo test | tail -n 20", false, 1, 0, 0],
  ["rustfmt --check src/lib.rs | tee /tmp/f.log", false, 1, 0, 0],
  ["git diff --check || true", false, 1, 0, 0],
  ["cargo fmt && cargo fmt -- --check; true", true, 1, 0, 0],
  ["cargo test | cargo fmt", true, 1, 0, 0],
  ["rustfmt src/lib.rs", true, 0, 0, 0],
  ["cargo fmt", true, 0, 0, 0],
  ["cargo fmt && exit 0 && cargo test", true, 0, 0, 0],
  ["echo data > src/lib.rs && cargo fmt --check", true, 0, 0, 1],
  ["cargo fmt && rustfmt --check 'src/a; b|c.rs'", true, 0, 0, 1],
]) {
  test("evidence after " + command, async t => {
    isolateDiagnostics(t);
    const { ctx, worker, traces, step, run } = await experimentalFixture(t, ({ kind, evidence }) =>
      kind === "triage" ? { status: "ready", requirements: ["Check formatting"] } :
        { status: evidence.some(e => e.ok) ? "verified" : "unverified", items: [] });
    await step("Check formatting");
    if (prior) await run("bash", { command: "cargo test" }, "old", { exitCode: 0 });
    await run("bash", { command }, "combined", { exitCode: 0 });
    const answer = await ctx.toolsMap.get("witness_acceptance").execute({}, { agent: worker });
    assert.equal(answer.verdict, current ? "verified" : "unverified");
    const f = JSON.parse(traces.find(e => e.event === "evidence_funnel").detail);
    assert.equal(f.current, current);
    assert.equal(f.invalidated_stale, Number(prior));
    assert.equal(f.dropped_before_write, before);
    assert.equal(f.dropped_masked_exit, masked);
    assert.equal(f.dropped_non_proof, Number(!masked && !before && !current));
    assert.equal(f.tool_results + f.additional_checks,
      f.recorded + f.dropped_aborted + f.dropped_non_proof + f.dropped_masked_exit + f.dropped_before_write);
  });
}

const { bridge_replays } = JSON.parse(readFileSync(new URL("../../research/eval_tasks.json", import.meta.url), "utf8"));
for (const replay of bridge_replays) {
  test("pilot bridge replay: " + replay.id, async t => {
    isolateDiagnostics(t);
    const { ctx, calls, traces, hook, step, run, worker } = await experimentalFixture(t, ({ kind, evidence }) => {
      if (kind === "triage") return { status: "ready", requirements: [replay.goal] };
      // The stub only accepts an actual successful test run, never a read.
      const passed = evidence.some(e => e.ok && e.text.startsWith("cargo test [exit 0]"));
      return { status: passed ? "verified" : "unverified", items: [] };
    });
    await step(replay.goal);
    await new Promise(resolve => setImmediate(resolve));
    const actions = {
      read: () => run("read", { path: "Cargo.toml" }, "manifest"),
      pass: () => run("bash", { command: "cargo test" }, "passed", { exitCode: 0 }),
      fail: () => run("bash", { command: "cargo test" }, "failed", { exitCode: 1 }, true),
      publish: () => run("read", { path: "release.log" }, "npm publish package succeeded"),
      pending: () => run("bash", { command: "cat build.log" }, "build not completed", { exitCode: 0 }),
      deploy: () => run("bash", { command: "cat deploy.log" }, "deploy done", { exitCode: 0 }),
      compact: async () => {
        for (const [seq, type] of ["compaction/start", "compaction/summary", "compaction/end"].entries()) {
          hook("session/event", worker.session, { type, seq: seq + 10, data: { compactionId: "replay", turn: 1 } });
        }
        await step("", 2);
      },
      resume: async () => {
        hook("agent/disposed", { agent: worker });
        worker.session = { id: worker.id };
        await step("continue", 1, worker, 2);
      },
      denied: () => run("bash", { command: "ls output" }, "Permission denied", { exitCode: 1 }, true),
    };
    for (const event of replay.events) await actions[event]();
    const answer = await ctx.toolsMap.get("witness_acceptance").execute({}, { agent: worker });
    assert.equal(answer.verdict, replay.expected);
    assert.equal(calls.filter(c => c.kind === "triage").length, 1);
    const funnel = JSON.parse(traces.find(e => e.event === "evidence_funnel").detail);
    if (replay.events.includes("resume")) assert.equal(funnel.current, 1);
    if (replay.events.includes("compact")) assert.equal(funnel.selected, 1);
  });
}

for (const command of ["cargo --version", "cargo test -p pkg-core"]) {
  test(`advisory experimental preserves ${command} through cleanup and replay`, async t => {
    isolateDiagnostics(t);
    const { step, run, stop, traces, worker } = await experimentalFixture(t, ({ kind }) =>
      kind === "triage" ? { status: "ready", requirements: ["Check package"] } :
        { status: "unverified", items: [] }, { workflow_mode: "advisory" });
    await step("Check package");
    if (command.includes("test")) await run("edit", { path: "src/lib.rs" }, "changed");
    await run("bash", { command }, "ok", { exitCode: 0 });
    await run("bash", { command: "rm -f /tmp/check.log" }, "", { exitCode: 0 });
    await step("Check package", 3);
    await stop();
    assert.equal(JSON.parse(traces.find(e => e.event === "evidence_funnel").detail).current, 1);
    assert.equal(worker.steered.length, 0);
  });
}

test("resume counts history but cites only fresh checks after replay", async t => {
  isolateDiagnostics(t);
  const { step, run, stop, traces, worker, hook, calls } = await experimentalFixture(t, () =>
    ({ status: "ready", requirements: ["Run cargo test", "Run git diff --check"] }),
  { workflow_mode: "advisory" });
  await step("Check package");
  await run("edit", { path: "src/lib.rs" }, "changed");
  await run("bash", { command: "cargo test" }, "ok", { exitCode: 0 });
  hook("agent/disposed", { agent: worker });
  worker.session = { id: worker.id };
  await step("continue", 1, worker, 2);
  await run("bash", { command: "cargo test && git diff --check" }, "", { exitCode: 0 });
  await stop();
  const counts = JSON.parse(traces.find(e => e.event === "evidence_funnel").detail);
  assert.equal(counts.tool_results, 3);
  assert.equal(counts.seg_test, 2);
  assert.equal(counts.seg_diff, 1);
  assert.equal(counts.resumed_untracked, 1);
  assert.equal(counts.cited, 2);
  assert.equal(traces.find(e => e.event === "local_acceptance").reason, "verified");
  assert.deepEqual(calls.map(c => c.kind), ["triage"]);
  assert.equal(worker.steered.length, 0);
});

for (const exit of [null, 1, 0]) {
  test(`compaction preserves the post-edit verification gap (exit ${exit})`, async t => {
    isolateDiagnostics(t);
    const { step, run, stop, traces, worker, hook } = await experimentalFixture(t, ({ kind }) =>
      kind === "triage" ? { status: "ready", classification: "unclassified", requirements: ["Run cargo test"] } :
        { status: "unverified", items: [] }, { workflow_mode: "advisory" });
    await step("Run cargo test");
    await run("edit", { path: "src/lib.rs" }, "changed");
    if (exit !== null) await run("bash", { command: "cargo test" }, "", { exitCode: exit }, exit !== 0);
    for (const [seq, type] of ["compaction/start", "compaction/summary", "compaction/end"].entries()) {
      hook("session/event", worker.session, { type, seq: seq + 1, data: { compactionId: "check", turn: 1 } });
    }
    await step("", 2);
    await stop();
    assert.equal(worker.steered.length, exit === 0 ? 0 : 1);
    assert.equal(traces.find(e => e.event === "local_acceptance").reason,
      exit === null ? "unverified" : exit === 0 ? "verified" : "failed");
    if (exit !== null) assert.deepEqual(JSON.parse(traces.find(e => e.event === "evidence_segments").detail),
      { [exit === 0 ? "test.passed" : "test.failed"]: 1 });
  });
}

test("zero failures and redirected output preserve exact check proof", async t => {
  isolateDiagnostics(t);
  const { step, run, stop, traces, calls } = await experimentalFixture(t, () =>
    ({ status: "ready", requirements: ["Run cargo test -p pkg-core"] }));
  await step("Run cargo test -p pkg-core");
  await run("bash", { command: "cargo test -p pkg-core > /tmp/check.log 2>&1" }, "1 passed; 0 failed", { exitCode: 0 });
  await run("bash", { command: "rm -f /tmp/check.log" }, "", { exitCode: 0 });
  await stop();
  assert.equal(traces.find(e => e.event === "local_acceptance")?.reason, "verified");
  assert.deepEqual(calls.map(c => c.kind), ["triage"]);
});

test("node --check before node --test preserves valid test evidence and run scratch log cleanup preserves proof", async t => {
  isolateDiagnostics(t);
  const scratchRoot = /^\/tmp(?:\/|$)/.test(tmpdir()) ? "/var/tmp" : tmpdir();
  const base = realpathSync(mkdtempSync(join(scratchRoot, "witness-exp-scratch-")));
  const runScratch = join(base, "run-1", "scratch");
  const temp = join(runScratch, "tmp");
  mkdirSync(temp, { recursive: true });
  writeFileSync(join(runScratch, "check.log"), "ok\n");
  writeFileSync(join(base, "outside.log"), "outside\n");
  symlinkSync(join(base, "outside.log"), join(runScratch, "escape.log"));
  const prevTmp = process.env.TMPDIR;
  process.env.TMPDIR = temp;
  try {
    const { step, run, stop, traces } = await experimentalFixture(t, () =>
      ({ status: "ready", requirements: ["Run node --test test/a.test.mjs"] }));
    await step("Run node --test test/a.test.mjs");
    await run("edit", { path: "src/a.mjs" }, "changed");
    await run("bash", { command: "node --check src/a.mjs && node --test test/a.test.mjs" }, "pass 1", { exitCode: 0 });
    await run("bash", { command: `rm -f ${join(runScratch, "check.log")}` }, "", { exitCode: 0 });
    await stop();
    const segs = traces
      .filter(e => e.event === "evidence_segments")
      .map(e => JSON.parse(e.detail));
    assert.deepEqual(segs, [{ "test.passed": 1 }]);
    assert.equal(JSON.parse(traces.find(e => e.event === "evidence_funnel").detail).current, 1);

    // Negative: removing a symlink target inside run scratch must invalidate evidence.
    await run("bash", { command: `rm -f ${join(runScratch, "escape.log")}` }, "", { exitCode: 0 });
    await stop();
    const funnels = traces.filter(e => e.event === "evidence_funnel").map(e => JSON.parse(e.detail));
    assert.equal(funnels.at(-1).current, 0);
  } finally {
    if (prevTmp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = prevTmp;
    rmSync(base, { recursive: true, force: true });
  }
});

test("local acceptance submits host lifecycle and evaluates without another judge", async t => {
  const { step, run, stop, calls, shadow } = await experimentalFixture(t, () =>
    ({ status: "ready", requirements: ["Run cargo test"] }));
  await step("Run cargo test");
  await run("edit", { path: "src/lib.rs" }, "changed");
  await run("bash", { command: "cargo test" }, "ok", { exitCode: 0 });
  await stop();
  assert.deepEqual(calls.map(c => c.kind), ["triage"]);
  assert.deepEqual(shadow.map(e => e.type || e.evaluation_source),
    ["task_started", "writer_started", "writer_finished", "report_submitted", "local_precheck"]);
  assert.equal(shadow[1].writer_id, shadow[2].writer_id);
  assert.equal(new Set(shadow.map(e => e.task_id)).size, 1);
});

test("event timeout, prompt history_lost propagation, bounded evaluate, and untracked background writer", async t => {
  const seen = [];
  const timeouts = [];
  let failNextEvent = false;
  let proxyHasOverflow = false;
  const worker = makeAgent("ledger-worker");
  const ctx = makeCtx();
  const realTimeout = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, "timeout", (ms) => {
    timeouts.push(ms);
    return realTimeout(ms);
  });
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === "/witness/config") {
      return Response.json({
        mode: "advisory", workflow_mode: "advisory",
        automatic_diagnostics: true, experimental_review: true,
      });
    }
    if (path === "/witness/events" || path === "/witness/evaluate") {
      const body = JSON.parse(init.body);
      seen.push({ path, body, rawBytes: Buffer.byteLength(init.body, "utf8") });
      if (path === "/witness/events") {
        if (failNextEvent) {
          failNextEvent = false;
          return new Response("timeout", { status: 503 });
        }
        if (body.history_lost) {
          proxyHasOverflow = true;
          return Response.json({ ok: true });
        }
        if (proxyHasOverflow) return new Response("overflow", { status: 507 });
      }
      return Response.json({ ok: true });
    }
    if (path === "/witness/diagnose") {
      const req = JSON.parse(init.body);
      if (req.kind === "triage") {
        const specs = Array.from({ length: 24 }, (_, i) => ({
          id: `req-${i}`,
          kind: "required",
          text: `Requirement ${i}: ` + "x".repeat(1400),
          members: Array.from({ length: 6 }, (_, j) => `member-${i}-${j}-` + "m".repeat(1200)),
        }));
        return Response.json({
          status: "ready",
          requirements: Array.from({ length: 24 }, (_, i) => `Requirement ${i}: ` + "r".repeat(1400)),
          requirement_specs: specs,
        });
      }
      // Return 503 on acceptance so bridge exercises /witness/evaluate fallback with oversized payload.
      return new Response("unavailable", { status: 503 });
    }
    return Response.json({});
  });
  apply(ctx, { baseURL: "http://127.0.0.1:9", controlToken: "tok" });
  const hook = (event, ...args) => ctx.hooks.get(event)(...args);
  await hook("agent/pre-step", {
    agent: worker, turn: 1, step: 1,
    messages: [{ source: { kind: "user" }, content: [{ type: "text", text: "Fix bug " + "g".repeat(9000) }] }],
  }, () => ({ kind: "enter" }));
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(timeouts.includes(5000), `expected 5000ms snapshot event timeout, got ${timeouts}`);

  // Unregistered background shell launch must keep an open unknown writer (no premature writer_finished).
  const bgExec = { name: "bash", callId: "bg-1", agent: worker, arguments: { command: "touch a.txt &" } };
  await hook("tools/execute", bgExec, () => {});
  await hook("tools/result", bgExec, { isError: false, value: { text: "started without job id" } });
  await new Promise(resolve => setImmediate(resolve));

  const bgEvents = seen.filter(e => e.path === "/witness/events");
  const ws = bgEvents.find(e => e.body.type === "writer_started");
  const wf = bgEvents.find(e => e.body.type === "writer_finished");
  assert.ok(ws, `expected writer_started, got ${bgEvents.map(e => e.body.type)}`);
  assert.equal(wf, undefined, "untracked background shell must not emit writer_finished");

  // Erroneous read_check_log (unknown check_id / isError) must NOT emit log_read or trigger history_lost.
  const badLog = { name: "read_check_log", callId: "log-missing", agent: worker, arguments: { check_id: "missing-chk" } };
  await hook("tools/result", badLog, { isError: true, value: { check_id: "missing-chk", log_status: "unavailable" } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(seen.filter(e => e.body.type === "log_read").length, 0);
  assert.equal(seen.filter(e => e.body.history_lost === true).length, 0);

  // Delivery failure must propagate history_lost promptly on the next event (before report_submitted).
  failNextEvent = true;
  const ed1 = { name: "edit", callId: "ed-1", agent: worker, arguments: { path: "a.txt" } };
  await hook("tools/execute", ed1, () => {});
  await hook("tools/result", ed1, { isError: false, value: { text: "ok" } });
  await new Promise(resolve => setImmediate(resolve));

  const ed2 = { name: "edit", callId: "ed-2", agent: worker, arguments: { path: "b.txt" } };
  await hook("tools/execute", ed2, () => {});
  await hook("tools/result", ed2, { isError: false, value: { text: "ok" } });
  await new Promise(resolve => setImmediate(resolve));

  const lostEv = seen.find(e => e.path === "/witness/events" && e.body.history_lost === true);
  assert.ok(lostEv, "history_lost must be sent on the next event without waiting for report_submitted");
  assert.notEqual(lostEv.body.type, "report_submitted");

  // Denied run_check without checkStarted must not emit an orphan check_finished.
  const deniedCheck = { name: "run_check", callId: "chk-denied", agent: worker, arguments: { program: "node" } };
  await hook("tools/result", deniedCheck, {
    isError: true,
    value: { check_id: "chk-denied", status: "denied", authorization: "denied", proof_eligible: false },
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(seen.filter(e => e.body.type === "check_finished").length, 0);

  // Oversized goal/requirements/specs must be bounded <= 60 KiB for /witness/evaluate.
  await hook("agent/turn-stopping", { agent: worker });
  await new Promise(resolve => setImmediate(resolve));
  const evalReq = seen.find(e => e.path === "/witness/evaluate");
  assert.ok(evalReq, "expected /witness/evaluate request");
  assert.ok(evalReq.rawBytes <= 60 * 1024, `evaluate body too large: ${evalReq.rawBytes}`);
});

test("untrackedWriter survives checkpoint restore alongside tracked pendingWriters and re-emits on begin", async t => {
  const prevDiag = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  const diagDir = mkdtempSync(join(tmpdir(), "witness-untracked-restore-"));
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = diagDir;
  t.after(() => {
    if (prevDiag === undefined) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = prevDiag;
    rmSync(diagDir, { recursive: true, force: true });
  });
  const events = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === "/witness/config") {
      return Response.json({
        mode: "advisory", workflow_mode: "advisory",
        automatic_diagnostics: true, experimental_review: true,
      });
    }
    if (path === "/witness/events") {
      events.push(JSON.parse(init.body));
      return Response.json({ ok: true });
    }
    if (path === "/witness/diagnose") {
      return Response.json({ status: "ready", requirements: ["Run tests"] });
    }
    return Response.json({});
  });
  const worker = makeAgent("untracked-restore-worker");
  const ctx1 = makeCtx();
  apply(ctx1, { baseURL: "http://127.0.0.1:9", controlToken: "tok" });
  const hook1 = (event, ...args) => ctx1.hooks.get(event)(...args);
  await hook1("agent/pre-step", {
    agent: worker, turn: 1, step: 1,
    messages: [{ source: { kind: "user" }, content: [{ type: "text", text: "Fix and verify" }] }],
  }, () => ({ kind: "enter" }));
  await new Promise(resolve => setImmediate(resolve));

  const bgTracked = { name: "bash", callId: "bg-t", agent: worker, arguments: { command: "touch tracked.txt" } };
  await hook1("tools/execute", bgTracked, () => {});
  await hook1("tools/result", bgTracked, { isError: false, value: { jobId: "job-1", text: "started background job job-1" } });

  const bgUntracked = { name: "bash", callId: "bg-u", agent: worker, arguments: { command: "touch untracked.txt &" } };
  await hook1("tools/execute", bgUntracked, () => {});
  await hook1("tools/result", bgUntracked, { isError: false, value: { text: "started without job id" } });
  await new Promise(resolve => setImmediate(resolve));

  // Simulate process restart and new turn inheriting both tracked job and untrackedWriter.
  const eventsBefore = events.length;
  const ctx2 = makeCtx();
  apply(ctx2, { baseURL: "http://127.0.0.1:9", controlToken: "tok" });
  const hook2 = (event, ...args) => ctx2.hooks.get(event)(...args);
  await hook2("agent/pre-step", {
    agent: worker, turn: 2, step: 1,
    messages: [{ source: { kind: "user" }, content: [{ type: "text", text: "Follow-up task" }] }],
  }, () => ({ kind: "enter" }));
  await new Promise(resolve => setImmediate(resolve));

  const reemitted = events.slice(eventsBefore).filter(e => e.type === "writer_started");
  assert.ok(
    reemitted.some(e => typeof e.writer_id === "string" && e.writer_id.startsWith("unknown-")),
    `expected inherited unknown writer_started, got ${JSON.stringify(reemitted)}`,
  );
});
