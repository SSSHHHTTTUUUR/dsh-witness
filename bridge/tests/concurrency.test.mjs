import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { apply } from "../witness-bridge.mjs";
import { createProgressDetector } from "../witness-progress.mjs";

function makeCtx() {
  const hooks = new Map();
  const tools = new Map();
  const whens = new Map();
  const commands = new Map();
  const registeredRoots = [];
  return {
    hooks,
    toolsMap: tools,
    whensMap: whens,
    commandsMap: commands,
    registeredRoots,
    tools: {
      guard() {},
      register(definition, options) {
        tools.set(definition.name, definition);
        if (options?.when) whens.set(definition.name, options.when);
        return () => {
          tools.delete(definition.name);
          whens.delete(definition.name);
        };
      },
    },
    commands: { register(definition) { commands.set(definition.name, definition); } },
    sandboxPolicy: {
      registerWritableRoot(session, directory) {
        registeredRoots.push({ session, directory });
        return () => {};
      },
    },
    on(event, handler) {
      hooks.set(event, handler);
      return () => {
        if (hooks.get(event) === handler) hooks.delete(event);
      };
    },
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

const flush = () => new Promise((resolve) => setImmediate(resolve));

async function waitFor(predicate, what) {
  for (let i = 0; i < 400; i += 1) {
    if (predicate()) return;
    await flush();
  }
  throw new Error(`timed out waiting for ${what}`);
}

function defaultDiagnose(body) {
  if (body.kind === "triage") {
    return {
      status: "ready", classification: "staged",
      requirements: ["Implement feature", "Run tests"], plan: "Edit and verify",
    };
  }
  if (body.kind === "plan_review") return { status: "verified", summary: "Plan approved", items: [] };
  if (body.kind === "course_check") return { status: "aligned", summary: "Aligned", items: [] };
  if (body.kind === "acceptance") return { status: "verified", summary: "Verified", items: [] };
  return { status: "verified", items: [] };
}

async function createBridge(t, options = {}) {
  const flags = { workflow_mode: "off", ...(options.flags || {}) };
  const calls = { diagnose: [], pre: [], post: [], control: [], approvalAssess: [] };
  const worker = makeAgent(options.workerId || "worker");
  const ctx = makeCtx();
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const pathname = new URL(String(url)).pathname;
    const body = init?.body ? JSON.parse(init.body) : null;
    if (pathname === "/witness/config") return Response.json(flags);
    if (pathname === "/witness/pre-execute") {
      calls.pre.push({ body, headers: init?.headers });
      if (typeof options.preExecute === "function") {
        const reply = await options.preExecute(body);
        if (reply) return Response.json(reply);
      }
      return Response.json({ action: "allow", reason: "" });
    }
    if (pathname === "/witness/post-execute") {
      calls.post.push({ body, headers: init?.headers });
      const reply = typeof options.postExecute === "function" ? await options.postExecute(body) : null;
      return Response.json(reply || { steer: null, stage: "execute", consecutive_stop_signals: 0 });
    }
    if (pathname === "/witness/diagnose") {
      calls.diagnose.push({ body, headers: init?.headers });
      const reply = typeof options.respond === "function"
        ? await options.respond(body)
        : defaultDiagnose(body);
      return Response.json(reply);
    }
    if (pathname === "/witness/diagnostic-event") return new Response(null, { status: 204 });
    if (pathname === "/witness/deny-log") return new Response(null, { status: 204 });
    if (pathname === "/witness/release") return Response.json({ released: true });
    if (pathname === "/witness/approval-assess") {
      calls.approvalAssess.push({ body, headers: init?.headers });
      const reply = typeof options.assess === "function" ? await options.assess(body) : { match: false };
      return Response.json(reply);
    }
    if (pathname === "/witness/control") {
      calls.control.push({ body, headers: init?.headers });
      const reply = typeof options.control === "function" ? await options.control(body) : null;
      return Response.json(reply || {
        command: body?.command || "status",
        stage: "execute", triage: "staged", bypass: false,
        dirty: false, per_turn_judge: false,
      });
    }
    throw new Error(`unexpected route ${pathname}`);
  });
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: options.reminders !== false,
    metadata: {
      bridge_version: "0.4.1",
      model: "deepseek-v4.1-flash",
      compaction: { thresholdRatio: 0.25, retainTokens: 36000 },
      profile: "headless",
    },
  });
  await flush();
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  const step = (agent, text = "", number = 1, turn = 1) => {
    const messages = text ? [{ source: { kind: "user" }, content: text }] : [];
    return hook("agent/pre-step", { agent, messages, step: number, turn }, () => ({
      kind: "enter", messages,
    }));
  };
  const tryPre = (exec, next = async () => ({ kind: "allow" })) =>
    hook("tools/pre-execute", exec, next);
  const start = async (exec) => {
    const decision = await tryPre(exec);
    assert.equal(decision?.kind, "allow", `pre-execute should allow: ${JSON.stringify(decision)}`);
    await hook("tools/execute", exec, () => undefined);
  };
  const postOnly = (exec, result, downstream = async () => ({})) =>
    hook("tools/post-execute", exec, result, downstream);
  const complete = async (exec, result) => {
    const downstream = await postOnly(exec, result, async () => ({ additionalContexts: [] }));
    hook("tools/result", exec, result);
    return downstream;
  };
  const run = async (agent, name, args, result) => {
    const exec = {
      name, agent, arguments: args,
      callId: `${agent.id}-${name}-${calls.pre.length}-${calls.post.length}`,
    };
    await start(exec);
    return complete(exec, result);
  };
  const stop = async (agent) => {
    await hook("agent/turn-stopping", { agent });
    for (let i = 0; i < 5; i += 1) await flush();
  };
  const status = async (agent) =>
    (await ctx.commandsMap.get("witness").handler({ rawInput: "status", agent })).text;
  const event = (agent, type, seq, data) => hook("session/event", agent.session, { type, seq, data });
  const compact = (agent, id, baseSeq = 100) => {
    event(agent, "compaction/prune", baseSeq, {
      shadowedRange: { start: 1, end: 20 }, shadowedSeqs: [1, 2, 3], shadowedTokenCount: 900,
    });
    event(agent, "tool/result", baseSeq + 1, {});
    event(agent, "compaction/start", baseSeq + 2, { compactionId: id, turn: 1 });
    event(agent, "compaction/summary", baseSeq + 3, {
      compactionId: id,
      summary: [{ type: "text", text: "PRIVATE SUMMARY" }],
      shadowedRange: { start: 1, end: 20 }, shadowedSeqs: [1, 2, 3],
      shadowedTokenCount: 900, provider: "test-provider", model: "test-model", maxTokens: 4096,
    });
    event(agent, "user/message", baseSeq + 4, {
      source: { kind: "compact-checkpoint", compactionId: id },
      content: [{ type: "text", text: "PRIVATE CHECKPOINT" }],
    });
    event(agent, "compaction/end", baseSeq + 5, { compactionId: id });
  };
  const deliverAnchor = async (agent, number = 2) => {
    const next = await step(agent, "", number, 1);
    assert.equal(next?.kind, "enter");
    const anchor = (next.messages || []).find(
      (message) => message?.source?.kind === "witness-bridge" && message.source.form === "compaction-anchor",
    );
    return anchor?.content?.[0]?.text || "";
  };
  return {
    ctx, calls, worker, hook, step, tryPre, start, postOnly, complete, run,
    stop, status, event, compact, deliverAnchor,
  };
}

const editResult = (text = "Edited") => ({
  isError: false, value: { exitCode: null }, content: [{ type: "text", text }],
});
const shellResult = (text, { exitCode = 0, isError = false, value, error } = {}) => ({
  isError,
  value: value ?? { exitCode },
  ...(error ? { error } : {}),
  content: [{ type: "text", text }],
});

test("parallel edit and verifier use mutation epochs in both completion orders and two edits", async (t) => {
  const bridge = await createBridge(t, { flags: { workflow_mode: "off" } });
  const { worker } = bridge;

  // Order A: edit finishes first, then a verifier that started before it.
  const workerA = makeAgent("worker-order-a");
  await bridge.step(workerA, "Fix the bug and run cargo test");
  const editA = { name: "edit", agent: workerA, callId: "a-edit", arguments: { file_path: "src/lib.rs" } };
  const testA = { name: "bash", agent: workerA, callId: "a-test", arguments: { command: "cargo test" } };
  await bridge.start(editA);
  await bridge.start(testA);
  await bridge.complete(editA, editResult("Edited src/lib.rs"));
  await bridge.complete(testA, shellResult("tests passed", { exitCode: 0 }));
  await bridge.stop(workerA);
  assert.equal(workerA.steered.length, 1, "stale verifier must not satisfy the reminder");
  assert.match(workerA.steered[0].content[0].text, /Files changed and no requested check has run/);
  const postedA = bridge.calls.post.map((call) => call.body);
  const editPostA = postedA.find((body) => body.call_id === "a-edit");
  const testPostA = postedA.find((body) => body.call_id === "a-test");
  assert.equal(editPostA.mutation, "changed");
  assert.equal(editPostA.stale, undefined);
  assert.equal(testPostA.mutation, "unchanged");
  assert.equal(testPostA.exit_code, 0);
  assert.equal(testPostA.stale, true, "the stale verifier must be marked for the proxy");

  // Stale background verifier that completes after the edit is stale too.
  const workerBg = makeAgent("worker-background-stale");
  await bridge.step(workerBg, "Fix the bug and run cargo test");
  const editBg = { name: "edit", agent: workerBg, callId: "bg-edit", arguments: { file_path: "src/bg.rs" } };
  const launchBg = { name: "bash", agent: workerBg, callId: "bg-launch", arguments: { command: "cargo test" } };
  await bridge.start(editBg);
  await bridge.start(launchBg);
  await bridge.complete(editBg, editResult("Edited src/bg.rs"));
  await bridge.complete(launchBg, shellResult("started background job bg-1", {
    exitCode: null, value: { kind: "background", jobId: "bg-1" },
  }));
  const jobBg = { name: "job_output", agent: workerBg, callId: "bg-output", arguments: { job_id: "bg-1" } };
  await bridge.start(jobBg);
  await bridge.complete(jobBg, shellResult("tests passed", {
    exitCode: 0,
    value: { job: { status: "completed", detail: "exit code: 0" } },
  }));
  await bridge.stop(workerBg);
  assert.equal(workerBg.steered.length, 1);
  assert.match(workerBg.steered[0].content[0].text, /Files changed and no requested check has run/);
  const replay = bridge.calls.post.map((call) => call.body)
    .filter((body) => body.call_id === "bg-launch" && body.exit_code !== null).at(-1);
  assert.equal(replay.tool, "bash");
  assert.equal(replay.command, "cargo test");
  assert.equal(replay.exit_code, 0);
  assert.equal(replay.stale, true);

  // Order B: verifier finishes first while edit is still in flight; the later
  // edit must invalidate the pass.
  const workerB = makeAgent("worker-order-b");
  await bridge.step(workerB, "Fix the bug and run node verify.mjs");
  const editB = { name: "edit", agent: workerB, callId: "b-edit", arguments: { file_path: "src/lib.rs" } };
  const testB = { name: "bash", agent: workerB, callId: "b-test", arguments: { command: "node verify.mjs" } };
  await bridge.start(editB);
  await bridge.start(testB);
  await bridge.complete(testB, shellResult("ok", { exitCode: 0 }));
  await bridge.complete(editB, editResult("Edited src/lib.rs"));
  await bridge.stop(workerB);
  assert.equal(workerB.steered.length, 1);
  assert.match(workerB.steered[0].content[0].text, /Files changed and no requested check has run/);
  const postedB = bridge.calls.post.map((call) => call.body);
  assert.equal(postedB.find((body) => body.call_id === "b-test").stale, undefined);
  assert.equal(postedB.find((body) => body.call_id === "b-edit").mutation, "changed");

  // Order C: two parallel edits both invalidate without losing the second.
  const workerC = makeAgent("worker-order-c");
  await bridge.step(workerC, "Change code and docs and run cargo test");
  const editCode = { name: "edit", agent: workerC, callId: "c-code", arguments: { file_path: "src/lib.rs" } };
  const editDocs = { name: "edit", agent: workerC, callId: "c-docs", arguments: { file_path: "docs/guide.md" } };
  await bridge.start(editCode);
  await bridge.start(editDocs);
  await bridge.complete(editCode, editResult("Edited src/lib.rs"));
  await bridge.complete(editDocs, editResult("Edited docs/guide.md"));
  await bridge.stop(workerC);
  assert.equal(workerC.steered.length, 1);
  assert.match(workerC.steered[0].content[0].text, /Files changed and no requested check has run/);
  const postedC = bridge.calls.post.map((call) => call.body);
  for (const id of ["c-code", "c-docs"]) {
    const body = postedC.find((entry) => entry.call_id === id);
    assert.equal(body.mutation, "changed");
    assert.equal(body.stale, undefined, "mutations are never stale observations");
  }
});

test("parallel read-only fan records all evidence without a false course check", async (t) => {
  const bridge = await createBridge(t, {
    flags: { workflow_mode: "advisory", automatic_diagnostics: true },
    reminders: false,
  });
  const { worker } = bridge;
  await bridge.step(worker, "Inspect the files and run tests");
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "triage"), "triage");
  for (let i = 0; i < 4; i += 1) await flush();

  const execs = [
    { name: "read", agent: worker, callId: "fan-read-0", arguments: { path: "src/a.rs" } },
    { name: "read", agent: worker, callId: "fan-read-1", arguments: { path: "src/b.rs" } },
    { name: "read", agent: worker, callId: "fan-read-2", arguments: { path: "README.md" } },
    { name: "grep", agent: worker, callId: "fan-grep", arguments: { pattern: "export", path: "src" } },
    { name: "glob", agent: worker, callId: "fan-glob", arguments: { pattern: "**/*.rs" } },
    { name: "bash", agent: worker, callId: "fan-ls", arguments: { command: "ls src" } },
  ];
  const results = [
    shellResult("export const a = 1;"),
    shellResult("export const b = 2;"),
    shellResult("# Readme"),
    shellResult("src/a.rs: export const a = 1;"),
    shellResult("src/a.rs\nsrc/b.rs"),
    shellResult("a.rs\nb.rs"),
  ];
  for (const exec of execs) await bridge.hook("tools/execute", exec, () => undefined);
  await Promise.all(execs.map((exec, index) =>
    bridge.hook("tools/post-execute", exec, results[index], async () => ({ additionalContexts: [] }))));
  for (let index = 0; index < execs.length; index += 1) {
    bridge.hook("tools/result", execs[index], results[index]);
  }
  for (let i = 0; i < 5; i += 1) await flush();
  assert.equal(bridge.calls.diagnose.some((call) => call.body.kind === "course_check"), false,
    "successful parallel reads must not trigger a loop signal");

  // Distinct permission-denied failures in one parallel fan are not one
  // repeated strategy; identical failures still reach the detector once.
  const deniedWorker = makeAgent("fan-denied");
  await bridge.step(deniedWorker, "Investigate the restricted files");
  await waitFor(() => bridge.calls.diagnose.filter((call) => call.body.kind === "triage").length >= 2, "triage 2");
  for (let i = 0; i < 4; i += 1) await flush();
  const failedExecs = [0, 1, 2].map((i) => ({
    name: "read", agent: deniedWorker, callId: `deny-${i}`, arguments: { path: `restricted-${i}.txt` },
  }));
  const failedResults = [0, 1, 2].map((i) => shellResult(
    `Permission denied: restricted-${i}.txt`, { exitCode: 1, isError: true },
  ));
  for (const exec of failedExecs) await bridge.hook("tools/execute", exec, () => undefined);
  for (let index = 0; index < failedExecs.length; index += 1) {
    await bridge.hook("tools/post-execute", failedExecs[index], failedResults[index], async () => ({}));
    bridge.hook("tools/result", failedExecs[index], failedResults[index]);
  }
  for (let i = 0; i < 5; i += 1) await flush();
  assert.equal(bridge.calls.diagnose.some((call) => call.body.kind === "course_check"), false,
    "distinct failed targets must not trigger a false repeated-failure signal");

  // The detector still reports two identical failures, matching the existing
  // repeated-denial contract.
  const repeated = { name: "bash", agent: deniedWorker, arguments: { command: "untrusted argument" } };
  for (let i = 0; i < 2; i += 1) {
    bridge.hook("tools/result", { ...repeated }, {
      isError: true, content: [{ type: "text", text: "Error: Blocked by policy. Private message" }],
    });
  }
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "course_check"), "course check");
  assert.equal(bridge.calls.diagnose.filter((call) => call.body.kind === "course_check").length, 1);

  await bridge.stop(worker);
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "acceptance"), "acceptance");
  const acceptance = bridge.calls.diagnose.filter((call) => call.body.kind === "acceptance").at(-1);
  const readEvidence = acceptance.body.evidence.filter((entry) => entry.ok &&
    ["read", "grep", "glob", "bash"].includes(entry.tool));
  assert.equal(readEvidence.length, 6, "all six parallel observations must reach acceptance");
});

test("stale progress snapshots from the legacy category format still detect repeats", () => {
  const detector = createProgressDetector({ failure: "permission_denied", reported: false }, 0);
  const result = {
    isError: true, value: { exitCode: 1 }, content: [{ type: "text", text: "Permission denied" }],
  };
  assert.equal(detector({
    name: "read", arguments: { path: "a.txt" }, result, failed: true, revision: 0,
  }), "repeated_failure_no_progress: permission_denied");
});

test("experimental review invalidates stale checks and parallel code plus docs edits", async (t) => {
  const bridge = await createBridge(t, {
    flags: {
      workflow_mode: "experimental-review", experimental_review: true, automatic_diagnostics: true,
    },
    reminders: false,
  });

  // Order A.
  const workerA = bridge.worker;
  await bridge.step(workerA, "Update source and run cargo test");
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "triage"), "triage A");
  for (let i = 0; i < 4; i += 1) await flush();
  await bridge.run(workerA, "bash", { command: "cargo test" }, shellResult("baseline pass", { exitCode: 0 }));
  assert.match(await bridge.status(workerA), /evidence=1/);
  const editA = { name: "edit", agent: workerA, callId: "exp-edit-a", arguments: { file_path: "src/lib.rs" } };
  const checkA = { name: "bash", agent: workerA, callId: "exp-check-a", arguments: { command: "cargo test" } };
  await bridge.start(editA);
  await bridge.start(checkA);
  await bridge.complete(editA, editResult("Edited src/lib.rs"));
  await bridge.complete(checkA, shellResult("stale pass", { exitCode: 0 }));
  assert.match(await bridge.status(workerA), /evidence=0/,
    "the stale verifier must not revive evidence after the edit");
  await bridge.stop(workerA);
  assert.match(await bridge.status(workerA), /acceptance=unverified/);
  const postA = bridge.calls.post.map((call) => call.body);
  assert.equal(postA.find((body) => body.call_id === "exp-check-a").stale, true);

  // Order B.
  const workerB = makeAgent("experimental-b");
  await bridge.step(workerB, "Update source and run cargo test");
  await waitFor(() => bridge.calls.diagnose.filter((call) => call.body.kind === "triage").length >= 2, "triage B");
  for (let i = 0; i < 4; i += 1) await flush();
  await bridge.run(workerB, "bash", { command: "cargo test" }, shellResult("baseline pass", { exitCode: 0 }));
  const editB = { name: "edit", agent: workerB, callId: "exp-edit-b", arguments: { file_path: "src/lib.rs" } };
  const checkB = { name: "bash", agent: workerB, callId: "exp-check-b", arguments: { command: "cargo test" } };
  await bridge.start(editB);
  await bridge.start(checkB);
  await bridge.complete(checkB, shellResult("still old state", { exitCode: 0 }));
  assert.match(await bridge.status(workerB), /evidence=1/);
  await bridge.complete(editB, editResult("Edited src/lib.rs"));
  assert.match(await bridge.status(workerB), /evidence=0/,
    "the edit finishing last must invalidate the verifier result");

  // Order C: code + docs edits. Targeted invalidation keeps the catalog
  // observation, stales source/docs reads and the local check, and advances
  // the task revision once per edit.
  const workerC = makeAgent("experimental-c");
  await bridge.step(workerC, "Update code and docs, inspect catalog and run cargo test");
  await waitFor(() => bridge.calls.diagnose.filter((call) => call.body.kind === "triage").length >= 3, "triage C");
  for (let i = 0; i < 4; i += 1) await flush();
  await bridge.run(workerC, "read", { path: "src/lib.rs" }, shellResult("source contents"));
  await bridge.run(workerC, "read", { path: "docs/guide.md" }, shellResult("docs contents"));
  await bridge.run(workerC, "bash", { command: "cargo test" }, shellResult("pass", { exitCode: 0 }));
  await bridge.run(workerC, "bash", { command: "cat catalog.json" }, shellResult("catalog model 1214", { exitCode: 0 }));
  assert.match(await bridge.status(workerC), /evidence=4/);
  const editCode = { name: "edit", agent: workerC, callId: "c-code", arguments: { file_path: "src/lib.rs" } };
  const editDocs = { name: "edit", agent: workerC, callId: "c-docs", arguments: { file_path: "docs/guide.md" } };
  await bridge.start(editCode);
  await bridge.start(editDocs);
  await bridge.complete(editCode, editResult("Edited src/lib.rs"));
  await bridge.complete(editDocs, editResult("Edited docs/guide.md"));
  assert.match(await bridge.status(workerC), /evidence=1/,
    "only the unrelated catalog observation should remain active");
  await bridge.run(workerC, "bash", { command: "cargo test" }, shellResult("fresh pass", { exitCode: 0 }));
  assert.match(await bridge.status(workerC), /evidence=2/);
  await bridge.stop(workerC);
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "acceptance"), "acceptance C");
  const acceptance = bridge.calls.diagnose.filter((call) => call.body.kind === "acceptance").at(-1);
  const fresh = acceptance.body.evidence.find((entry) => /^r2-\d+$/.test(entry.id));
  assert.ok(fresh, "fresh verifier evidence must carry the twice-advanced task revision");
  assert.equal(fresh.tool, "bash");
  assert.match(fresh.text, /fresh pass/);
  const nonChange = acceptance.body.evidence.filter((entry) => entry.scope?.kind !== "workspace_change");
  assert.equal(nonChange.some((entry) => /src\/lib\.rs|docs\/guide\.md|baseline|still old state/.test(entry.text)), false);
  const changeEntries = acceptance.body.evidence.filter((entry) => entry.scope?.kind === "workspace_change");
  assert.ok(changeEntries.length >= 2);
  for (const entry of changeEntries) {
    assert.equal(entry.ok, false);
    assert.equal(entry.status, "unverified");
    assert.equal(entry.check?.proof_eligible, false);
    assert.doesNotMatch(entry.text, /baseline|still old state/);
  }
});

test("compaction anchor ignores stale verifiers in both orders and keeps the workspace changes", async (t) => {
  const bridge = await createBridge(t, {
    flags: { workflow_mode: "off", automatic_diagnostics: false },
    reminders: false,
  });

  // Order A: edit first, stale pass second. The dead end must stay and no
  // stale passing check may appear as confirmed evidence.
  const workerA = makeAgent("compaction-a");
  await bridge.step(workerA, "Fix the parser and run cargo test");
  await bridge.run(workerA, "bash", { command: "cargo test" },
    shellResult("old syntax error", { exitCode: 1, isError: true }));
  const editA = { name: "edit", agent: workerA, callId: "cmp-a-edit", arguments: { file_path: "src/lib.rs" } };
  const checkA = { name: "bash", agent: workerA, callId: "cmp-a-check", arguments: { command: "cargo test" } };
  await bridge.start(editA);
  await bridge.start(checkA);
  await bridge.complete(editA, editResult("Edited src/lib.rs"));
  await bridge.complete(checkA, shellResult("stale pass", { exitCode: 0 }));
  bridge.compact(workerA, "cmp-a");
  const anchorA = await bridge.deliverAnchor(workerA, 2);
  assert.match(anchorA, /\[change\] \[edit\] changed src\/lib\.rs/);
  assert.match(anchorA, /Dead ends \/ do not repeat without new evidence:\n- \[failed check\] \[bash\] cargo test \[exit 1\] :: old syntax error/);
  assert.doesNotMatch(anchorA, /cargo test \[exit 0\]/);
  assert.doesNotMatch(anchorA, /stale pass/);

  // Order B: passing verifier finishes first, then the edit. The check is
  // cleared as confirmed evidence (and its label-based dead end was cleared
  // by the pass) and the post-edit anchor only claims the change.
  const workerB = makeAgent("compaction-b");
  await bridge.step(workerB, "Fix the parser and run node verify.mjs");
  await bridge.run(workerB, "bash", { command: "node verify.mjs" },
    shellResult("old failure", { exitCode: 1, isError: true }));
  const editB = { name: "edit", agent: workerB, callId: "cmp-b-edit", arguments: { file_path: "src/lib.rs" } };
  const checkB = { name: "bash", agent: workerB, callId: "cmp-b-check", arguments: { command: "node verify.mjs" } };
  await bridge.start(editB);
  await bridge.start(checkB);
  await bridge.complete(checkB, shellResult("ok", { exitCode: 0 }));
  await bridge.complete(editB, editResult("Edited src/lib.rs"));
  bridge.compact(workerB, "cmp-b");
  const anchorB = await bridge.deliverAnchor(workerB, 2);
  assert.match(anchorB, /\[change\] \[edit\] changed src\/lib\.rs/);
  assert.doesNotMatch(anchorB, /node verify\.mjs \[exit 0\]/);
  assert.doesNotMatch(anchorB, /Dead ends \/ do not repeat without new evidence:\n- \[failed check\]/);

  // Order C: two parallel edits both count; old checks/observations clear.
  const workerC = makeAgent("compaction-c");
  await bridge.step(workerC, "Update code and docs");
  await bridge.run(workerC, "bash", { command: "cargo test" }, shellResult("pass", { exitCode: 0 }));
  await bridge.run(workerC, "read", { path: "src/lib.rs" }, shellResult("old source"));
  const editCode = { name: "edit", agent: workerC, callId: "cmp-c-code", arguments: { file_path: "src/lib.rs" } };
  const editDocs = { name: "edit", agent: workerC, callId: "cmp-c-docs", arguments: { file_path: "docs/guide.md" } };
  await bridge.start(editCode);
  await bridge.start(editDocs);
  await bridge.complete(editCode, editResult("Edited src/lib.rs"));
  await bridge.complete(editDocs, editResult("Edited docs/guide.md"));
  bridge.compact(workerC, "cmp-c");
  const anchorC = await bridge.deliverAnchor(workerC, 2);
  assert.match(anchorC, /\[change\] \[edit\] changed docs\/guide\.md/);
  assert.doesNotMatch(anchorC, /old source/);
  assert.doesNotMatch(anchorC, /cargo test \[exit 0\]/);
});

test("partial local deny, proxy deny, and ABORTED_BEFORE_DISPATCH leave sibling proof intact", async (t) => {
  const bridge = await createBridge(t, {
    flags: { workflow_mode: "advisory", automatic_diagnostics: true },
    reminders: false,
    preExecute: (body) => body.command === "touch forbidden.txt"
      ? { action: "deny", reason: "proxy denied this write" }
      : null,
  });
  const { worker } = bridge;
  await bridge.step(worker, "Update source and inspect files");
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "triage"), "triage");
  for (let i = 0; i < 4; i += 1) await flush();
  await bridge.run(worker, "read", { path: "src/lib.rs" }, shellResult("source contents"));
  assert.match(await bridge.status(worker), /evidence=1/);

  // One denied edit and one allowed read in the same batch: the denial is
  // not a mutation and does not discard the sibling's observation.
  const deniedEdit = {
    name: "edit", agent: worker, callId: "deny-local-edit", arguments: { file_path: "~/.ssh/config" },
  };
  const localDecision = await bridge.tryPre(deniedEdit);
  assert.equal(localDecision?.kind, "deny");
  await bridge.complete(deniedEdit, {
    isError: true, value: { exitCode: null }, content: [{ type: "text", text: "denied locally" }],
  });
  const allowedRead = { name: "read", agent: worker, callId: "allowed-read", arguments: { path: "docs/guide.md" } };
  await bridge.start(allowedRead);
  await bridge.complete(allowedRead, shellResult("docs contents"));
  assert.match(await bridge.status(worker), /evidence=2/);

  // A proxy pre-execute deny behaves the same.
  const proxyDenied = {
    name: "bash", agent: worker, callId: "deny-proxy-bash", arguments: { command: "touch forbidden.txt" },
  };
  const proxyDecision = await bridge.tryPre(proxyDenied);
  assert.equal(proxyDecision?.kind, "deny");
  assert.match(proxyDecision.reason, /proxy denied/);
  await bridge.complete(proxyDenied, {
    isError: true, value: { exitCode: null }, content: [{ type: "text", text: "proxy denied" }],
  });

  // ABORTED_BEFORE_DISPATCH is synthesized for skipped calls and bypasses
  // normal hook dispatch in DSH. If a host still delivers its result to the
  // hooks, it must not act as a failure, mutation, or observation.
  const aborted = {
    name: "edit", agent: worker, callId: "aborted-edit", arguments: { file_path: "src/other.rs" },
  };
  await bridge.complete(aborted, {
    isError: true,
    value: { exitCode: null },
    error: { info: { name: "AbortError", code: "ABORTED_BEFORE_DISPATCH" } },
    content: [{ type: "text", text: "Error: tool call aborted before dispatch" }],
  });
  assert.match(await bridge.status(worker), /evidence=2/);
  const posted = bridge.calls.post.map((call) => call.body);
  for (const id of ["deny-local-edit", "allowed-read", "deny-proxy-bash", "aborted-edit"]) {
    assert.equal(posted.find((body) => body.call_id === id).mutation, "unchanged", id);
  }
  await bridge.stop(worker);
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "acceptance"), "acceptance");
  const acceptance = bridge.calls.diagnose.filter((call) => call.body.kind === "acceptance").at(-1);
  assert.equal(acceptance.body.evidence.length, 2);
  assert.doesNotMatch(JSON.stringify(acceptance.body.evidence), /aborted|denied|forbidden/);
});

test("concurrent post-execute calls keep their own stashed notices without loss or duplicates", async (t) => {
  const bridge = await createBridge(t, {
    flags: { workflow_mode: "off" },
    reminders: false,
    preExecute: (body) => ({ action: "warn", reason: `warn:${body.command}` }),
    postExecute: (body) => ({ steer: `steer:${body.command}`, stage: "execute", consecutive_stop_signals: 0 }),
  });
  const agentA = makeAgent("notices-a");
  const agentB = makeAgent("notices-b");
  const execs = [
    { name: "bash", agent: agentA, callId: "shared", arguments: { command: "echo A" } },
    { name: "bash", agent: agentB, callId: "shared", arguments: { command: "echo B" } },
    { name: "bash", agent: agentA, callId: "second", arguments: { command: "echo C" } },
  ];
  await Promise.all(execs.map((exec) => bridge.tryPre(exec)));
  const results = await Promise.all(execs.map((exec, index) =>
    bridge.postOnly(exec, shellResult("ok", { exitCode: 0 }), async () => {
      for (let i = 0; i <= index; i += 1) await flush();
      return { additionalContexts: [] };
    })));
  const texts = results.map((result) => result.additionalContexts.map((note) => note.content[0].text));
  assert.deepEqual(texts, [
    ["[witness] warn:echo A", "[witness] steer:echo A"],
    ["[witness] warn:echo B", "[witness] steer:echo B"],
    ["[witness] warn:echo C", "[witness] steer:echo C"],
  ]);
  // A repeated post-execute for the same call has no stashed duplicate.
  const again = await bridge.postOnly(execs[0], shellResult("ok", { exitCode: 0 }));
  assert.deepEqual(again.additionalContexts.map((note) => note.content[0].text), ["[witness] steer:echo A"]);
});

test("concurrent todo_write and exit_plan_mode serialize plan review on the newest plan", async (t) => {
  let releaseFirst;
  const firstReview = new Promise((resolve) => { releaseFirst = resolve; });
  let inFlight = 0;
  let maxInFlight = 0;
  const reviews = [];
  const bridge = await createBridge(t, {
    flags: {
      workflow_mode: "experimental-review", experimental_review: true, automatic_diagnostics: true,
    },
    reminders: false,
    respond: async (body) => {
      if (body.kind === "triage") return defaultDiagnose(body);
      if (body.kind === "plan_review") {
        reviews.push(body.plan);
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          if (reviews.length === 1) {
            await firstReview;
            return { status: "unverified", summary: "first plan gap", items: [] };
          }
          return { status: "verified", summary: "newest plan approved", items: [] };
        } finally {
          inFlight -= 1;
        }
      }
      return defaultDiagnose(body);
    },
  });
  const { worker } = bridge;
  await bridge.step(worker, "Build the feature");
  await waitFor(() => bridge.calls.diagnose.some((call) => call.body.kind === "triage"), "triage");
  for (let i = 0; i < 4; i += 1) await flush();

  const planA = JSON.stringify([{ content: "Inspect files", status: "pending" }]);
  const todoA = { name: "todo_write", agent: worker, callId: "todo-a", arguments: { todos: JSON.parse(planA) } };
  await bridge.start(todoA);
  await bridge.complete(todoA, shellResult("todos updated", { exitCode: null }));
  await waitFor(() => reviews.length === 1, "first plan review");

  // The worker submits a newer plan while the first review is still in flight.
  const planB = JSON.stringify([
    { content: "Inspect files", status: "completed" },
    { content: "Publish release", status: "pending" },
  ]);
  const exitB = { name: "exit_plan_mode", agent: worker, callId: "plan-b", arguments: { plan: planB } };
  await bridge.start(exitB);
  await bridge.complete(exitB, shellResult("plan submitted", { exitCode: null }));
  await flush();
  assert.equal(reviews.length, 1, "the newer plan must wait for the in-flight review to settle");
  releaseFirst();
  await waitFor(() => reviews.length === 2, "second plan review");
  await flush();
  assert.deepEqual(reviews, [planA, planB]);
  assert.equal(maxInFlight, 1, "plan reviews must not overlap");
  for (let i = 0; i < 20 && !/plan=verified/.test(await bridge.status(worker)); i += 1) await flush();
  assert.match(await bridge.status(worker), /plan=verified/);
  const delivered = await bridge.step(worker, "", 2);
  const deliveredText = (delivered.messages || []).map((message) => message.content?.[0]?.text || "").join("\n");
  assert.doesNotMatch(deliveredText, /first plan gap/, "the superseded review must not deliver a stale notice");
  assert.equal(worker.steered.length, 0, "a verified plan review must not steer");
});

test("concurrent approval asks cannot exceed the grant cap and release rejected slots", async (t) => {
  const workspace = join(process.cwd(), "bridge");
  const scratch = mkdtempSync(join(process.cwd(), ".witness-approval-concurrency-"));
  const previous = process.env.DSH_TUI_WORKSPACE_TARGET;
  process.env.DSH_TUI_WORKSPACE_TARGET = workspace;
  t.after(() => {
    rmSync(scratch, { recursive: true, force: true });
    if (previous === undefined) delete process.env.DSH_TUI_WORKSPACE_TARGET;
    else process.env.DSH_TUI_WORKSPACE_TARGET = previous;
  });
  let releaseAssess;
  const assessGate = new Promise((resolve) => { releaseAssess = resolve; });

  const bridge = await createBridge(t, {
    flags: {
      workflow_mode: "off",
      approval_assist: "assist",
      approval_assist_max_grants: 2,
      approval_assist_scope: [{ root: scratch, modes: ["write"] }],
    },
    reminders: false,
    assess: async () => {
      await assessGate;
      return { match: true };
    },
  });
  await waitFor(() => bridge.ctx.hooks.has("approval/request"), "approval listener");
  const approval = bridge.ctx.hooks.get("approval/request");
  const agent = makeAgent("approval-concurrent");
  const callIds = [0, 1, 2, 3].map((i) => `cap-${i}`);
  for (let i = 0; i < callIds.length; i += 1) {
    const exec = {
      name: "bash", agent, callId: callIds[i],
      arguments: { command: `cp item-${i}.tgz ${scratch}/ && cp other-${i}.tgz /home/user/elsewhere/x` },
    };
    const decision = await bridge.tryPre(exec, async () => ({ kind: "ask" }));
    assert.equal(decision?.kind, "ask");
  }
  const calls = callIds.map((callId) =>
    approval({ agent, toolName: "bash", callId, signal: {} }, async () => "delegated"));
  await waitFor(() => bridge.calls.approvalAssess.length === 2, "two in-flight assess calls");
  // Give the remaining two asks a chance to synchronously observe the full cap.
  for (let i = 0; i < 3; i += 1) await flush();
  releaseAssess();
  const answers = await Promise.all(calls);
  assert.equal(answers.filter((answer) => answer === "rejected").length, 2, JSON.stringify(answers));
  assert.equal(answers.filter((answer) => answer === "delegated").length, 2, JSON.stringify(answers));
  assert.equal(bridge.calls.approvalAssess.length, 2, "capped asks must not call the judge");
  assert.equal(bridge.ctx.registeredRoots.length, 2, "exactly two grants may register roots");
  assert.equal(agent.steered.length, 2);
});

test("progress detector keeps distinct permission failures separate", () => {
  const detector = createProgressDetector(null, 0);
  for (let i = 0; i < 3; i += 1) {
    const signal = detector({
      name: "read", arguments: { path: `restricted-${i}.txt` }, failed: true, revision: 0,
      result: { isError: true, value: { exitCode: 1 }, content: [{ type: "text", text: "Permission denied" }] },
    });
    assert.equal(signal, null);
  }
});
