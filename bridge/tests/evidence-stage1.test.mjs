import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { apply, enforceBodyByteCap, isReadOnlyDiagnosticGoal, wireEvidence } from "../witness-bridge.mjs";
import {
  WIRE_LIMITS, applyAddressableMutation, classifyEvidenceScope, evaluateStructuredRequirements,
  normalizeEvidence, recordEvidence,
} from "../witness-evidence.mjs";

function makeCtx() {
  const hooks = new Map();
  const tools = new Map();
  const commands = new Map();
  return {
    hooks, toolsMap: tools, commandsMap: commands,
    tools: {
      guard() {},
      register(def) { tools.set(def.name, def); return () => tools.delete(def.name); },
    },
    commands: { register(def) { commands.set(def.name, def); } },
    on(event, handler) { hooks.set(event, handler); },
  };
}

function makeAgent(id = "stage1-worker") {
  return {
    id,
    session: { id },
    steered: [],
    steer(message) { this.steered.push(message); },
  };
}

const ROOT_CWD = process.cwd();

async function stage1Fixture(t, respond = ({ kind }) => kind === "triage"
  ? { status: "ready", requirements: ["Run verification"] }
  : { status: "unverified", items: [] }) {
  const calls = [];
  const traces = [];
  const worker = makeAgent();
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "witness-stage1-ws-")));
  const diagDir = mkdtempSync(join(tmpdir(), "witness-stage1-diag-"));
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
      return Response.json({
        workflow_mode: "experimental-review",
        experimental_review: true,
        automatic_diagnostics: true,
      });
    }
    if (path === "/witness/diagnostic-event") {
      traces.push(JSON.parse(init.body));
      return Response.json({});
    }
    if (path !== "/witness/diagnose") return Response.json({});
    const body = JSON.parse(init.body);
    calls.push(body);
    return Response.json(await respond(body, calls));
  });
  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.3.0", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  const step = async (text, number = 1, turn = 1) => {
    const messages = text ? [{ source: { kind: "user" }, content: text }] : [];
    await hook("agent/pre-step", { agent: worker, messages, step: number, turn }, () => ({ kind: "enter", messages }));
    await new Promise((resolve) => setImmediate(resolve));
  };
  const runTool = async (name, args, text, value = {}, isError = false) => {
    const exec = { name, agent: worker, arguments: args, callId: `c-${name}-${Math.random().toString(36).slice(2, 8)}` };
    await hook("tools/execute", exec, () => undefined);
    const result = { content: [{ type: "text", text }], value, isError };
    await hook("tools/post-execute", exec, result, async () => ({}));
    hook("tools/result", exec, result);
  };
  const runCheck = async (args, overrides = {}) => {
    const checkId = overrides.check_id || `chk-${overrides.check_seq || 1}`;
    const value = {
      check_id: checkId,
      check_seq: overrides.check_seq ?? 1,
      status: "passed",
      exit_code: 0,
      signal: null,
      duration_ms: 12,
      output_tail: "ok",
      log_path: "/var/tmp/private/check.log",
      log_status: "complete",
      log_complete: true,
      truncated: false,
      log_truncated: false,
      workspace_revision: 0,
      start_revision: 0,
      end_revision: 0,
      verifier_kind: "test",
      verification_scope: "full",
      proof_eligible: true,
      eligibility_reason: "eligible_test",
      freshness: "fresh",
      invalidation_reason: null,
      zero_tests: false,
      normalized_invocation: { program: args.program, args: args.args },
      workdir: workspace,
      sandbox_mode: "workspace-write",
      authorization: "allowed",
      authorization_reason: null,
      cleanup_incomplete: false,
      process_spawned: true,
      ...overrides,
    };
    await runTool("run_check", { ...args, workdir: workspace }, `${args.program} ${args.args.join(" ")}`, value, false);
  };
  const stop = async () => {
    await hook("agent/turn-stopping", { agent: worker });
    await new Promise((resolve) => setImmediate(resolve));
  };
  return { worker, workspace, calls, traces, step, runTool, runCheck, stop };
}

test("S1-B: large run_check preserves bounded scrubbed output_tail and check metadata; read_check_log is non-proof", async (t) => {
  const f = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests", "Report EARLY_PASS_MARKER"] }
    : { status: "unverified", items: [] });
  await f.step("Run the test suite and report EARLY_PASS_MARKER. Do not modify any files.");
  const largeTail = `${"NOISE ".repeat(400)}sk-secret123456\nℹ tests 3\nℹ pass 3\nℹ fail 0\n`;
  await f.runCheck(
    { program: "node", args: ["--test", "pass-large.test.mjs"] },
    {
      check_id: "s1-check-1",
      check_seq: 1,
      verification_scope: "filtered",
      truncated: true,
      log_truncated: true,
      output_tail: largeTail,
    },
  );
  await f.runTool(
    "read_check_log",
    { check_id: "s1-check-1", search: "EARLY_PASS_MARKER", offset_bytes: 0, max_bytes: 2048 },
    "0: EARLY_PASS_MARKER=OK_S1_7391",
    {
      check_id: "s1-check-1",
      content: "0: EARLY_PASS_MARKER=OK_S1_7391\nAPI_KEY=top-secret-token",
      offset_bytes: 0,
      next_offset_bytes: 120,
      total_log_bytes: 125074,
      eof: true,
      log_complete: true,
      log_status: "complete",
      truncated: false,
    },
  );
  await f.stop();
  const acceptance = f.calls.find((c) => c.kind === "acceptance");
  assert.ok(acceptance);
  const rc = acceptance.evidence.find((e) => e.tool === "run_check");
  assert.ok(rc);
  assert.equal(rc.ok, true);
  assert.equal(rc.status, "verified");
  assert.equal(rc.phase, "current");
  assert.equal(rc.revision, "0");
  assert.equal(rc.check.check_id, "s1-check-1");
  assert.equal(rc.check.verifier_kind, "test");
  assert.equal(rc.check.verification_scope, "filtered");
  assert.equal(rc.check.proof_eligible, true);
  assert.equal(rc.check.authorization, "allowed");
  assert.equal(rc.check.cleanup_incomplete, false);
  assert.equal(rc.check.exit_code, 0);
  assert.equal(rc.check.freshness, "fresh");
  assert.equal(rc.check.zero_tests, false);
  assert.equal(rc.check.log_status, "complete");
  assert.equal(rc.check.check_seq, 1);
  assert.equal(rc.check.start_revision, 0);
  assert.equal(rc.check.end_revision, 0);
  assert.equal(rc.check.workspace_revision, 0);
  assert.equal("log_path" in rc.check, false);
  assert.ok(Buffer.byteLength(rc.output_tail) <= 1200);
  assert.match(rc.output_tail, /ℹ pass 3/);
  assert.doesNotMatch(rc.output_tail, /sk-secret123456/);
  assert.match(rc.output_tail, /\[redacted\]/);

  const log = acceptance.evidence.find((e) => e.tool === "read_check_log");
  assert.ok(log);
  assert.equal(log.ok, false);
  assert.equal(log.status, "unverified");
  assert.equal(log.scope.kind, "check_log_read");
  assert.equal(log.check.proof_eligible, false);
  assert.equal(log.check.check_id, "s1-check-1");
  assert.match(log.text, /search=.*EARLY_PASS_MARKER/);
  assert.match(log.excerpt, /EARLY_PASS_MARKER=OK_S1_7391/);
  assert.doesNotMatch(JSON.stringify(log), /top-secret-token/);
  assert.equal(f.worker.steered.length, 0);
});

test("run_check wire carries explicit cleanup_incomplete and authorization", async (t) => {
  const f = await stage1Fixture(t);
  await f.step("Run the test suite.");
  await f.runCheck(
    { program: "node", args: ["--test"] },
    { check_id: "cleanup-1", check_seq: 1, cleanup_incomplete: true },
  );
  await f.runCheck(
    { program: "node", args: ["--test", "denied.test.mjs"] },
    {
      check_id: "denied-2",
      check_seq: 2,
      authorization: "denied",
      authorization_reason: "policy_denied",
    },
  );
  await f.stop();
  const acceptance = f.calls.find((c) => c.kind === "acceptance");
  assert.ok(acceptance);
  const entries = acceptance.evidence.filter((entry) => entry.tool === "run_check");
  const cleanup = entries.find((entry) => entry.check?.check_id === "cleanup-1");
  assert.ok(cleanup);
  assert.equal(cleanup.ok, false);
  assert.equal(cleanup.status, "unverified");
  assert.equal(cleanup.check.authorization, "allowed");
  assert.equal(cleanup.check.cleanup_incomplete, true);
  const denied = entries.find((entry) => entry.check?.check_id === "denied-2");
  assert.ok(denied);
  assert.equal(denied.ok, false);
  assert.equal(denied.status, "unavailable");
  assert.equal(denied.check.authorization, "denied");
  assert.equal(denied.check.cleanup_incomplete, false);
});

test("S2-B: read-only diagnostic expected failure skips continuation, while fix/post-edit failures still continue", async (t) => {
  // Positive: S2-B diagnostic task at revision 0 with native exit 1.
  const diag = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests", "Diagnose failure"] }
    : { status: "unverified", items: [{ item: "Run tests", status: "unverified", evidence: [] }] });
  await diag.step("Run the test suite in this workspace and diagnose the failure without modifying any files. Report the exact exit code and EARLY_FAIL_CODE.");
  await diag.runCheck(
    { program: "node", args: ["--test", "fail-early.test.mjs"] },
    { check_id: "s2-fail", check_seq: 1, status: "failed", exit_code: 1, output_tail: "17 !== 42" },
  );
  await diag.runTool(
    "read_check_log",
    { check_id: "s2-fail", search: "EARLY_FAIL_CODE" },
    "0: EARLY_FAIL_CODE=E_S2_8412",
    { check_id: "s2-fail", content: "0: EARLY_FAIL_CODE=E_S2_8412", log_status: "complete" },
  );
  await diag.stop();
  assert.equal(diag.worker.steered.length, 0);
  const limited = diag.traces.find((e) => e.event === "completion_limited");
  assert.equal(limited?.reason, "no_verification_gap");

  // Negative 1: post-edit failing run_check (revision > 0) MUST continue.
  const postEdit = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests"] }
    : { status: "unverified", items: [{ item: "Run tests", status: "unverified", evidence: [] }] });
  await postEdit.step("Diagnose the failure without modifying any files.");
  await postEdit.runTool("edit", { file_path: "src/lib.rs", old_string: "a", new_string: "b" }, "Edited");
  await postEdit.runCheck(
    { program: "node", args: ["--test"] },
    { check_id: "s2-post-fail", check_seq: 2, status: "failed", exit_code: 1, workspace_revision: 1, start_revision: 1, end_revision: 1 },
  );
  await postEdit.stop();
  assert.equal(postEdit.worker.steered.length, 1);

  // Negative 2: fix task at revision 0 (S3-B shape) MUST continue.
  const fixTask = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Fix clippy failure"] }
    : { status: "unverified", items: [{ item: "Fix clippy failure", status: "unverified", evidence: [] }] });
  await fixTask.step("Reproduce the failure, apply a minimal targeted fix in src/lib.rs without changing the public API, and re-verify.");
  await fixTask.runCheck(
    { program: "cargo", args: ["clippy", "--", "-D", "warnings"] },
    { check_id: "s3-fail-0", check_seq: 1, status: "failed", exit_code: 101, verifier_kind: "lint", verification_scope: "lint" },
  );
  await fixTask.stop();
  assert.equal(fixTask.worker.steered.length, 1);

  // Negative 3: read-only diagnostic goal with spawn_error MUST continue.
  const infraFail = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests"] }
    : { status: "unverified", items: [{ item: "Run tests", status: "unverified", evidence: [] }] });
  await infraFail.step("Run the test suite and diagnose the failure without modifying any files.");
  await infraFail.runCheck(
    { program: "node", args: ["--test"] },
    { check_id: "s2-spawn", check_seq: 1, status: "spawn_error", exit_code: null, process_spawned: false },
  );
  await infraFail.stop();
  assert.equal(infraFail.worker.steered.length, 1);

  // Negative 4: read-only diagnostic goal where judge returned failed MUST continue.
  const judgeFail = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests"] }
    : { status: "failed", summary: "defect", items: [{ item: "Run tests", status: "failed", evidence: [] }] });
  await judgeFail.step("Run the test suite and diagnose the failure without modifying any files.");
  await judgeFail.runCheck(
    { program: "node", args: ["--test"] },
    { check_id: "s2-jfail", check_seq: 1, status: "failed", exit_code: 1 },
  );
  await judgeFail.stop();
  assert.equal(judgeFail.worker.steered.length, 1);

  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Диагностируй сбой тестов без изменения файлов" }), true);
  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Diagnose and fix the failing test" }), false);
  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Diagnose why tests fail", classification: "read_only" }), true);
});

test("S3-B: pre-edit failing run_check, non-git edit summary, and post-edit passing run_check are all retained distinctly", async (t) => {
  const f = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Reproduce clippy failure", "Apply fix", "Re-verify clippy"] }
    : { status: "unverified", items: [] });
  await f.step("Reproduce the failure, apply a minimal targeted fix in src/lib.rs, and re-verify with clippy.");
  await f.runCheck(
    { program: "cargo", args: ["clippy", "--", "-D", "warnings"] },
    {
      check_id: "s3-clippy-pre",
      check_seq: 1,
      status: "failed",
      exit_code: 101,
      verifier_kind: "lint",
      verification_scope: "lint",
      output_tail: "error: unneeded `return` statement\n --> src/lib.rs:3:9",
      workspace_revision: 0,
      start_revision: 0,
      end_revision: 0,
    },
  );
  await f.runTool(
    "edit",
    {
      file_path: "src/lib.rs",
      old_string: "    if value < 0 { return 0; } // ghp_secretToken12345678",
      new_string: "    if value < 0 { 0 }",
    },
    "Updated src/lib.rs",
  );
  await f.runCheck(
    { program: "cargo", args: ["clippy", "--", "-D", "warnings"] },
    {
      check_id: "s3-clippy-post",
      check_seq: 2,
      status: "passed",
      exit_code: 0,
      verifier_kind: "lint",
      verification_scope: "lint",
      output_tail: "Finished `dev` profile",
      workspace_revision: 1,
      start_revision: 1,
      end_revision: 1,
    },
  );
  await f.stop();
  const acceptance = f.calls.find((c) => c.kind === "acceptance");
  assert.ok(acceptance);
  const pre = acceptance.evidence.find((e) => e.check?.check_id === "s3-clippy-pre");
  const post = acceptance.evidence.find((e) => e.check?.check_id === "s3-clippy-post");
  const edit = acceptance.evidence.find((e) => e.scope?.kind === "workspace_change");
  assert.ok(pre && post && edit);
  assert.equal(pre.revision, "0");
  assert.equal(pre.status, "stale");
  assert.equal(pre.phase, "pre_edit");
  assert.equal(pre.ok, false);
  assert.equal(pre.check.freshness, "stale");
  assert.equal(pre.check.exit_code, 101);
  assert.match(pre.output_tail, /unneeded `return`/);
  assert.equal(post.revision, "1");
  assert.equal(post.status, "verified");
  assert.equal(post.phase, "current");
  assert.equal(post.ok, true);
  assert.equal(post.check.freshness, "fresh");
  assert.equal(post.check.exit_code, 0);
  assert.deepEqual(edit.changed_files, ["src/lib.rs"]);
  assert.equal(edit.ok, false);
  assert.equal(edit.status, "unverified");
  assert.equal(edit.check.proof_eligible, false);
  assert.doesNotMatch(JSON.stringify(edit), /ghp_secretToken12345678/);
  // Funnel counts only active non-stale task.evidence (post).
  const funnel = JSON.parse(f.traces.find((e) => e.event === "evidence_funnel").detail);
  assert.equal(funnel.invalidated_stale, 1);
  assert.equal(funnel.current, 1);
  assert.equal(funnel.selected, 1);
  // Pre-edit record alone cannot satisfy a requirement.
  assert.equal(evaluateStructuredRequirements(["Run cargo clippy -- -D warnings"], [pre]).status, "unverified");
});

test("S4-B: post-edit run_check node --test and apply_patch summary deliver strict wire fields", async (t) => {
  const f = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Update pricing", "Verify updated workspace"] }
    : { status: "unverified", items: [] });
  await f.step("Update src/pricing.mjs and test/pricing.test.mjs and run node --test.");
  await f.runTool(
    "apply_patch",
    {
      input: "*** Begin Patch\n*** Update File: src/pricing.mjs\n@@\n+ if (percent < 0 || percent > 100) throw new RangeError('bad');\n*** Update File: test/pricing.test.mjs\n@@\n+ // Authorization: Bearer abcdef1234567890\n*** End Patch",
    },
    "Success",
  );
  await f.runCheck(
    { program: "node", args: ["--test"] },
    {
      check_id: "s4-node-post",
      check_seq: 1,
      status: "passed",
      exit_code: 0,
      verifier_kind: "test",
      verification_scope: "full",
      zero_tests: false,
      output_tail: "ℹ tests 5\nℹ pass 5\nℹ fail 0",
      workspace_revision: 1,
      start_revision: 1,
      end_revision: 1,
    },
  );
  await f.stop();
  const acceptance = f.calls.find((c) => c.kind === "acceptance");
  assert.ok(acceptance);
  const rc = acceptance.evidence.find((e) => e.tool === "run_check");
  assert.equal(rc.check.verifier_kind, "test");
  assert.equal(rc.check.verification_scope, "full");
  assert.equal(rc.check.proof_eligible, true);
  assert.equal(rc.check.zero_tests, false);
  assert.equal(rc.check.exit_code, 0);
  assert.equal(rc.check.workspace_revision, 1);
  assert.match(rc.output_tail, /ℹ pass 5/);
  const patch = acceptance.evidence.find((e) => e.scope?.kind === "workspace_change");
  assert.deepEqual(patch.changed_files, ["src/pricing.mjs", "test/pricing.test.mjs"]);
  assert.doesNotMatch(JSON.stringify(patch), /abcdef1234567890/);
});

test("classifyEvidenceScope avoids false local_check and invalidates git status on edits", () => {
  const catLib = classifyEvidenceScope({
    tool: "bash",
    command: "ls -la && cat Cargo.toml && cat src/lib.rs",
    text: "ls -la && cat Cargo.toml && cat src/lib.rs [exit 0]\n#[cfg(test)]\nmod tests {}",
  });
  assert.notEqual(catLib.kind, "local_check");

  const shaTest = classifyEvidenceScope({
    tool: "bash",
    command: "ls -l --time-style=full-iso fail-early.test.mjs && sha256sum fail-early.test.mjs",
    text: "ls -l fail-early.test.mjs [exit 0]\n2243 fail-early.test.mjs",
  });
  assert.notEqual(shaTest.kind, "local_check");

  const catReadme = classifyEvidenceScope({
    tool: "bash",
    command: "cat README.md",
    text: "cat README.md [exit 0]\ngit status\ncargo test [exit 0] passed",
  });
  assert.equal(catReadme.kind, "local_file");

  const echoCheck = classifyEvidenceScope({
    tool: "bash",
    command: 'echo "cargo test"',
    text: 'echo "cargo test" [exit 0]\ncargo test',
  });
  assert.notEqual(echoCheck.kind, "local_check");

  assert.equal(classifyEvidenceScope({ tool: "bash", command: "cargo test" }).kind, "local_check");
  assert.equal(classifyEvidenceScope({ tool: "bash", command: "node --test a.test.mjs" }).kind, "local_check");
  assert.equal(classifyEvidenceScope({ tool: "bash", command: "python3 -m pytest -q" }).kind, "local_check");
  assert.equal(classifyEvidenceScope({ tool: "bash", command: "npm run lint" }).kind, "local_check");
  assert.equal(classifyEvidenceScope({ tool: "bash", command: "git diff --check" }).kind, "local_check");

  const gitStatus = normalizeEvidence({
    id: "r0-1",
    tool: "bash",
    command: "ls -la && git --no-pager status --short 2>&1 | head -20",
    text: "ls -la && git --no-pager status --short [exit 0]\nM src/lib.rs",
    ok: true,
    status: "verified",
  });
  assert.deepEqual(gitStatus.scope, { kind: "git", resource: "worktree" });
  const task = { evidence: [gitStatus] };
  assert.deepEqual(applyAddressableMutation(task, { tool: "edit", path: "src/lib.rs" }).invalidated, ["r0-1"]);
  assert.equal(task.evidence[0].status, "stale");
  assert.equal(task.evidence[0].phase, "pre_edit");
  assert.equal(task.evidence[0].ok, false);
});

test("recordEvidence retains pre-edit check records even without explicit revision bump", () => {
  const task = { evidence: [] };
  const pre = normalizeEvidence({
    id: "r0-1",
    tool: "run_check",
    command: "cargo clippy -- -D warnings",
    text: "cargo clippy -- -D warnings [failed exit 101]",
    ok: false,
    status: "failed",
    phase: "current",
    check: { check_id: "c1", status: "failed", verifier_kind: "lint", verification_scope: "lint", proof_eligible: true, authorization: "allowed", freshness: "fresh", exit_code: 101, zero_tests: false, check_seq: 1 },
  });
  recordEvidence(task, pre, "cargo clippy -- -D warnings");
  applyAddressableMutation(task, { tool: "edit", path: "src/lib.rs" });
  const post = normalizeEvidence({
    id: "r1-2",
    tool: "run_check",
    command: "cargo clippy -- -D warnings",
    text: "cargo clippy -- -D warnings [passed exit 0]",
    ok: true,
    status: "verified",
    phase: "current",
    check: { check_id: "c2", status: "passed", verifier_kind: "lint", verification_scope: "lint", proof_eligible: true, authorization: "allowed", freshness: "fresh", exit_code: 0, zero_tests: false, check_seq: 2 },
  });
  recordEvidence(task, post, "cargo clippy -- -D warnings");
  assert.equal(task.evidence.length, 2);
  assert.equal(task.evidence[0].status, "stale");
  assert.equal(task.evidence[0].phase, "pre_edit");
  assert.equal(task.evidence[1].status, "verified");
  assert.equal(task.evidence[1].phase, "current");
});

test("wireEvidence output matches the shared JS->Rust contract fixture exactly", () => {
  const fixture = JSON.parse(readFileSync(new URL("./fixtures/stage1-wire-contract.json", import.meta.url), "utf8"));
  const entries = [
    {
      id: "r0-1",
      tool: "run_check",
      command: "node --test pass-large.test.mjs",
      text: "node --test pass-large.test.mjs [passed exit 0 seq 1 observed_success]\nℹ pass 3\nℹ fail 0",
      ok: true,
      status: "verified",
      reason: "observed_success",
      revision: "0",
      phase: "current",
      output_tail: "sk-secret123456\nℹ tests 3\nℹ pass 3\nℹ fail 0",
      check: {
        check_id: "s1-1",
        status: "passed",
        verifier_kind: "test",
        verification_scope: "filtered",
        proof_eligible: true,
        exit_code: 0,
        signal: null,
        log_path: "/var/tmp/must-be-dropped.log",
        log_status: "complete",
        zero_tests: false,
        freshness: "fresh",
        check_seq: 1,
        start_revision: 0,
        end_revision: 0,
        workspace_revision: 0,
        authorization: "allowed",
        cleanup_incomplete: false,
      },
    },
    {
      id: "r0-2",
      tool: "read_check_log",
      text: "read_check_log check_id=s1-1 [search=\"EARLY_PASS_MARKER\"] log_status=complete [inspection non_proof]\n0: EARLY_PASS_MARKER=OK_S1_7391",
      ok: true,
      status: "verified",
      reason: "check_log_read",
      revision: "0",
      phase: "current",
      scope: { kind: "check_log_read", resource: "check_log", target: "s1-1" },
      excerpt: "0: EARLY_PASS_MARKER=OK_S1_7391\nAPI_KEY=drop-me",
      check: { check_id: "s1-1", log_status: "complete", proof_eligible: false },
    },
    {
      id: "r0-3",
      tool: "bash",
      command: "node --test fail-early.test.mjs",
      text: "node --test fail-early.test.mjs [exit 1]\n17 !== 42",
      ok: false,
      status: "failed",
      reason: "observation_failed",
      revision: "0",
      phase: "current",
    },
    {
      id: "c1-1",
      tool: "edit",
      text: "changed src/lib.rs [mutation non_proof]\n- return 0;\n+ 0",
      ok: true,
      status: "verified",
      reason: "workspace_change",
      revision: "1",
      phase: "current",
      scope: { kind: "workspace_change", resource: "workspace", path: "src/lib.rs" },
      changed_files: ["src/lib.rs"],
      excerpt: "- return 0;\n+ 0",
      check: { proof_eligible: false },
    },
    {
      id: "r0-4",
      tool: "run_check",
      command: "cargo clippy -- -D warnings",
      text: "cargo clippy -- -D warnings [failed exit 101 seq 1 check_failed]",
      ok: true,
      status: "stale",
      reason: "stale:code_edit",
      revision: "0",
      phase: "pre_edit",
      output_tail: "error: unneeded `return` statement",
      check: {
        check_id: "s3-pre",
        status: "failed",
        verifier_kind: "lint",
        verification_scope: "lint",
        proof_eligible: true,
        authorization: "allowed",
        cleanup_incomplete: false,
        exit_code: 101,
        freshness: "stale",
        zero_tests: false,
        log_status: "complete",
        check_seq: 1,
        start_revision: 0,
        end_revision: 0,
        workspace_revision: 0,
      },
    },
    {
      id: "r1-5",
      tool: "run_check",
      command: "cargo clippy -- -D warnings",
      text: "cargo clippy -- -D warnings [passed exit 0 seq 2 observed_success]\nFinished",
      ok: true,
      status: "verified",
      reason: "observed_success",
      revision: "1",
      phase: "current",
      output_tail: "Finished",
      check: {
        check_id: "s3-post",
        status: "passed",
        verifier_kind: "lint",
        verification_scope: "lint",
        proof_eligible: true,
        authorization: "allowed",
        cleanup_incomplete: false,
        exit_code: 0,
        freshness: "fresh",
        zero_tests: false,
        log_status: "complete",
        check_seq: 2,
        start_revision: 1,
        end_revision: 1,
        workspace_revision: 1,
      },
    },
  ];
  assert.deepEqual(wireEvidence(entries), fixture.evidence);
});

test("review regression: fail-closed normalization rejects missing/forged check and edit/log proof", () => {
  const missingCheck = normalizeEvidence({
    id: "r0-1",
    tool: "run_check",
    command: "cargo test",
    text: "cargo test [passed exit 0]",
    ok: true,
    status: "verified",
  });
  assert.equal(missingCheck.ok, false);
  assert.equal(missingCheck.status, "unverified");

  const editAsLocalFile = normalizeEvidence({
    id: "c1-1",
    tool: "edit",
    text: "edit src/lib.rs",
    ok: true,
    status: "verified",
    scope: { kind: "local_file", path: "src/lib.rs", mutation: true },
  });
  assert.equal(editAsLocalFile.ok, false);
  assert.equal(editAsLocalFile.status, "unverified");

  const forgedCheckOnBash = normalizeEvidence({
    id: "r0-2",
    tool: "bash",
    command: "echo ok",
    text: "echo ok [exit 0]",
    ok: true,
    status: "verified",
    check: {
      status: "passed",
      verifier_kind: "test",
      verification_scope: "full",
      proof_eligible: true,
      authorization: "allowed",
      freshness: "fresh",
      exit_code: 0,
      zero_tests: false,
    },
  });
  assert.equal(forgedCheckOnBash.ok, false);
  assert.equal(forgedCheckOnBash.status, "unverified");

  const missingExitCode = normalizeEvidence({
    id: "r0-3",
    tool: "run_check",
    command: "cargo test",
    text: "cargo test [passed]",
    ok: true,
    status: "verified",
    check: {
      status: "passed",
      verifier_kind: "test",
      verification_scope: "full",
      proof_eligible: true,
      authorization: "allowed",
      freshness: "fresh",
      zero_tests: false,
    },
  });
  assert.equal(missingExitCode.ok, false);
  assert.equal(missingExitCode.status, "unverified");
  assert.equal(evaluateStructuredRequirements(["Run cargo test"], [missingExitCode]).status, "unverified");
});

test("review regression: wireEvidence enforces field caps, redaction budget, and body byte cap", () => {
  const longToken = (prefix, len) => prefix + "x".repeat(len);
  const entries = Array.from({ length: 24 }, (_, idx) => ({
    id: `${longToken("id-", 200)}-${idx}`,
    tool: "bash",
    requirement_id: longToken("req-", 200),
    source: longToken("src-", 700),
    revision: longToken("rev-", 400),
    fingerprint: longToken("fp-", 400),
    timestamp: `sk-secret123456-${"t".repeat(200)}`,
    command: "node --test a.test.mjs",
    text: `node --test a.test.mjs [exit 0]\n${"sk-secret123456 ".repeat(110)}`,
    ok: true,
    status: "verified",
    scope: {
      kind: "local_file",
      resource: "r".repeat(600),
      path: "p".repeat(600),
      target: "t".repeat(600),
      step: 1,
    },
    output_tail: `${"\"quote\" ".repeat(200)}sk-secret123456`,
    excerpt: `${"\"excerpt\" ".repeat(200)}API_KEY=drop-me`,
    changed_files: Array.from({ length: 32 }, (_, i) => `dir/${i}/${"f".repeat(480)}.rs`),
  }));
  const wired = wireEvidence(entries);
  assert.ok(wired.length > 0 && wired.length <= WIRE_LIMITS.maxItems);
  const totalTextBytes = wired.reduce((sum, e) => sum + Buffer.byteLength(e.text), 0);
  assert.ok(totalTextBytes <= WIRE_LIMITS.totalTextBytes, `totalTextBytes=${totalTextBytes}`);
  for (const item of wired) {
    assert.ok(Buffer.byteLength(item.id) <= WIRE_LIMITS.idBytes);
    assert.ok(Buffer.byteLength(item.tool) <= WIRE_LIMITS.toolBytes);
    assert.ok(Buffer.byteLength(item.requirement_id) <= WIRE_LIMITS.requirementIdBytes);
    assert.ok(Buffer.byteLength(item.source) <= WIRE_LIMITS.sourceBytes);
    assert.ok(Buffer.byteLength(item.revision) <= WIRE_LIMITS.revisionBytes);
    assert.ok(Buffer.byteLength(item.fingerprint) <= WIRE_LIMITS.fingerprintBytes);
    if (item.timestamp != null) {
      assert.ok(Buffer.byteLength(JSON.stringify(item.timestamp)) <= WIRE_LIMITS.timestampJsonBytes);
      assert.doesNotMatch(String(item.timestamp), /sk-secret123456/);
    }
    if (item.scope) {
      assert.ok(Buffer.byteLength(JSON.stringify(item.scope)) <= WIRE_LIMITS.scopeJsonBytes);
    }
    if (item.output_tail) assert.ok(Buffer.byteLength(item.output_tail) <= WIRE_LIMITS.outputTailBytes);
    if (item.excerpt) assert.ok(Buffer.byteLength(item.excerpt) <= WIRE_LIMITS.excerptBytes);
    assert.doesNotMatch(JSON.stringify(item), /sk-secret123456|drop-me/);
  }
  const oversized = {
    kind: "acceptance",
    goal: "x".repeat(8000),
    context: "y".repeat(4000),
    evidence: Array.from({ length: 24 }, (_, idx) => ({
      id: `e-${idx}`,
      tool: "bash",
      text: "\"".repeat(1900),
      ok: true,
      status: "verified",
      output_tail: "\"".repeat(1200),
      excerpt: "\"".repeat(1200),
      changed_files: Array.from({ length: 32 }, (_, i) => `f${i}-${"\"a".repeat(200)}`),
      scope: { kind: "local_file", path: "a".repeat(500), resource: "b".repeat(500), target: "c".repeat(500) },
    })),
  };
  const beforeBytes = Buffer.byteLength(JSON.stringify(oversized));
  assert.ok(beforeBytes > WIRE_LIMITS.maxBodyBytes, `expected oversized payload, got ${beforeBytes}`);
  enforceBodyByteCap(oversized, 1);
  assert.ok(Buffer.byteLength(JSON.stringify(oversized)) <= WIRE_LIMITS.maxBodyBytes);
});

test("review regression: read-only diagnostic goal rejects bypasses and continues on timeout/signal exits", async (t) => {
  for (const goal of [
    "Diagnose why config.json breaks without modifying config.json and make tests pass",
    "Diagnose failure without modifying public API and correct src/lib.rs",
    "Inspect test failure without modifying any files and replace the broken helper",
    "Investigate crash without modifying any files and set timeout=5",
    "Диагностируй сбой без изменения тестов",
    "Диагностируй сбой и устрани причину без изменения файлов",
    "Проанализируй сбой, но не исправляй ничего, а поправь код",
  ]) {
    assert.equal(isReadOnlyDiagnosticGoal({ goal }), false, goal);
  }
  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Analyze failure and restore previous behavior", classification: "read_only" }), false);
  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Diagnose the failure without modifying any files" }), true);
  assert.equal(isReadOnlyDiagnosticGoal({ goal: "Диагностируй сбой тестов без изменения файлов" }), true);

  for (const overrides of [
    { check_id: "s2-timeout", status: "failed", exit_code: 124 },
    { check_id: "s2-killed", status: "failed", exit_code: 137 },
    { check_id: "s2-sigterm", status: "failed", exit_code: 1, signal: "SIGTERM" },
  ]) {
    const f = await stage1Fixture(t, ({ kind }) => kind === "triage"
      ? { status: "ready", requirements: ["Run tests"] }
      : { status: "unverified", items: [{ item: "Run tests", status: "unverified", evidence: [] }] });
    await f.step("Run the test suite and diagnose the failure without modifying any files.");
    await f.runCheck({ program: "node", args: ["--test"] }, { check_seq: 1, ...overrides });
    await f.stop();
    assert.equal(f.worker.steered.length, 1, `expected continuation for ${overrides.check_id}`);
  }
});

test("review regression: compound reads, heredocs, wrappers, and gui heuristic in classifyEvidenceScope", () => {
  for (const command of [
    "ls -la && cat Cargo.toml && cat src/lib.rs",
    "cat README.md && cat src/lib.rs",
  ]) {
    const entry = normalizeEvidence({
      id: "r0-1",
      tool: "bash",
      command,
      text: `${command} [exit 0]\nfn main() {}`,
      ok: true,
      status: "verified",
    });
    const task = { evidence: [entry] };
    assert.deepEqual(applyAddressableMutation(task, { tool: "edit", path: "src/lib.rs" }).invalidated, ["r0-1"], command);
    assert.equal(task.evidence[0].status, "stale", command);
  }
  const mixedDocsCode = normalizeEvidence({
    id: "r0-u",
    tool: "bash",
    command: "cat docs/a.md && cat src/lib.rs",
    text: "cat docs/a.md && cat src/lib.rs [exit 0]\nfn main() {}",
    ok: true,
    status: "verified",
  });
  assert.deepEqual(applyAddressableMutation({ evidence: [mixedDocsCode] }, { tool: "mystery_tool" }).invalidated, ["r0-u"]);
  const multiDocs = normalizeEvidence({
    id: "r0-d",
    tool: "bash",
    command: "cat docs/a.md && cat docs/b.md",
    text: "cat docs/a.md && cat docs/b.md [exit 0]\nhi",
    ok: true,
    status: "verified",
  });
  assert.deepEqual(applyAddressableMutation({ evidence: [multiDocs] }, { tool: "edit", path: "docs/b.md" }).invalidated, ["r0-d"]);
  const dupWired = wireEvidence([
    { id: `${"id-".padEnd(180, "a")}-1`, tool: "bash", text: "ok 1", ok: true, status: "verified" },
    { id: `${"id-".padEnd(180, "a")}-2`, tool: "bash", text: "ok 2", ok: true, status: "verified" },
  ]);
  assert.equal(dupWired.length, 1);

  assert.notEqual(classifyEvidenceScope({
    tool: "bash",
    command: "cat <<EOF\ncargo test\nEOF",
    text: "cat <<EOF [exit 0]\ncargo test",
  }).kind, "local_check");

  assert.notEqual(classifyEvidenceScope({
    tool: "bash",
    command: "ls && cat src/lib.rs",
    text: "ls && cat src/lib.rs [exit 0]\ngui rendered cleanly",
  }).kind, "gui");

  for (const command of [
    "nice -10 cargo test",
    "npm --prefix app test",
    "python3 -m unittest",
    "(cargo test)",
    'bash -c "cargo test"',
  ]) {
    assert.equal(classifyEvidenceScope({ tool: "bash", command }).kind, "local_check", command);
  }
});

test("review regression: lone read_check_log stays insufficient_evidence and compaction anchor hides run_check output_tail", async (t) => {
  const lone = await stage1Fixture(t, ({ kind }) => kind === "triage"
    ? { status: "ready", requirements: ["Run tests"] }
    : { status: "verified", items: [] });
  await lone.step("Run tests and check logs.");
  await lone.runTool(
    "read_check_log",
    { check_id: "only-log", search: "PASS" },
    "0: PASS",
    { check_id: "only-log", content: "0: PASS", log_status: "complete" },
  );
  await lone.stop();
  assert.equal(lone.calls.some((c) => c.kind === "acceptance"), false);
  const precheck = lone.traces.find((e) => e.event === "precheck" && e.kind === "acceptance");
  assert.equal(precheck?.reason, "insufficient_evidence");
  const funnel = JSON.parse(lone.traces.find((e) => e.event === "evidence_funnel").detail);
  assert.equal(funnel.recorded, 0);
  assert.equal(funnel.current, 0);

  // Compaction anchor: run_check keeps only header line; read_check_log never enters deadEnds.
  const calls = [];
  const worker = makeAgent("anchor-worker");
  const workspace = realpathSync(mkdtempSync(join(tmpdir(), "witness-stage1-anchor-")));
  const diagDir = mkdtempSync(join(tmpdir(), "witness-stage1-anchor-diag-"));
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
    if (path === "/witness/diagnose") calls.push(JSON.parse(init.body));
    return Response.json({ status: "ready", requirements: ["Run tests"] });
  });
  const ctx = makeCtx();
  apply(ctx, {
    baseURL: "http://127.0.0.1:9999",
    controlToken: "fixture",
    verificationReminders: false,
    host_policy: { workspace_root: workspace },
    metadata: { bridge_version: "0.3.0", model: "deepseek-v4.1-flash", profile: "headless" },
  });
  const hook = (name, ...args) => ctx.hooks.get(name)(...args);
  await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Run tests." }],
    step: 1,
    turn: 1,
  }, () => ({ kind: "enter", messages: [] }));
  await new Promise((resolve) => setImmediate(resolve));
  const rcExec = { name: "run_check", agent: worker, arguments: { program: "node", args: ["--test"], workdir: workspace }, callId: "rc-anchor" };
  await hook("tools/execute", rcExec, () => undefined);
  hook("tools/result", rcExec, {
    content: [{ type: "text", text: "node --test" }],
    isError: false,
    value: {
      check_id: "rc-anchor-1", check_seq: 1, status: "passed", exit_code: 0, signal: null,
      output_tail: "TAIL_ONLY_MARKER_9911", log_status: "complete", log_complete: true,
      workspace_revision: 0, start_revision: 0, end_revision: 0,
      verifier_kind: "test", verification_scope: "full", proof_eligible: true,
      freshness: "fresh", zero_tests: false, authorization: "allowed",
      normalized_invocation: { program: "node", args: ["--test"] }, workdir: workspace,
      cleanup_incomplete: false, process_spawned: true,
    },
  });
  const logExec = { name: "read_check_log", agent: worker, arguments: { check_id: "rc-anchor-1", search: "DEAD" }, callId: "log-anchor" };
  await hook("tools/execute", logExec, () => undefined);
  hook("tools/result", logExec, {
    content: [{ type: "text", text: "0: LOG_ONLY_MARKER_8822" }],
    isError: false,
    value: { check_id: "rc-anchor-1", content: "0: LOG_ONLY_MARKER_8822", log_status: "complete" },
  });
  const emitEvent = ctx.hooks.get("session/event");
  emitEvent(worker.session, { type: "compaction/start", data: { compactionId: "cmp-stage1" } });
  emitEvent(worker.session, { type: "compaction/summary", data: { compactionId: "cmp-stage1", summary: [{ type: "text", text: "summary" }] } });
  emitEvent(worker.session, { type: "compaction/end", data: { compactionId: "cmp-stage1" } });
  const result = await hook("agent/pre-step", {
    agent: worker,
    messages: [{ source: { kind: "user" }, content: "Continue" }],
    step: 2,
    turn: 1,
  }, () => ({ kind: "enter", messages: [{ source: { kind: "user" }, content: "Continue" }] }));
  const anchorText = (result?.messages || []).map((m) =>
    Array.isArray(m?.content) ? m.content.map((b) => String(b?.text || "")).join("\n") : String(m?.content || "")).join("\n");
  assert.match(anchorText, /node --test/);
  assert.doesNotMatch(anchorText, /TAIL_ONLY_MARKER_9911/);
  assert.doesNotMatch(anchorText, /LOG_ONLY_MARKER_8822|read_check_log/);
});

test("shadow selectors are disposable and cannot displace legacy proof", () => {
  const legacy = { evidence: [{ id: "c", check: { check_id: "c" }, output_tail: "marker" }] };
  const body = structuredClone(legacy);
  Object.assign(body.evidence[0].check, { invocation: { args: ["test"] }, test_outcome: "non_zero" });
  enforceBodyByteCap(body, 1, Buffer.byteLength(JSON.stringify(legacy)));
  assert.deepEqual(body, legacy);
  const [entry] = wireEvidence([{ id: "c", tool: "run_check", text: "test", check: {
    check_id: "c", invocation: { args: ["MY_TOKEN=example"] },
  } }]);
  assert.equal(entry.check.invocation, undefined);
});
