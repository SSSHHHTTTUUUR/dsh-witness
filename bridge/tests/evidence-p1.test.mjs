import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  applyAddressableMutation, cachedVerdict, compactObligations, evaluateStructuredRequirements,
  isReadOnlyPythonCommand, mutationImpact, normalizeEvidence, normalizeRequirements,
  planChangedSignificantly, precheckDiagnostic, recordEvidence, rememberVerdict, selectAddressableEvidence,
} from "../witness-evidence.mjs";
import { redactDiagnostic } from "../witness-bridge.mjs";

const fixture = JSON.parse(readFileSync(new URL("./fixtures/p1-scenarios.json", import.meta.url), "utf8"));
const scenario = id => fixture.scenarios.find(item => item.id === id);

test("P1 scenario 9a710fe1 keeps catalog proof across a read-only Python observation", () => {
  const s = scenario("9a710fe1");
  const task = { evidence: s.evidence.map((entry, index) => normalizeEvidence(entry, index)) };
  const report = applyAddressableMutation(task, s.mutation);
  assert.equal(report.kind, "read_only");
  assert.deepEqual(report.invalidated, []);
  const catalog = task.evidence.find(entry => entry.id === "e-catalog");
  assert.equal(catalog.status, "verified");
  assert.equal(catalog.scope.kind, "remote_api");
  const result = evaluateStructuredRequirements(s.requirements, task.evidence);
  assert.equal(result.status, s.expected.status);
  const model = result.items.find(item => item.requirement_id === "r-model");
  assert.equal(model.kind, "alternative");
  assert.equal(model.status, "verified");
  assert.equal(model.satisfied_alternative, s.requirements[0].members[0]);
  assert.equal(result.items.find(item => item.requirement_id === "r-files").status, "verified");
  assert.equal(result.items.some(item => /missing/i.test(item.status)), false);
});

test("P1 scenario 54f8f212 reports one concrete sequence violation instead of 24 missing items", () => {
  const s = scenario("54f8f212");
  const result = evaluateStructuredRequirements(s.requirements, s.evidence);
  assert.equal(result.status, "failed");
  assert.equal(result.items.length, s.requirements.length);
  const seq = result.items.find(item => item.requirement_id === s.expected.violation_requirement);
  assert.equal(seq.kind, "sequence");
  assert.equal(seq.status, "failed");
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].kind, s.expected.violation_kind);
  assert.match(result.violations[0].reason, /Tag v0\.2\.1/);
  assert.match(result.violations[0].reason, /817f040/);
  assert.equal(result.items.find(item => item.requirement_id === s.expected.tag_requirement).status, "verified");
  assert.equal(result.evidence.length, s.evidence.length);
});

test("P1 scenario 8fbeb646 keeps the verified GUI calculation and the unverified apply step distinct", () => {
  const s = scenario("8fbeb646");
  const result = evaluateStructuredRequirements(s.requirements, s.evidence);
  assert.equal(result.status, s.expected.status);
  assert.equal(result.items.find(item => item.requirement_id === "r-calc").status, s.expected.calc);
  assert.equal(result.items.find(item => item.requirement_id === "r-apply").status, s.expected.apply);
  assert.deepEqual(result.items.find(item => item.requirement_id === "r-calc").evidence, ["e-calc"]);
});

test("P1 scenario d883faa0 preserves observations and safe dialog identifiers", () => {
  const s = scenario("d883faa0");
  const task = { evidence: s.evidence.map((entry, index) => normalizeEvidence(entry, index)) };
  const report = applyAddressableMutation(task, s.mutation);
  assert.equal(report.kind, "read_only");
  assert.equal(task.evidence[0].status, "verified");
  const result = evaluateStructuredRequirements(s.requirements, task.evidence);
  assert.equal(result.status, s.expected.status);
  const serialized = JSON.stringify(task.evidence) + JSON.stringify(result);
  for (const identifier of s.safe_identifiers) assert.ok(serialized.includes(identifier));
  const redacted = redactDiagnostic(s.evidence[0].text);
  assert.equal(redacted.redacted, false);
  for (const identifier of s.safe_identifiers) assert.ok(redacted.text.includes(identifier));
});

test("structured requirement kinds cover alternatives, conditionals, prohibitions and outcomes", () => {
  const requirements = normalizeRequirements([
    "Read the report",
    "Either use the catalog or read the local profile",
    "First run the build, then run the tests",
    { kind: "conditional", text: "If the lockfile changes, refresh the lockfile", condition: "lockfile changed" },
    "Do not force push to main",
    { kind: "verifiable_outcome", text: "The rendered calculation equals 42" },
  ]);
  assert.deepEqual(requirements.map(item => item.kind), [
    "required", "alternative", "sequence", "conditional", "prohibition", "verifiable_outcome",
  ]);
  const unknownConditional = evaluateStructuredRequirements([requirements[3]], []);
  assert.equal(unknownConditional.status, "unverified");
  const conditional = evaluateStructuredRequirements([requirements[3]], [
    { id: "c1", tool: "bash", text: "condition did not occur: lockfile unchanged", status: "not_applicable" },
  ]);
  assert.equal(conditional.status, "not_applicable");
  const outcomeFromNotApplicable = evaluateStructuredRequirements(
    [requirements[5]],
    [{ id: "na", tool: "gui", text: "rendered calculation verified", ok: true, status: "not_applicable", scope: { kind: "gui" } }],
  );
  assert.equal(outcomeFromNotApplicable.status, "unverified");
  const outcomeFromUnavailable = evaluateStructuredRequirements(
    [requirements[5]],
    [{ id: "un", tool: "gui", text: "rendered calculation verified", ok: true, status: "unavailable", scope: { kind: "gui" } }],
  );
  assert.equal(outcomeFromUnavailable.status, "unverified");
  const prohibition = evaluateStructuredRequirements([requirements[4]], [
    { id: "bad", tool: "bash", text: "forced push to main happened", ok: false, status: "failed", requirement_id: "r5", scope: { kind: "git" } },
  ]);
  assert.equal(prohibition.status, "failed");
  assert.equal(prohibition.items[0].reason, "prohibition_violated");
});

test("targeted invalidation keeps unrelated scopes and marks stale entries with a reason", () => {
  const base = () => ({
    evidence: [
      { id: "api", tool: "bash", text: "provider API catalog lists model 1214", ok: true, scope: { kind: "remote_api", resource: "model_catalog" } },
      { id: "docs", tool: "read", text: "read docs/guide.md", ok: true, scope: { kind: "local_file", path: "docs/guide.md" } },
      { id: "code", tool: "read", text: "read src/lib.rs", ok: true, scope: { kind: "local_file", path: "src/lib.rs" } },
      { id: "check", tool: "bash", command: "cargo test", text: "tests passed", ok: true, scope: { kind: "local_check", resource: "code" } },
      { id: "gui", tool: "gui", text: "dialog applied", ok: true, scope: { kind: "gui", target: "dialog" } },
    ],
  });
  const docs = base();
  const docsReport = applyAddressableMutation(docs, { tool: "edit", path: "docs/guide.md" });
  assert.equal(docsReport.kind, "docs_edit");
  assert.deepEqual(docsReport.invalidated, ["docs"]);
  assert.equal(docs.evidence.find(entry => entry.id === "docs").status, "stale");
  assert.equal(docs.evidence.find(entry => entry.id === "api").status, "verified");
  assert.equal(docs.evidence.find(entry => entry.id === "check").status, "verified");

  const code = base();
  const codeReport = applyAddressableMutation(code, { tool: "edit", path: "src/lib.rs" });
  assert.equal(codeReport.kind, "code_edit");
  assert.deepEqual(codeReport.invalidated.sort(), ["check", "code"]);
  assert.equal(code.evidence.find(entry => entry.id === "api").status, "verified");
  assert.equal(code.evidence.find(entry => entry.id === "docs").status, "verified");
  assert.equal(code.evidence.find(entry => entry.id === "gui").status, "verified");

  const python = base();
  const pythonReport = applyAddressableMutation(python, {
    tool: "bash", command: "python3 - <<'PY'\nimport json\nprint(json.load(open('catalog.json')))\nPY",
  });
  assert.equal(pythonReport.kind, "read_only");
  assert.deepEqual(pythonReport.invalidated, []);

  const gui = base();
  const guiReport = applyAddressableMutation(gui, { tool: "gui", text: "click apply" });
  assert.equal(guiReport.kind, "gui_action");
  assert.deepEqual(guiReport.invalidated, ["gui"]);
  assert.equal(gui.evidence.find(entry => entry.id === "code").status, "verified");
});

test("precheck avoids the judge for insufficient evidence or deterministic results and caches identical verdicts", () => {
  const empty = { evidence: [], requirements: ["Check result"] };
  const local = precheckDiagnostic(empty, "acceptance", {
    requirements: ["Check result"], evidence: [],
  });
  assert.equal(local.local, true);
  assert.equal(local.status, "unverified");
  assert.equal(local.reason, "insufficient_evidence");
  assert.equal(local.items[0].reason, "insufficient_evidence:no_current_observations");

  const s = scenario("9a710fe1");
  const payload = {
    goal: "Verify model", requirements: s.requirements, evidence: s.evidence, plan: "",
  };
  const task = { evidence: s.evidence, requirements: s.requirements };
  const deterministic = precheckDiagnostic(task, "acceptance", payload);
  assert.equal(deterministic.local, true);
  assert.equal(deterministic.status, "verified");
  assert.equal(deterministic.reason, "deterministic_verified");

  const judged = rememberVerdict(task, "acceptance", payload, { status: "verified", summary: "judge", items: [] });
  assert.equal(judged.status, "verified");
  const hit = cachedVerdict(task, "acceptance", payload);
  assert.equal(hit.cache_hit, true);
  assert.equal(precheckDiagnostic(task, "acceptance", payload).cache_hit, true);
  assert.equal(cachedVerdict(task, "acceptance", { ...payload, goal: "Different goal" }), null);
  assert.equal(cachedVerdict(task, "acceptance", { ...payload, evidence: payload.evidence.slice(0, 2) }), null);
});

test("addressable selection records selected, discarded and stale reasons and clamps kinds", () => {
  const task = {
    goal: "Verify release",
    requirements: ["Check report"],
    evidence: [
      { id: "old", tool: "read", text: "stale report", ok: false, status: "stale", reason: "stale:code_edit" },
      ...Array.from({ length: 30 }, (_, i) => ({
        id: "e" + i, tool: "read", text: "report " + i, ok: true, scope: { kind: "local_file", path: "docs/report.md" },
      })),
    ],
  };
  const selected = selectAddressableEvidence(task, ["report"], "acceptance");
  assert.ok(selected.length >= 12 && selected.length <= 24);
  assert.ok(task.evidenceReport.length === 31);
  const stale = task.evidenceReport.find(item => item.id === "old");
  assert.deepEqual(stale, { id: "old", selected: false, reason: "stale:code_edit" });
  assert.ok(task.evidenceReport.some(item => item.selected && item.reason.startsWith("selected_for_")));
  assert.ok(task.evidenceReport.some(item => !item.selected && item.reason === "budget_or_relevance"));
  assert.equal(selectAddressableEvidence(task, ["report"], "course_check").length <= 12, true);
  const compact = compactObligations([
    { id: "p", kind: "prohibition", text: "Do not force push" },
    { id: "s", kind: "sequence", text: "First build then test" },
    { id: "done", kind: "required", text: "Read report" },
  ], { items: [{ requirement_id: "done", status: "verified" }] });
  assert.equal(compact.constraints.length, 1);
  assert.equal(compact.open.length, 1);
  assert.match(compact.summary, /Do not force push/);
});

test("plan signatures ignore status-only todo flips but detect material changes", () => {
  const before = JSON.stringify([
    { content: "Inspect files", status: "pending" },
    { content: "Run tests", status: "pending" },
  ]);
  const statusOnly = JSON.stringify([
    { content: "Inspect files", status: "completed" },
    { content: "Run tests", status: "in_progress" },
  ]);
  const changed = JSON.stringify([
    { content: "Inspect files", status: "completed" },
    { content: "Run tests", status: "completed" },
    { content: "Publish release", status: "pending" },
  ]);
  assert.equal(planChangedSignificantly(before, statusOnly), false);
  assert.equal(planChangedSignificantly(before, changed), true);
});


test("pending-only sequence steps stay unverified instead of certifying success", () => {
  const requirements = [{ id: "r-seq", kind: "sequence", text: "build then test", members: ["build", "test"] }];
  const result = evaluateStructuredRequirements(requirements, [
    { id: "p1", tool: "bash", command: "cargo build", text: "build pending", ok: true, status: "unverified", requirement_id: "r-seq" },
    { id: "p2", tool: "bash", command: "cargo test", text: "test pending", ok: true, status: "unverified", requirement_id: "r-seq" },
  ]);
  assert.equal(result.status, "unverified");
  assert.equal(result.items[0].reason, "sequence_incomplete");
  const local = precheckDiagnostic({ requirements }, "acceptance", { requirements, evidence: [
    { id: "p1", tool: "bash", command: "cargo build", text: "build pending", ok: true, status: "unverified", requirement_id: "r-seq" },
    { id: "p2", tool: "bash", command: "cargo test", text: "test pending", ok: true, status: "unverified", requirement_id: "r-seq" },
  ] });
  assert.equal(local, null);
});

test("all conditional requirements with no active evidence are unverified", () => {
  const requirements = [{ id: "r-cond", kind: "conditional", text: "cleanup if enabled", condition: "if enabled" }];
  const result = precheckDiagnostic({ requirements }, "acceptance", { requirements, evidence: [] });
  assert.equal(result.status, "unverified");
  assert.equal(result.reason, "insufficient_evidence");
});

test("read-only Python rejects shell chains, pipes and filesystem writes", () => {
  for (const command of [
    "python3 -c \"print(1)\"; touch src/evil.rs",
    "python3 -c \"print(1)\" && touch src/evil.rs",
    "python3 -c \"print(1)\" | tee src/evil.rs",
    "python3 -c \"from pathlib import Path; Path('src/evil.rs').touch()\"",
    "python3 -c \"import os; os.truncate('src/a.rs', 0)\"",
    "python3 -c \"import os; os.open('src/a.rs', os.O_WRONLY | os.O_CREAT)\"",
    "python3 evil.py -c 'print(1)'",
  ]) {
    assert.equal(isReadOnlyPythonCommand(command), false, command);
    const impact = mutationImpact({ tool: "bash", command });
    assert.notEqual(impact.kind, "read_only", command);
  }
  assert.equal(isReadOnlyPythonCommand("python3 -c \"import json; print(json.load(open('a.json')))\""), true);
});

test("reading a manifest or observing a prohibited action cannot prove compliance", () => {
  for (const [target, entry] of [
    ["Run cargo test", { tool: "read", text: "Cargo.toml", scope: { kind: "local_file" } }],
    ["Do not publish package", { tool: "bash", text: "npm publish package succeeded" }],
  ]) {
    for (const requirement_id of [undefined, "r1"]) {
      const evidence = [{ ...entry, ok: true, requirement_id }];
      assert.equal(evaluateStructuredRequirements([target], evidence).status, "unverified");
      assert.equal(precheckDiagnostic({}, "acceptance", { requirements: [target], evidence }), null);
    }
  }
});

test("negative build statuses preceding deployment are sequence violations", () => {
  for (const state of ["not completed", "not done", "not passed", "did not pass", "in_progress",
    "in progress", "pending", "running", "queued", "failed", "failure", "aborted", "cancelled"]) {
    const evidence = [{ text: "deploy done", ok: true, timestamp: 2 },
      { text: "build " + state, ok: true, timestamp: 1 }];
    const result = precheckDiagnostic({}, "acceptance", { requirements: ["Build then deploy"], evidence });
    assert.equal(result.status, "failed", state);
    assert.equal(result.violations[0].kind, "sequence");
  }
});

test("the latest equivalent check wins, unrelated scopes cannot resolve a contradiction", () => {
  const requirements = ["Run cargo test"];
  const pass = { tool: "bash", command: "cargo test", text: "cargo test [exit 0]", ok: true, timestamp: 1 };
  const fail = { ...pass, text: "cargo test [exit 1]", ok: false, status: "failed", timestamp: 2 };
  for (const evidence of [[fail, pass], [{ ...pass, timestamp: undefined }, { ...fail, timestamp: undefined }]]) {
    assert.equal(precheckDiagnostic({}, "acceptance", { requirements, evidence }).status, "failed");
  }
  const bound = { ...pass, requirement_id: "r1" };
  assert.equal(evaluateStructuredRequirements(requirements, [fail, { ...bound, timestamp: 3 }]).status, "verified");
  for (const change of [{ scope: { kind: "local_check", resource: "other" } }, { command: "cargo test --release" }]) {
    const evidence = [bound, { ...fail, ...change, requirement_id: "r1" }];
    assert.equal(precheckDiagnostic({}, "acceptance", { requirements, evidence }), null);
  }
});

test("ad hoc checks never inherit task targets or their proof IDs", () => {
  const task = { requirements: ["Run cargo test"] };
  for (const kind of ["fact_check", "review", "acceptance"]) {
    const items = ["Windows package is signed"];
    assert.deepEqual(precheckDiagnostic(task, kind, { items, evidence: [] }).items.map(i => i.item), items);
    const evidence = [{ tool: "bash", text: "cargo test [exit 0]", ok: true, requirement_id: "r1" }];
    assert.equal(precheckDiagnostic(task, kind, { items, evidence }), null);
  }
});

test("recording a rerun preserves results in other scopes and replaces only its own check", () => {
  const task = { evidence: [] };
  const entry = (resource, ok) => normalizeEvidence({
    text: ok ? "passed" : "failed", command: "cargo test", tool: "bash",
    scope: { kind: "local_check", resource }, requirement_id: "r1", status: ok ? "verified" : "failed",
  });
  recordEvidence(task, entry("linux", true), "cargo test");
  recordEvidence(task, entry("windows", true), "cargo test");
  applyAddressableMutation(task, { tool: "read", path: "README.md" });
  recordEvidence(task, entry("windows", false), "cargo test");
  assert.deepEqual(task.evidence.map(e => [e.scope.resource, e.ok]), [["linux", true], ["windows", false]]);
  assert.equal(precheckDiagnostic(task, "acceptance", { requirements: ["Run cargo test"] }), null);
});

test("a single-file check survives edits outside its path", () => {
  const task = { evidence: [normalizeEvidence({ id: "check", tool: "bash", ok: true,
    command: "rustfmt --check src/lib.rs", scope: { kind: "local_check" } })] };
  assert.deepEqual(applyAddressableMutation(task, { tool: "edit", path: "src/main.rs" }).invalidated, []);
  assert.deepEqual(applyAddressableMutation(task, { tool: "edit", path: "src/lib.rs" }).invalidated, ["check"]);
});

test("normalized check outranks newer unrelated reads at the acceptance cap", () => {
  const task = { requirements: ["Verify package"], evidence: [] };
  recordEvidence(task, normalizeEvidence({ id: "check", tool: "bash", ok: true,
    command: "cargo test", text: "passed", scope: { kind: "local_check" } }), "cargo test");
  for (let i = 0; i < 13; i++) recordEvidence(task, { id: String(i), tool: "read", text: String(i), ok: true });
  assert.ok(selectAddressableEvidence(task).some(entry => entry.id === "check"));
});

test("zero cancellations in a test summary do not contradict an observed pass", () => {
  const check = text => evaluateStructuredRequirements(["Run node --test check.mjs"], [{
    command: "node --test check.mjs", tool: "bash", text, ok: true, scope: { kind: "local_check" },
  }]).status;
  assert.equal(check("ℹ pass 1\nℹ cancelled 0\nℹ skipped 0"), "verified");
  assert.equal(check("ℹ pass 1\nℹ cancelled 1"), "unverified");
});
