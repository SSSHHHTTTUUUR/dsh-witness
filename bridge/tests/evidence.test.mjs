import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  loadDiagnostic, recordEvidence, removeDiagnostic, saveDiagnostic, selectEvidence,
} from "../witness-evidence.mjs";

const read = (n, text, ok = true) => ({ id: "r1-" + n, tool: "read", text, ok });
const headers = { "x-witness-session": "session", "x-witness-agent": "agent", "x-witness-control-token": "sensitive" };
function task() {
  return {
    headers, goal: "Inspect exports", partial: false, requirements: ["Проверить выгрузку", "Check unicode"],
    phase: "monitor", plan: "Read output", revision: 1, sourceRevision: 1, seq: 2, turn: 1,
    evidence: [], trace: [],
  };
}

test("obligations, checks and failures survive unrelated reads and memory compaction", () => {
  const t = task();
  recordEvidence(t, read(1, "Отчет про выгрузку"));
  recordEvidence(t, read(2, "unicode verified"));
  recordEvidence(t, read(3, "52 tests passed"), "make test");
  recordEvidence(t, read(4, "failed assertion", false), "cargo test");
  for (let i = 5; i < 400; i++) recordEvidence(t, read(i, "unrelated " + i));
  assert.ok(t.evidence.length <= 256);
  const selected = selectEvidence(t);
  assert.equal(selected.length, 12);
  assert.deepEqual(selected.slice(0, 4).map(e => e.id), ["r1-1", "r1-2", "r1-3", "r1-4"]);
  assert.ok(selectEvidence(t, ["unrelated 351"], "fact_check").some(e => e.id === "r1-351"));
  assert.equal(JSON.stringify(selected).includes("cargo test"), false);
});

test("reruns supersede a verdict even without new output and duplicate reads retain the newest ID", () => {
  const t = task();
  recordEvidence(t, read(1, "passed"), "make test");
  recordEvidence(t, read(2, "failed", false), "make test");
  assert.deepEqual(selectEvidence(t), [read(2, "failed", false)]);
  recordEvidence(t, null, "make test");
  assert.deepEqual(selectEvidence(t), []);
  recordEvidence(t, read(3, "duplicate"));
  recordEvidence(t, read(4, "duplicate"));
  assert.deepEqual(selectEvidence(t), [read(4, "duplicate")]);
});

test("up to 24 different obligations share a UTF-8 byte budget", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (const [i, name] of t.requirements.entries()) recordEvidence(t, read(i, name));
  assert.equal(selectEvidence(t).length, 24);
  assert.equal(selectEvidence(t, [], "context").length, 12);
  for (const e of t.evidence) e.text += "я".repeat(900);
  const selected = selectEvidence(t);
  assert.ok(selected.length > 12);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
});

test("wide tasks reserve a bounded citation for every obligation", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1600, "x")));
  }
  const selected = selectEvidence(t);
  assert.equal(selected.length, 24);
  const ids = new Set(selected.map(e => e.id));
  for (let i = 0; i < 24; i++) assert.ok(ids.has("r1-" + i), "missing r1-" + i);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
});

function isolated(t) {
  const previous = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  const dir = mkdtempSync(join(tmpdir(), "witness-evidence-"));
  process.env.DSH_WITNESS_DIAGNOSTIC_DIR = dir;
  t.after(() => {
    if (previous == null) delete process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
    else process.env.DSH_WITNESS_DIAGNOSTIC_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

test("private checkpoints retain historical citations without serializing observation data or authority", t => {
  const dir = isolated(t);
  const a = task();
  a.evidence.push(read(1, "sensitive stdout"));
  a.trace = a.evidence;
  a.claim = a.notice = "sensitive model text";
  a.progress = { images: [["a".repeat(64), 2]] };
  a.outcome = { status: "pass", summary: "sensitive", items: [
    { item: "Check unicode", status: "pass", evidence: ["r1-1"], feedback: "sensitive" },
  ] };
  assert.ok(saveDiagnostic(a));
  const file = join(dir, readdirSync(dir)[0]);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.doesNotMatch(readFileSync(file, "utf8"), /sensitive/);
  assert.equal(loadDiagnostic({ ...headers, "x-witness-agent": "other" }), null);
  assert.equal(loadDiagnostic({ ...headers, "x-witness-session": "other" }), null);
  const b = loadDiagnostic({ ...headers, "x-witness-control-token": "new" });
  assert.deepEqual(b.evidence, []);
  assert.deepEqual(b.trace, []);
  assert.equal(b.historicalCount, 1);
  assert.deepEqual(b.progress, a.progress);
  assert.deepEqual(b.outcome.items[0].evidence, ["r1-1"]);
  assert.equal(b.headers, undefined);
  assert.ok(saveDiagnostic({ ...b, headers, historicalOutcome: b.outcome, outcome: null }));
  assert.deepEqual(loadDiagnostic(headers).outcome, b.outcome);
  assert.ok(saveDiagnostic({ headers, off: true }));
  assert.deepEqual(loadDiagnostic(headers), { off: true, evidence: [], trace: [] });
  assert.ok(removeDiagnostic(headers));
  assert.deepEqual(readdirSync(dir), []);
});

test("reject corrupt, oversized, copied, symlinked and world-readable checkpoints", t => {
  const dir = isolated(t);
  assert.ok(saveDiagnostic(task()));
  const path = join(dir, readdirSync(dir)[0]);
  const data = JSON.parse(readFileSync(path, "utf8"));
  for (const content of ["{", "x".repeat(200_000), JSON.stringify({ ...data, scope: "other" }),
    JSON.stringify({ ...data, state: { ...data.state, requirements: "invalid" } })]) {
    writeFileSync(path, content);
    assert.equal(loadDiagnostic(headers), null);
  }
  writeFileSync(path, JSON.stringify(data));
  chmodSync(path, 0o644);
  assert.equal(loadDiagnostic(headers), null);
  assert.ok(removeDiagnostic(headers));
  const target = join(dir, "target");
  writeFileSync(target, JSON.stringify(data), { mode: 0o600 });
  symlinkSync(target, path);
  assert.equal(loadDiagnostic(headers), null);
  chmodSync(dir, 0o755);
  assert.equal(saveDiagnostic(task()), false);
});

test("failed checks are never evicted by successful anchors and keep their tail", () => {
  const t = task();
  t.requirements = Array.from({ length: 12 }, (_, i) => "feature" + i);
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1600, "x") + " PASS"));
  }
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, {
      id: "failed-" + i, tool: "bash", ok: false,
      text: "cargo test " + i + " " + "noise ".repeat(120) + "DECISIVE FAILURE " + i,
    }, "cargo test " + i);
  }
  const selected = selectEvidence(t);
  const failed = selected.filter(e => e.id.startsWith("failed-"));
  assert.equal(failed.length, 12);
  for (const entry of failed) assert.match(entry.text, /DECISIVE FAILURE/);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  assert.ok(selected.some(e => e.id.startsWith("failed-") && /DECISIVE FAILURE/.test(e.text)));
});

test("wide anchors use a head and tail excerpt instead of dropping the end", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) {
    recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1500, "x") + " DECISIVE_TAIL_" + i));
  }
  const selected = selectEvidence(t);
  assert.equal(selected.length, 24);
  for (const [i, entry] of selected.entries()) assert.match(entry.text, new RegExp("DECISIVE_TAIL_" + i));
});

test("24 requirements plus one error never exceed the 24-item contract", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1300, "x")));
  recordEvidence(t, read(99, "command failed", false), "cargo test");
  const selected = selectEvidence(t, [], "acceptance");
  assert.equal(selected.length, 24);
  assert.equal(new Set(selected.map(e => e.id)).size, 24);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  const context = selectEvidence(t, [], "context");
  assert.equal(context.length, 12);
  assert.ok(context.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
});

test("24 requirements plus 24 errors respect both the item cap and byte budget", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) recordEvidence(t, read(i, ("feature" + i + " ").padEnd(1500, "x")));
  for (let i = 0; i < 24; i++) recordEvidence(t, read(100 + i, ("error " + i + " ").padEnd(900, "e"), false), "cargo test " + i);
  const selected = selectEvidence(t, [], "acceptance");
  assert.ok(selected.length <= 24);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  assert.equal(new Set(selected.map(e => e.id)).size, selected.length);
  for (const kind of ["context", "course_check"]) {
    const narrow = selectEvidence(t, [], kind);
    assert.ok(narrow.length <= 12);
    assert.ok(narrow.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  }
});

test("12 successes (1550 B) and 12 errors (1900 B) keep successful confirmations", () => {
  const t = task();
  t.requirements = Array.from({ length: 12 }, (_, i) => "req" + i);
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, read(i, ("req" + i + " ").padEnd(1550, "s")));
  }
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, read(50 + i, ("fatal failing requirement " + i + " ").padEnd(1900, "e"), false), "cargo test " + i);
  }
  const selected = selectEvidence(t, [], "acceptance");
  assert.ok(selected.length <= 24);
  assert.ok(selected.reduce((n, e) => n + Buffer.byteLength(e.text), 0) <= 24_000);
  for (let i = 0; i < 12; i++) {
    const success = selected.find(e => e.id === "r1-" + i);
    assert.ok(success, "success r1-" + i + " was evicted by errors");
    assert.equal(Buffer.byteLength(success.text), 1550);
  }
  assert.equal(selected.filter(e => !e.ok).length, 12);
});

test("narrow kinds enforce 12 items even with 12 successes and one error", () => {
  const t = task();
  t.requirements = Array.from({ length: 12 }, (_, i) => "req" + i);
  for (let i = 0; i < 12; i++) recordEvidence(t, read(i, "req" + i));
  recordEvidence(t, read(99, "failed", false), "make test");
  const selected = selectEvidence(t, [], "context");
  assert.equal(selected.length, 12);
  assert.ok(selectEvidence(t, [], "course_check").length <= 12);
  assert.ok(selectEvidence(t, [], "search_relevance").length <= 12);
});

test("matching failures never evict successful confirmations for the same requirements", () => {
  const t = task();
  t.requirements = Array.from({ length: 24 }, (_, i) => "feature" + i);
  for (let i = 0; i < 24; i++) recordEvidence(t, read(i, "feature" + i + " confirmed"));
  for (let i = 0; i < 24; i++) {
    recordEvidence(t, read(100 + i, "feature" + i + " failed", false), "cargo test " + i);
  }
  const selected = selectEvidence(t, [], "acceptance");
  assert.equal(selected.length, 24);
  for (let i = 0; i < 24; i++) {
    assert.ok(selected.some(entry => entry.id === "r1-" + i && entry.ok),
      "successful confirmation r1-" + i + " was evicted by a matching failure");
  }
  assert.ok(selected.reduce((n, entry) => n + Buffer.byteLength(entry.text), 0) <= 24_000);
});


test("many successes matching one requirement are not evicted by newer failures", () => {
  const t = task();
  t.requirements = ["Check export"];
  for (let i = 0; i < 12; i++) recordEvidence(t, read(i, "Check export confirmed " + i));
  for (let i = 0; i < 12; i++) {
    recordEvidence(t, read(100 + i, "Check export failed " + i, false), "cargo test " + i);
  }
  const selected = selectEvidence(t, [], "acceptance");
  const successes = selected.filter(entry => entry.ok);
  assert.equal(successes.length, 12);
  assert.ok(selected.length <= 24);
  assert.ok(selected.reduce((n, entry) => n + Buffer.byteLength(entry.text), 0) <= 24_000);
});
