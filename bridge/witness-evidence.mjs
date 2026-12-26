// The bridge owns revision changes. Keep raw verifier commands and tool output
// out of checkpoints. The judge receives only the selected observation fields.
import { createHash, randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync,
  renameSync, unlinkSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";

const digest = value => createHash("sha256").update(value).digest("hex");
const verifiers = new WeakMap();
const terms = text => new Set(text.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []);

// Rank independently for each obligation, so repeated inspections of one
// feature cannot evict the only result for another. Coverage of unique
// targets comes first, then recency (the newest observations), with
// informativeness (a passing verifier or a richer result) breaking ties.
function ranked(entries, targets) {
  const indexed = entries.map((entry, index) => ({
    entry,
    index,
    check: verifiers.has(entry) || entry.scope?.kind === "local_check",
    words: terms(entry.text),
    size: Buffer.byteLength(String(entry.text || "")),
  }));
  const counts = new Map();
  for (const item of indexed) {
    for (const word of item.words) counts.set(word, (counts.get(word) || 0) + 1);
  }
  const anchors = [];
  const picked = new Set();
  for (const target of targets) {
    const wanted = terms(target);
    let best;
    let bestScore = 0;
    let bestKey = null;
    const successes = [];
    for (const item of indexed) {
      let score = 0;
      for (const word of wanted) if (item.words.has(word)) score += 1 / counts.get(word);
      if (score <= 0) continue;
      // Ties prefer a successful confirmation over a failure, then a check,
      // then the newer observation, then the richer one. A failed observation
      // may rank strongly for a requirement, but it must never evict a
      // successful confirmation that matches the same requirement.
      const key = [score, item.check ? 1 : 0, item.index, item.size];
      if (!best || compareKeys(key, bestKey) > 0) {
        best = item.entry;
        bestScore = score;
        bestKey = key;
      }
      if (item.entry.ok) successes.push({ entry: item.entry, key });
    }
    successes.sort((left, right) => compareKeys(right.key, left.key));
    // Keep every successful confirmation matching the requirement, not just
    // the newest one: repeated passing checks must not be pushed out by newer
    // failures when the item cap is tight.
    let addedSuccess = false;
    for (const success of successes) {
      if (!picked.has(success.entry)) {
        picked.add(success.entry);
        anchors.push(success.entry);
        addedSuccess = true;
      }
    }
    if (!addedSuccess && best && bestScore > 0 && !picked.has(best)) {
      picked.add(best);
      anchors.push(best);
    }
  }
  const anchorSet = new Set(anchors);
  const byRecency = (a, b) => b.index - a.index;
  const failures = indexed.filter(item => !item.entry.ok && !anchorSet.has(item.entry))
    .sort(byRecency).map(item => item.entry);
  const failureSet = new Set(failures);
  const checks = indexed.filter(item => item.check && !anchorSet.has(item.entry) &&
      !failureSet.has(item.entry)).sort(byRecency).map(item => item.entry);
  const rest = indexed.filter(item => !anchorSet.has(item.entry) &&
      !failureSet.has(item.entry) && !item.check)
    .sort((a, b) => byRecency(a, b) || b.size - a.size).map(item => item.entry);
  const order = [];
  const seen = new Set();
  for (const entry of [...anchors, ...failures, ...checks, ...rest]) {
    if (seen.has(entry)) continue;
    seen.add(entry);
    order.push(entry);
  }
  return { anchors, order };
}

function compareKeys(a, b) {
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

// Fairly distribute a byte budget across entries in priority order. Every
// active entry gets an equal share, shorter entries release their unused
// bytes to the next round, and each record keeps at most 2,000 bytes.
function allocateBytes(entries, budget) {
  const alloc = new Map(entries.map(entry => [entry, 0]));
  const desired = entry => Math.min(2000, Buffer.byteLength(String(entry.text || "")));
  const room = entry => Math.max(0, desired(entry) - alloc.get(entry));
  let remaining = Math.max(0, budget);
  let active = entries.filter(entry => desired(entry) > 0);
  while (remaining > 0 && active.length > 0) {
    const share = Math.floor(remaining / active.length);
    if (share <= 0) break;
    let used = 0;
    for (const entry of active) {
      const add = Math.min(room(entry), share);
      if (add <= 0) continue;
      alloc.set(entry, alloc.get(entry) + add);
      used += add;
    }
    remaining -= used;
    if (used === 0) break;
    active = active.filter(entry => room(entry) > 0);
  }
  return alloc;
}

// A per-record cap keeps every obligation visible when a task has many wide
// observations. Cutting a scrubbed UTF-8 string cannot reintroduce a secret.
function clipBytes(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  let used = 0, out = "";
  for (const char of text) {
    const size = Buffer.byteLength(char);
    if (used + size > max) break;
    used += size;
    out += char;
  }
  return out;
}

function clipTailBytes(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  let used = 0, out = "";
  for (const char of Array.from(text).reverse()) {
    const size = Buffer.byteLength(char);
    if (used + size > max) break;
    used += size;
    out = char + out;
  }
  return out;
}

// A decisive failure line is usually at the end of a test log. Keep both
// ends so a 1,000-byte anchor cannot hide the tail.
export function clipExcerpt(value, max) {
  const text = String(value || "");
  if (max <= 0) return "";
  if (Buffer.byteLength(text) <= max) return text;
  const marker = "\n...\n";
  if (max <= Buffer.byteLength(marker)) return clipBytes(text, max);
  const budget = max - Buffer.byteLength(marker);
  const head = clipBytes(text, Math.ceil(budget * 0.6));
  const tail = clipTailBytes(text, budget - Buffer.byteLength(head));
  return head + marker + tail;
}

function checkScope(entry) {
  const scope = { ...entry.scope };
  delete scope.command;
  return JSON.stringify([stableValue(scope), entry.revision ?? null]);
}

export function recordEvidence(task, entry, command = "") {
  if (!Array.isArray(task.evidence)) task.evidence = [];
  const incomingSeq = entry?.check?.check_seq;
  if (typeof incomingSeq === "number" && Number.isFinite(incomingSeq)) {
    const incomingScope = checkScope(entry);
    const superseded = task.evidence.some((existing) => {
      const seq = existing?.check?.check_seq;
      return typeof seq === "number" && Number.isFinite(seq) && seq > incomingSeq &&
        existing?.tool === entry?.tool && checkScope(existing) === incomingScope;
    });
    if (superseded) return;
  }
  const inert = entry?.status === "stale" || entry?.status === "unavailable";
  const check = command && digest(command.trim());
  // A failed or empty rerun supersedes the old active check too. Retained
  // pre-edit/stale records stay untouched as historical evidence.
  if (check && !inert) task.evidence = task.evidence.filter(e =>
    e?.status === "stale" || e?.phase === "pre_edit" ||
    verifiers.get(e) !== check ||
    (entry && (checkScope(e) !== checkScope(entry) || e.requirement_id !== entry.requirement_id)));
  if (!entry) return;
  if (check) verifiers.set(entry, check);
  task.evidence = task.evidence.filter(e =>
    e.tool !== entry.tool || e.text !== entry.text || e.ok !== entry.ok ||
    e.requirement_id !== entry.requirement_id || checkScope(e) !== checkScope(entry) ||
    verifiers.get(e) !== (check || undefined));
  task.evidence.push(entry);
  // Compact in batches for long sessions. Preserve obligation matches and
  // verification results ahead of unrelated reads, even at the memory cap.
  if (task.evidence.length > 256) {
    const keep = new Set(ranked(task.evidence, task.requirements).order.slice(0, 192));
    if (task.funnel) task.funnel.evicted_budget += task.evidence.length - keep.size;
    task.evidence = task.evidence.filter(e => keep.has(e));
  }
}

export function selectEvidence(task, items = [], kind = "acceptance") {
  const targets = items.length ? items : task.requirements;
  const wide = ["acceptance", "review", "fact_check"].includes(kind);
  const hardLimit = wide ? 24 : 12;
  if (!task.evidence || task.evidence.length === 0) return [];
  const { anchors, order } = ranked(task.evidence, targets.length ? targets : [task.goal]);
  const failed = order.filter(entry => !entry.ok);
  // Keep the historical dynamic acceptance cap, but never above the proxy
  // contract: 24 for evidence-backed decisions, 12 for context/course check.
  const limit = wide
    ? Math.min(hardLimit, Math.max(12, targets.length + Math.min(failed.length, 12)))
    : hardLimit;
  const chosen = [];
  const seen = new Set();
  const add = entry => {
    if (chosen.length >= limit || seen.has(entry)) return;
    seen.add(entry);
    chosen.push(entry);
  };
  // Coverage of unique requirements first; failed checks next so a passing
  // anchor cannot hide a contradiction; then recency/informativeness order.
  for (const entry of anchors) add(entry);
  for (const entry of order) add(entry);
  if (chosen.length === 0) return [];

  // Anchors get the first claim on the 24KB budget, distributed fairly among
  // them so 24 wide observations each retain a bounded citation. Remaining
  // bytes go to failures and other recent observations, again fairly.
  const anchorSet = new Set(anchors.filter(entry => chosen.includes(entry)));
  const priorityAnchors = chosen.filter(entry => anchorSet.has(entry));
  const priorityOthers = chosen.filter(entry => !anchorSet.has(entry));
  const anchorAlloc = allocateBytes(priorityAnchors, 24_000);
  const anchorUsed = [...anchorAlloc.values()].reduce((sum, n) => sum + n, 0);
  const otherAlloc = allocateBytes(priorityOthers, 24_000 - anchorUsed);
  const selected = new Map();
  for (const entry of priorityAnchors) {
    const bytes = anchorAlloc.get(entry) || 0;
    if (bytes > 0) selected.set(entry, clipExcerpt(entry.text, bytes));
  }
  for (const entry of priorityOthers) {
    const bytes = otherAlloc.get(entry) || 0;
    if (bytes > 0) selected.set(entry, clipExcerpt(entry.text, bytes));
  }
  return task.evidence.filter(entry => selected.has(entry)).map(entry => {
    const text = selected.get(entry);
    return text === entry.text ? entry : { ...entry, text };
  });
}

const MAX_CHECKPOINT = 192 * 1024;
function location(headers, create = false) {
  const dir = process.env.DSH_WITNESS_DIAGNOSTIC_DIR;
  const session = headers?.["x-witness-session"], agent = headers?.["x-witness-agent"];
  if (!dir || !isAbsolute(dir) || !session || !agent) return null;
  if (create) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) return null;
  const scope = digest(JSON.stringify([process.cwd(), session, agent]));
  return { path: join(dir, scope + ".json"), scope };
}

function snapshot(task) {
  if (task.off === true) return { off: true };
  const { goal, partial, requirements, plan, workerPlan, revision, seq, sourceRevision,
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter,
    untrackedWriter, pinnedTaskId, runId, explicitBound } = task;
  const continuations = Number.isSafeInteger(task.continuations) ? Math.max(0, Math.min(task.continuations, 8)) : 0;
  const limitation = typeof task.limitation === "string" && task.limitation.trim()
    ? clipBytes(task.limitation, 512) : null;
  const requirementSpecs = Array.isArray(task.requirementSpecs)
    ? task.requirementSpecs.slice(0, 24) : [];
  const pendingWriters = task.jobs
    ? Array.from(task.jobs).filter(([, job]) => job?.mayWrite).map(([id]) => id)
      .filter((id) => typeof id === "string" && id.length <= 128).slice(0, 64)
    : (Array.isArray(task.pendingWriters) ? task.pendingWriters : []);
  const historicalCount = (task.historicalCount || 0) + (task.evidence?.length || 0);
  const latest = task.outcome || task.historicalOutcome;
  const outcome = latest && {
    status: latest.status,
    items: latest.items?.map(({ item, status, evidence }) => ({ item, status, evidence })),
  };
  const funnel = Object.fromEntries(Object.entries(task.funnel || {}).filter(([key, value]) =>
    /^(?:tool_results|eligible|recorded|dropped_aborted|invalidated_stale|evicted_budget|dropped_masked_exit|dropped_before_write|additional_checks|dropped_concurrent|resumed_untracked|seg_(?:fmt|diff|lint|test|other))$/.test(key) && counter(value)));
  const history = counter(funnel.tool_results) && /^[a-f0-9]{12}$/.test(task.diagnosticBase) && counter(task.diagnosticSeq)
    ? { funnel, currentCount: task.evidence?.filter(entry => entry.status !== "stale").length || 0, diagnosticBase: task.diagnosticBase, diagnosticSeq: task.diagnosticSeq } : {};
  return { ...history, goal, partial, requirements, plan, workerPlan, revision, seq, sourceRevision,
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter,
    ...(untrackedWriter === true ? { untrackedWriter: true } : {}),
    ...(typeof pinnedTaskId === "string" && pinnedTaskId ? { pinnedTaskId } : {}),
    ...(typeof runId === "string" && runId ? { runId } : {}),
    ...(explicitBound === true ? { explicitBound: true } : {}),
    pendingWriters, historicalCount, continuations, limitation, requirementSpecs, outcome };
}

const counter = n => Number.isSafeInteger(n) && n >= 0;
const bounded = (s, n) => typeof s === "string" && Buffer.byteLength(s) <= n;
function valid(task) {
  if (task?.off === true) return true;
  return !!task?.goal && bounded(task.goal, 8000) && typeof task.partial === "boolean" &&
    Array.isArray(task.requirements) && task.requirements.length <= 24 &&
    task.requirements.every(r => bounded(r, 1600)) && bounded(task.plan, 8000) &&
    (task.workerPlan == null || bounded(task.workerPlan, 8000)) &&
    [task.revision, task.seq, task.sourceRevision, task.historicalCount].every(counter) &&
    (task.turn == null || counter(task.turn)) &&
    (task.continuations == null || (counter(task.continuations) && task.continuations <= 8)) &&
    (task.limitation == null || bounded(task.limitation, 512)) &&
    (task.requirementSpecs == null || (Array.isArray(task.requirementSpecs) && task.requirementSpecs.length <= 24 &&
      task.requirementSpecs.every(spec => spec && typeof spec === "object" &&
        bounded(String(spec.id || ""), 128) && bounded(String(spec.kind || ""), 64) &&
        bounded(String(spec.text || ""), 1600) && bounded(String(spec.condition || ""), 1600) &&
        (spec.members == null || (Array.isArray(spec.members) && spec.members.length <= 24 &&
          spec.members.every(member => typeof member === "string" && bounded(member, 1600))))))) &&
    (task.pendingWriter == null || typeof task.pendingWriter === "boolean") &&
    (task.untrackedWriter == null || typeof task.untrackedWriter === "boolean") &&
    (task.pinnedTaskId == null || bounded(task.pinnedTaskId, 128)) &&
    (task.runId == null || bounded(task.runId, 128)) &&
    (task.explicitBound == null || typeof task.explicitBound === "boolean") &&
    (task.pendingWriters == null || (Array.isArray(task.pendingWriters) &&
      task.pendingWriters.length <= 64 && task.pendingWriters.every(id => typeof id === "string" && id.length <= 128))) &&
    [task.phase, task.classification, task.planStatus, task.course, task.outcome?.status]
      .every(s => s == null || bounded(s, 64)) &&
    (task.outcome?.items == null || (Array.isArray(task.outcome.items) && task.outcome.items.length <= 24 &&
      task.outcome.items.every(i => bounded(i.item, 1600) && bounded(i.status, 64) &&
        Array.isArray(i.evidence) && i.evidence.every(id => /^r\d+-\d+$/.test(id)))));
}

export function saveDiagnostic(task) {
  let temp;
  try {
    const file = location(task.headers, true);
    if (!file) return false;
    const state = snapshot(task);
    const data = JSON.stringify({ version: 1, scope: file.scope, state });
    if (!valid(state) || Buffer.byteLength(data) > MAX_CHECKPOINT) return false;
    temp = file.path + "." + randomUUID();
    writeFileSync(temp, data, { mode: 0o600, flag: "wx" });
    renameSync(temp, file.path);
    return true;
  } catch {
    // Persistence is advisory. Retain the previous complete checkpoint.
    if (temp) {
      try { unlinkSync(temp); } catch { /* No temporary file to remove. */ }
    }
    return false;
  }
}

// An absent file means there is no persisted opt-out. An unreadable
// checkpoint cannot establish that, so control commands must report it.
export function readDiagnostic(headers) {
  try {
    const file = location(headers);
    if (!file) return undefined;
    const fd = openSync(file.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) ||
          stat.size > MAX_CHECKPOINT || stat.nlink !== 1) return undefined;
      const { version, scope, state } = JSON.parse(readFileSync(fd, "utf8"));
      if (version !== 1 || scope !== file.scope || !valid(state)) return undefined;
      // The workspace could have changed while the process was away. Only
      // fresh tool results can support a new verdict. Never deserialize jobs,
      // permissions, control tokens, pending notices or evidence from disk.
      return { ...snapshot({ ...state, historicalOutcome: null, evidence: [] }),
        ...(counter(state.currentCount) ? { currentCount: state.currentCount } : {}), evidence: [], trace: [] };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return error.code === "ENOENT" ? null : undefined;
  }
}

export function loadDiagnostic(headers) {
  return readDiagnostic(headers) ?? null;
}

export function enableDiagnostic(headers) {
  const saved = readDiagnostic(headers);
  if (saved === undefined) return false;
  return !saved?.off || removeDiagnostic(headers);
}

export function removeDiagnostic(headers) {
  try {
    const file = location(headers);
    if (!file) return false;
    unlinkSync(file.path);
    return true;
  } catch (error) {
    return error.code === "ENOENT";
  }
}

// ---------------------------------------------------------------------------
// P1: structured requirements, addressable evidence, targeted invalidation
// and deterministic prechecks. These exports are additive; advisory mode keeps
// its historical behavior until experimental-review opts in.

const REQUIREMENT_KINDS = new Set([
  "required", "alternative", "sequence", "conditional", "prohibition", "verifiable_outcome",
]);
const EVIDENCE_STATUSES = new Set([
  "verified", "failed", "unverified", "not_applicable", "unavailable", "stale",
]);
const CODE_FILE = /\.(?:rs|js|mjs|cjs|ts|tsx|jsx|py|go|java|kt|kts|swift|c|cc|cpp|h|hpp|sh|bash|zsh|nix)$/i;
const DOC_FILE = /(?:^|\/)(?:docs?\/|readme|changelog|notes?|.*\.(?:md|mdx|rst|txt|adoc)$)/i;
const CONFIG_FILE = /(?:^|\/)(?:cargo\.(?:toml|lock)|package(?:-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|pyproject\.toml|requirements[^/]*\.txt|go\.(?:mod|sum)|flake\.lock)$/i;
const TEST_FILE = /(?:^|\/)(?:tests?\/|__tests__\/|.*\.(?:test|spec)\.[a-z0-9]+$)/i;

function kindAlias(value) {
  const key = String(value || "").trim().toLowerCase().replace(/[-\s]+/g, "_");
  const map = {
    required: "required", must: "required", obligation: "required", mandatory: "required",
    alternative: "alternative", or: "alternative", any: "alternative", any_of: "alternative", one_of: "alternative", choice: "alternative",
    sequence: "sequence", ordered: "sequence", order: "sequence", before: "sequence", sequence_requirement: "sequence",
    conditional: "conditional", condition: "conditional", if: "conditional", when: "conditional", unless: "conditional",
    prohibition: "prohibition", prohibited: "prohibition", forbidden: "prohibition", must_not: "prohibition", negative: "prohibition",
    verifiable_outcome: "verifiable_outcome", verifiable: "verifiable_outcome", outcome: "verifiable_outcome", result: "verifiable_outcome", observable_outcome: "verifiable_outcome",
  };
  return map[key] || null;
}

function splitAlternatives(text) {
  const parts = String(text || "").split(/\s+(?:or|либо)\s+/i).map(part => part.trim()).filter(Boolean);
  if (parts.length < 2) return [];
  parts[0] = parts[0].replace(/^(?:either|one of)\s+/i, "").trim();
  return parts;
}

function splitSequence(text) {
  const raw = String(text || "").trim();
  if (!raw) return [];
  const normalized = raw.replace(/\b(?:first|then|next|finally)\b/gi, "\n");
  let parts = normalized.split(/\n+|;\s*|\s*->\s*|\s+then\s+/i).map(part => part.trim()).filter(Boolean);
  if (parts.length < 2) {
    const before = raw.match(/^(.+?)\s+(?:must\s+)?before\s+(.+)$/i);
    if (before) parts = [before[1].trim(), before[2].trim()];
    const after = raw.match(/^(.+?)\s+(?:must\s+)?after\s+(.+)$/i);
    if (after) parts = [after[2].trim(), after[1].trim()];
  }
  return parts;
}

function inferRequirementKind(text) {
  const raw = String(text || "").trim();
  if (/^(?:if|when|unless)\b/i.test(raw)) return "conditional";
  if (/^(?:do not|don't|dont|never|avoid|prohibit|forbid|must not|should not)\b/i.test(raw)) return "prohibition";
  if (/\b(?:either|one of)\b/i.test(raw) || /\s(?:or|либо)\s/i.test(raw)) return "alternative";
  if (/\b(?:before|after|only after|then|sequence|order|first)\b/i.test(raw) &&
      /\b(?:then|before|after|only after|first|sequence|order)\b/i.test(raw)) return "sequence";
  if (/\b(?:verify|verified|confirm|ensure|ensure that|outcome|calculated|calculation|apply|visible|rendered|artifact|output matches)\b/i.test(raw)) {
    return "verifiable_outcome";
  }
  return "required";
}

export function normalizeRequirements(raw) {
  const list = Array.isArray(raw) ? raw
    : raw && typeof raw === "object"
      ? (Array.isArray(raw.requirements) ? raw.requirements : Array.isArray(raw.items) ? raw.items : [])
      : typeof raw === "string" ? [raw] : [];
  const out = [];
  const used = new Set();
  for (let index = 0; index < list.length; index += 1) {
    const item = list[index];
    const obj = typeof item === "string" ? { text: item }
      : item && typeof item === "object" && !Array.isArray(item) ? item : null;
    if (!obj) continue;
    const text = String(obj.text ?? obj.requirement ?? obj.description ?? obj.title ?? "").trim();
    if (!text) continue;
    let id = String(obj.id ?? obj.requirement_id ?? `r${index + 1}`).trim().replace(/[^A-Za-z0-9._-]+/g, "_") || `r${index + 1}`;
    if (used.has(id)) {
      let suffix = 2;
      while (used.has(`${id}_${suffix}`)) suffix += 1;
      id = `${id}_${suffix}`;
    }
    used.add(id);
    const kind = kindAlias(obj.kind ?? obj.type ?? obj.relation) || inferRequirementKind(text);
    let members = [];
    for (const key of ["members", "options", "alternatives", "steps", "order", "sequence"]) {
      if (Array.isArray(obj[key])) {
        members = obj[key].map(value => String(typeof value === "string" ? value : value?.text ?? value?.description ?? "").trim()).filter(Boolean);
        if (members.length) break;
      } else if (typeof obj[key] === "string" && obj[key].trim()) {
        members = obj[key].split(/\s*;\s*|\s*->\s*/).map(part => part.trim()).filter(Boolean);
        if (members.length) break;
      }
    }
    if (!members.length && kind === "alternative") members = splitAlternatives(text);
    if (!members.length && kind === "sequence") members = splitSequence(text);
    let condition = String(obj.condition ?? obj.if ?? obj.when ?? "").trim();
    if (!condition && kind === "conditional") {
      const match = text.match(/^(?:if|when|unless)\s+([^,]+?)(?:,|\s+then\b)/i);
      condition = match ? match[1].trim() : text;
    }
    out.push({
      id, kind, text, members, condition,
      verifiable: kind === "verifiable_outcome" || obj.verifiable === true,
      required: obj.required !== false,
      sourceIndex: index,
    });
  }
  return out;
}

function pathFromValue(value) {
  const text = String(value || "");
  const match = text.match(/(?:^|[\s"'`(=])((?:~|\.{0,2}\/)?[A-Za-z0-9_@.+/-]+\.(?:rs|js|mjs|cjs|ts|tsx|jsx|py|go|java|kt|swift|c|cc|cpp|h|hpp|sh|bash|zsh|nix|md|mdx|rst|txt|toml|json|lock|yaml|yml|html|css|vue))(?=$|[\s"'`),;:])/);
  return match ? match[1] : "";
}

const FILE_PATH_GLOBAL_RE = /(?:^|[\s"'`(=])((?:~|\.{0,2}\/)?[A-Za-z0-9_@.+/-]+\.(?:rs|js|mjs|cjs|ts|tsx|jsx|py|go|java|kt|swift|c|cc|cpp|h|hpp|sh|bash|zsh|nix|md|mdx|rst|txt|toml|json|lock|yaml|yml|html|css|vue))(?=$|[\s"'`),;:])/g;

function pathsFromValue(value) {
  const text = String(value || "");
  const out = [];
  const seen = new Set();
  for (const match of text.matchAll(FILE_PATH_GLOBAL_RE)) {
    const p = match[1];
    if (p && !seen.has(p)) {
      seen.add(p);
      out.push(p);
    }
  }
  return out;
}

const EDIT_TOOL_NAMES = new Set([
  "edit", "write", "apply_patch", "applypatch", "notebookedit",
  "str_replace_editor", "str_replace_based_edit_tool",
]);
const SHELL_TOOL_NAMES = new Set(["bash", "shell", "exec", "terminal"]);

function stripHeredocBodies(command) {
  const lines = String(command || "").split("\n");
  const out = [];
  const pending = [];
  for (const line of lines) {
    if (pending.length) {
      const current = pending[0];
      const matches = current.stripTabs
        ? line.replace(/^\t+/, "") === current.delim
        : line === current.delim;
      if (matches) pending.shift();
      continue;
    }
    out.push(line);
    for (const m of line.matchAll(/<<(-?)[ \t]*(?:'([A-Za-z0-9_.-]+)'|"([A-Za-z0-9_.-]+)"|([A-Za-z0-9_.-]+))/g)) {
      const delim = m[2] || m[3] || m[4];
      if (delim) pending.push({ delim, stripTabs: m[1] === "-" });
    }
  }
  return out.join("\n");
}

function splitShellCommandSegments(command) {
  const segments = [];
  const text = stripHeredocBodies(command);
  let current = "";
  let quote = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      current += ch;
      if (ch === "\\" && quote === '"' && i + 1 < text.length) {
        current += text[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "\\" && i + 1 < text.length) {
      current += ch + text[i + 1];
      i += 1;
      continue;
    }
    if ((ch === "&" && text[i + 1] === "&") || (ch === "|" && text[i + 1] === "|")) {
      if (current.trim()) segments.push(current.trim());
      current = "";
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "\n") {
      if (current.trim()) segments.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) segments.push(current.trim());
  return segments;
}

function tokenizeSegment(segment) {
  const out = [];
  let token = "";
  let quote = null;
  let started = false;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (ch === "\\" && quote === '"' && i + 1 < segment.length) {
        token += segment[i + 1];
        i += 1;
      } else {
        token += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
      continue;
    }
    if (ch === "\\" && i + 1 < segment.length) {
      token += segment[i + 1];
      i += 1;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) {
        out.push(token);
        token = "";
        started = false;
      }
      continue;
    }
    if (ch === ">" || ch === "<") break;
    if (/^\d$/.test(ch) && (segment[i + 1] === ">" || segment[i + 1] === "<") && !started) break;
    token += ch;
    started = true;
  }
  if (started) out.push(token);
  return out;
}

function unwrapCommandArgs(rawTokens) {
  let i = 0;
  while (i < rawTokens.length) {
    const tok = rawTokens[i];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      i += 1;
      continue;
    }
    const base = tok.slice(tok.lastIndexOf("/") + 1);
    if (base === "env" || base === "command") {
      i += 1;
      while (i < rawTokens.length && (rawTokens[i].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTokens[i]))) {
        if (rawTokens[i] === "-u" || rawTokens[i] === "-C") i += 1;
        i += 1;
      }
      continue;
    }
    if (base === "timeout") {
      i += 1;
      while (i < rawTokens.length && rawTokens[i].startsWith("-")) {
        if (rawTokens[i] === "-k" || rawTokens[i] === "-s" || rawTokens[i] === "--kill-after" || rawTokens[i] === "--signal") i += 1;
        i += 1;
      }
      if (i < rawTokens.length) i += 1; // duration
      continue;
    }
    if (base === "nice") {
      i += 1;
      if (rawTokens[i] === "-n" && i + 1 < rawTokens.length) i += 2;
      else if (/^-(?:n\d+|\d+)$/.test(rawTokens[i] || "")) i += 1;
      continue;
    }
    break;
  }
  return rawTokens.slice(i);
}

function unwrapSubshell(segment) {
  let s = String(segment || "").trim();
  while (s.startsWith("(") && s.endsWith(")")) {
    let depth = 0;
    let quote = null;
    let balanced = true;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (quote) {
        if (ch === "\\" && quote === '"' && i + 1 < s.length) i += 1;
        else if (ch === quote) quote = null;
        continue;
      }
      if (ch === "'" || ch === '"') { quote = ch; continue; }
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0 && i < s.length - 1) { balanced = false; break; }
      }
    }
    if (!balanced || depth !== 0) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function packageManagerSubcommand(rest) {
  let i = 0;
  while (i < rest.length) {
    const tok = rest[i];
    if (["--prefix", "-C", "--cwd", "-w", "--workspace", "--dir"].includes(tok)) {
      i += 2;
      continue;
    }
    if (tok.startsWith("-")) {
      i += 1;
      continue;
    }
    return [tok, rest[i + 1] || ""];
  }
  return ["", ""];
}

function gitSubcommandOf(tokens) {
  let i = 1;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === "--") return tokens[i + 1] || "";
    if (tok === "-C" || tok === "-c" || tok === "--git-dir" || tok === "--work-tree" || tok === "--namespace") {
      i += 2;
      continue;
    }
    if (tok.startsWith("-")) {
      i += 1;
      continue;
    }
    return tok;
  }
  return "";
}

function classifyShellCommand(command, depth = 0) {
  if (depth > 2) return null;
  let sawGit = false;
  let sawGitWorktree = false;
  let sawPython = false;
  let sawRemote = false;
  for (const rawSegment of splitShellCommandSegments(command)) {
    const segment = unwrapSubshell(rawSegment);
    if (segment !== rawSegment.trim()) {
      const inner = classifyShellCommand(segment, depth + 1);
      if (inner === "local_check") return "local_check";
      if (inner === "git_worktree") sawGitWorktree = true;
      else if (inner === "git") sawGit = true;
      else if (inner === "remote_api") sawRemote = true;
      else if (inner === "local_read") sawPython = true;
      continue;
    }
    const list = unwrapCommandArgs(tokenizeSegment(segment));
    if (!list.length) continue;
    const head = list[0].slice(list[0].lastIndexOf("/") + 1).toLowerCase();
    const rest = list.slice(1);
    if ((head === "bash" || head === "sh" || head === "zsh") && rest.includes("-c")) {
      const idx = rest.indexOf("-c");
      if (idx + 1 < rest.length) {
        const inner = classifyShellCommand(rest[idx + 1], depth + 1);
        if (inner === "local_check") return "local_check";
        if (inner === "git_worktree") sawGitWorktree = true;
        else if (inner === "git") sawGit = true;
        else if (inner === "remote_api") sawRemote = true;
        else if (inner === "local_read") sawPython = true;
        continue;
      }
    }
    if (head === "curl" || head === "wget") {
      sawRemote = true;
      continue;
    }
    if (head === "cargo") {
      let sub = rest[0] || "";
      if (sub.startsWith("+")) sub = rest[1] || "";
      if (["test", "check", "clippy", "build", "nextest"].includes(sub)) return "local_check";
      if (sub === "fmt" && rest.includes("--check")) return "local_check";
      continue;
    }
    if (head === "pytest" || head === "check-local.sh") return "local_check";
    if (/^python[0-9.]*$/.test(head)) {
      const mIdx = rest.indexOf("-m");
      if (mIdx >= 0 && ["pytest", "unittest"].includes(rest[mIdx + 1] || "")) return "local_check";
      if (rest.includes("-c") || rest.includes("-") || segment.includes("<<")) sawPython = true;
      continue;
    }
    if (head === "npm" || head === "pnpm" || head === "yarn") {
      const [sub, script] = packageManagerSubcommand(rest);
      if (sub === "test" || (sub === "run" && ["test", "check", "lint"].includes(script))) return "local_check";
      continue;
    }
    if (head === "go" && ["test", "vet", "build"].includes(rest[0] || "")) return "local_check";
    if (head === "make" && ["test", "check"].includes(rest[0] || "")) return "local_check";
    if (head === "node") {
      if (rest.includes("--test")) return "local_check";
      const script = rest.find(tok => !tok.startsWith("-")) || "";
      if (script === "verify.mjs" || script.endsWith("/verify.mjs")) return "local_check";
      continue;
    }
    if (head === "rustfmt" && rest.includes("--check")) return "local_check";
    if (head === "git") {
      const sub = gitSubcommandOf(list);
      if (sub === "diff" && rest.includes("--check")) return "local_check";
      if (["status", "diff", "ls-files"].includes(sub)) sawGitWorktree = true;
      else sawGit = true;
    }
  }
  if (sawRemote) return "remote_api";
  if (sawGitWorktree) return "git_worktree";
  if (sawGit) return "git";
  if (sawPython) return "local_read";
  return null;
}

export function classifyEvidenceScope(entry) {
  const tool = String(entry?.tool || "").toLowerCase();
  const text = String(entry?.text || "");
  const command = String(entry?.command || entry?.scope?.command || "");
  const hint = entry?.scope && typeof entry.scope === "object" ? entry.scope : null;
  const explicitPath = String(entry?.path || entry?.scope?.path || "");
  if (tool === "read_check_log") {
    return {
      kind: "check_log_read",
      resource: "check_log",
      target: String(hint?.target || entry?.check?.check_id || ""),
    };
  }
  if (tool === "run_check") {
    const check = entry?.check && typeof entry.check === "object" ? entry.check : {};
    const normalized = check.normalized_invocation;
    const invocation = typeof normalized === "string"
      ? normalized
      : normalized && typeof normalized === "object"
        ? [normalized.program, ...(Array.isArray(normalized.args) ? normalized.args : [])]
          .filter(Boolean).join(" ")
        : "";
    return {
      kind: "local_check",
      resource: "code",
      command: String(entry?.command || invocation || ""),
      path: String(entry?.path || ""),
      verification_scope: String(check.verification_scope || hint?.verification_scope || "non_proof"),
    };
  }
  if (hint?.kind) return { ...hint };
  if (["gui", "screenshot", "computer", "browser", "desktop", "window", "click", "screen"].some(name => tool.includes(name)) ||
      (!SHELL_TOOL_NAMES.has(tool) &&
        /\b(?:gui|screenshot|dialog|button|window|applied|rendered)\b/i.test(text) && !classifyShellCommand(command))) {
    return { kind: "gui", target: text.slice(0, 120) || tool || "gui" };
  }
  if (tool === "bash" || tool === "shell" || tool === "exec" || tool === "terminal") {
    const headerCmd = !command && /^([^\n]+?)\s+\[exit\s+[01]\]$/.exec(text.trim())?.[1] || "";
    const parsedSource = command || headerCmd;
    const parsedKind = parsedSource ? classifyShellCommand(parsedSource) : null;
    if (parsedKind === "remote_api" || /https?:\/\//i.test(command) ||
        (/\b(?:api|catalog|models?)\b/i.test(command) && /\b(?:api|catalog|models?|opencode-go)\b/i.test(text))) {
      return { kind: "remote_api", resource: /catalog|opencode-go/i.test(command + " " + text) ? "model_catalog" : "remote_api" };
    }
    if (parsedKind === "git_worktree") return { kind: "git", resource: "worktree" };
    if (parsedKind === "git") return { kind: "git", resource: "git" };
    if (parsedKind === "local_check") {
      return { kind: "local_check", resource: "code", command: parsedSource.slice(0, 240), path: explicitPath || pathFromValue(parsedSource) };
    }
    if (parsedKind === "local_read") {
      return { kind: "local_read", resource: "python", command: command.slice(0, 240), path: explicitPath || pathFromValue(command) };
    }
    const path = explicitPath || pathFromValue(command) || pathFromValue(text);
    if (path) return { kind: "local_file", path };
    if (/\b(?:black|ruff|rustfmt|gofmt|prettier)\b/.test(command) || /\bcargo\s+update\b/.test(command)) {
      return { kind: "local_file", path: explicitPath || pathFromValue(command) || "" };
    }
    return { kind: "observation", tool };
  }
  if (["edit", "write", "apply_patch", "applypatch", "notebookedit", "str_replace_editor"].includes(tool) ||
      /(?:^|[_-])(?:write|edit|create|delete|remove|move|rename|patch)(?:$|[_-])/.test(tool)) {
    const path = explicitPath || pathFromValue(text) || String(entry?.tool_input?.path || entry?.tool_input?.file_path || "");
    return { kind: "local_file", path, mutation: true };
  }
  if (["read", "readfile", "read_file", "readmultiplefiles", "read_multiple_files", "grep", "glob", "find", "ls", "view", "list_files", "list_directory", "search_files"].includes(tool)) {
    const path = explicitPath || pathFromValue(text) || pathFromValue(command);
    return { kind: "local_file", path };
  }
  if (["web_fetch", "web_search", "fetch_url", "read_url"].includes(tool)) return { kind: "remote_api", resource: "web" };
  if (["read_image", "screenshot"].includes(tool)) return { kind: "gui", target: "image" };
  if (tool === "job_output") {
    const path = explicitPath || pathFromValue(text);
    if (path) return { kind: "local_file", path };
  }
  const path = explicitPath || pathFromValue(text) || pathFromValue(command);
  if (path) return { kind: "local_file", path };
  return { kind: "observation", tool };
}

function evidenceFingerprint(entry) {
  return digest([entry.tool || "", entry.text || "", entry.command || "", entry.path || ""].join("\0")).slice(0, 16);
}

export function normalizeEvidence(entry, index = 0, now = Date.now()) {
  if (!entry || typeof entry !== "object") return null;
  const scope = classifyEvidenceScope(entry);
  let status = entry.status && EVIDENCE_STATUSES.has(entry.status)
    ? entry.status
    : entry.ok ? "verified" : "unverified";
  let reason = String(entry.reason || (status === "verified" ? "observed_success" : "observation_failed"));
  const toolLower = String(entry.tool || "").toLowerCase();
  if (toolLower === "run_check") {
    if (!entry.check || typeof entry.check !== "object") {
      if (status !== "stale") status = "unverified";
      reason = String(entry.reason || "missing_check_metadata");
    }
  }
  if (entry.check && typeof entry.check === "object") {
    const check = entry.check;
    const isRunCheck = toolLower === "run_check";
    const badStatus = isRunCheck && String(check.status || "") !== "passed";
    const badExit = isRunCheck ? check.exit_code !== 0 : (check.exit_code != null && check.exit_code !== 0);
    const badSignal = Boolean(check.signal);
    const badProof = !isRunCheck ||
      check.zero_tests === true ||
      check.zero_tests !== false ||
      check.proof_eligible !== true ||
      (typeof check.verification_scope !== "string" || !check.verification_scope.trim() || check.verification_scope === "non_proof") ||
      (typeof check.verifier_kind !== "string" || !check.verifier_kind.trim() || check.verifier_kind === "unknown") ||
      check.authorization !== "allowed" ||
      check.cleanup_incomplete === true ||
      badExit || badSignal;
    if (check.freshness === "stale" || status === "stale") {
      status = "stale";
      reason = "stale";
    } else if (status === "verified" &&
        (badStatus || badProof || check.freshness !== "fresh")) {
      status = ["failed", "signaled", "timeout"].includes(check.status) ? "failed" : "unverified";
      reason = check.zero_tests === true || check.status === "zero_tests"
        ? "zero_tests"
        : check.freshness !== "fresh"
          ? "freshness_unknown"
          : badExit
            ? "nonzero_exit"
            : badSignal
              ? "signaled"
              : (check.eligibility_reason || (badStatus ? `check_${check.status || "unknown"}` : "not_proof_eligible"));
    }
  }
  if (toolLower === "read_check_log" || EDIT_TOOL_NAMES.has(toolLower) ||
      scope.kind === "check_log_read" || scope.kind === "workspace_change" ||
      scope.mutation === true) {
    if (status !== "stale") status = "unverified";
    reason = String(entry.reason || (status === "stale" ? "stale" : scope.kind));
  } else if (entry.phase === "pre_edit") {
    status = "stale";
    reason = String(entry.reason || "stale");
  }
  // Only verified observations may support a requirement. Conditional
  // not_applicable results and unavailable checks are outcomes, not proof.
  const ok = status === "verified";
  const phase = status === "stale" || entry.phase === "pre_edit"
    ? "pre_edit"
    : entry.phase === "current"
      ? "current"
      : undefined;
  const commandPaths = SHELL_TOOL_NAMES.has(toolLower) && scope.kind === "local_file"
    ? pathsFromValue(entry.command || entry.scope?.command || "")
    : [];
  const mergedPaths = Array.isArray(entry.paths) && entry.paths.length
    ? entry.paths
    : (commandPaths.length > 1 ? commandPaths : undefined);
  const id = String(entry.id || `e${index + 1}`);
  const requirementId = entry.requirement_id ?? entry.requirementId ?? null;
  return {
    ...entry,
    ...(mergedPaths ? { paths: mergedPaths } : {}),
    id,
    tool: String(entry.tool || scope.kind || "observation"),
    text: String(entry.text || ""),
    ok,
    status,
    ...(phase ? { phase } : {}),
    requirement_id: requirementId == null || requirementId === "" ? null : String(requirementId),
    requirement_ids: Array.isArray(entry.requirement_ids)
      ? entry.requirement_ids.map(String)
      : requirementId ? [String(requirementId)] : [],
    source: String(entry.source || scope.kind || entry.tool || "observation"),
    scope,
    timestamp: entry.timestamp ?? entry.ts ?? now,
    revision: entry.revision ?? null,
    fingerprint: String(entry.fingerprint || evidenceFingerprint(entry)),
    artifact: entry.artifact ?? entry.artifactPath ?? null,
    reason,
    selected_reason: entry.selected_reason || "",
    discarded_reason: entry.discarded_reason || "",
  };
}

export function isPythonInvocation(command) {
  return /^\s*python[0-9.]*(?:\s|$)/.test(String(command || ""));
}

function pythonScriptIsReadOnly(script) {
  if (!String(script || "").trim()) return false;
  const lower = script.toLowerCase();
  for (const bad of [
    "write", "writelines", "remove", "unlink", "rename", "replace", "mkdir",
    "makedirs", "rmdir", "chmod", "chown", "touch", "truncate", "os.open",
    "os.write", "fdopen", "os.link", "os.symlink", "os.utime", "mkfifo",
    "mknod", "ctypes", "fcntl", "tempfile", "runpy", "logging", "tofile",
    "subprocess", "shutil.", "requests", "urllib", "http.client", "socket",
    "sqlite3", "pickle.dump", "json.dump", "to_csv", "to_json", ".save(",
    "write_text", "write_bytes", "writeFile", ".system(", ".popen", "eval(",
    "exec(", "__import__",
  ]) {
    if (lower.includes(bad)) return false;
  }
  const openCalls = script.match(/open\s*\([^\n]*/g) || [];
  for (const call of openCalls) {
    const mode = call.match(/,\s*(?:mode\s*=\s*)?(['"])([^'"]*)\1/);
    if (mode && /[wax+]/.test(mode[2])) return false;
  }
  return true;
}

export function isReadOnlyPythonCommand(command) {
  const raw = String(command || "");
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (/[>`]/.test(trimmed) || trimmed.includes("$(")) return false;
  if (/\b(?:black|ruff)\b.*(?:--fix|-w\b)|--in-place/.test(trimmed)) return false;
  const head = trimmed.match(/^python[0-9.]*/);
  if (!head) return false;
  const afterHead = trimmed.slice(head[0].length);
  if (afterHead && !/^\s/.test(afterHead)) return false;
  const n = trimmed.length;
  let index = head[0].length;
  const skipWs = () => {
    while (index < n && /\s/.test(trimmed[index])) index += 1;
  };
  const safeFlag = token => /^-(?:[BEsSuIO]+|[WX][^\s]*)$/.test(token);
  let script = "";
  let mode = null;
  while (index < n) {
    skipWs();
    if (index >= n) break;
    if (trimmed[index] !== "-") return false;
    let end = index;
    while (end < n && !/\s/.test(trimmed[end])) end += 1;
    const token = trimmed.slice(index, end);
    if (token === "-c") {
      index = end;
      skipWs();
      if (index >= n) return false;
      let quote = null;
      let value = "";
      while (index < n) {
        const ch = trimmed[index];
        if (quote) {
          if (ch === quote) { quote = null; index += 1; continue; }
          if (quote === '"' && ch === "\\" && index + 1 < n) {
            value += trimmed[index + 1];
            index += 2;
            continue;
          }
          value += ch;
          index += 1;
          continue;
        }
        if (ch === '"' || ch === "'") { quote = ch; index += 1; continue; }
        if (/\s/.test(ch) || /[;|&<>]/.test(ch)) break;
        if (ch === "\\" && index + 1 < n) {
          value += trimmed[index + 1];
          index += 2;
          continue;
        }
        value += ch;
        index += 1;
      }
      if (!value) return false;
      skipWs();
      if (index < n) return false;
      script = value;
      mode = "c";
      break;
    }
    if (token === "-") {
      index = end;
      skipWs();
      if (!trimmed.slice(index).startsWith("<<")) return false;
      const newline = trimmed.indexOf("\n", index);
      if (newline < 0) return false;
      const header = trimmed.slice(index, newline);
      const heredoc = header.match(/^<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*$/);
      if (!heredoc) return false;
      const delimiter = heredoc[2];
      const lines = trimmed.slice(newline + 1).split("\n");
      const terminator = lines.findIndex(line => line === delimiter);
      if (terminator < 0) return false;
      if (lines.slice(terminator + 1).join("\n").trim()) return false;
      script = lines.slice(0, terminator).join("\n");
      mode = "heredoc";
      break;
    }
    if (safeFlag(token)) {
      index = end;
      continue;
    }
    return false;
  }
  return Boolean(mode) && pythonScriptIsReadOnly(script);
}
function isReadOnlyPython(command) {
  return isReadOnlyPythonCommand(command);
}

export function mutationImpact(event = {}) {
  const tool = String(event.tool || event.name || "").toLowerCase();
  const command = String(event.command || "");
  const paths = [event.path, ...(Array.isArray(event.paths) ? event.paths : [])].filter(Boolean).map(String);
  const detectedPath = paths[0] || pathFromValue(command);
  if (tool === "bash" || tool === "shell" || tool === "exec" || tool === "terminal") {
    if (event.sourceWrite) {
      return { kind: "code_edit", reason: "source_write", paths: [] };
    }
    const redirectTargets = [];
    for (const match of command.matchAll(/(?:^|[^\d&>])>{1,2}\s*(?!&)([^\s;|&)]+)/g)) {
      redirectTargets.push(String(match[1]).replace(/^['"]|['"]$/g, ""));
    }
    const unsafeRedirects = redirectTargets.filter(target =>
      !(target === "/dev/null" || target.startsWith("/tmp/") || target === "log" ||
        /(?:^|\/)[^/]*\.(?:log|out|txt)$/i.test(target)));
    if (unsafeRedirects.length) {
      return { kind: "code_edit", reason: "redirect_target_changed", paths: unsafeRedirects };
    }
    if (isReadOnlyPython(command) || /^\s*(?:ls|cat|grep|head|tail|rg|pwd|stat|file|readlink|which|git\s+(?:status|diff|log|show)|python[0-9.]*\s+-\s*<<)/.test(command) && !/[>]\s*[^&\s]/.test(command)) {
      // A read-only shell observation (including Python JSON reads) never
      // invalidates a remote API/catalog confirmation.
      if (!/\b(?:black|ruff)\b.*(?:--fix|-w\b)/i.test(command) && !/\bcargo\s+update\b/i.test(command) &&
          !/(?:^|[;&]\s*)(?:rm|mv|cp|touch|mkdir|tee|sed\s+-i)\b/.test(command)) {
        return { kind: "read_only", reason: "read_only_shell", paths: [detectedPath].filter(Boolean) };
      }
    }
    if (/\b(?:cargo\s+update|python[0-9.]*\s+-m\s+(?:black|ruff\s+.*--fix))\b/i.test(command)) {
      return { kind: "code_edit", reason: "formatter_or_dependency_update", paths: [detectedPath || "Cargo.lock"] };
    }
    if (/\bgit\s+(?:tag|push|commit|merge|rebase)\b/.test(command)) {
      return { kind: "git_mutation", reason: "git_mutation", paths: [detectedPath].filter(Boolean) };
    }
    if (/\b(?:cargo|pytest|npm|pnpm|yarn|go\s+test|make|node\s+--test|node\s+verify)\b/.test(command)) {
      return { kind: "check", reason: "verification_command", paths: [detectedPath].filter(Boolean) };
    }
    if (isPythonInvocation(command)) {
      return { kind: "code_edit", reason: "python_workspace_changed", paths: [detectedPath].filter(Boolean) };
    }
  }
  if (["edit", "write", "apply_patch", "applypatch", "notebookedit", "str_replace_editor"].includes(tool) ||
      paths.length || /\.(?:rs|js|mjs|ts|py|go|md|json|toml|lock)$/i.test(detectedPath)) {
    const path = detectedPath || "unknown";
    if (paths.length > 1 && paths.some(target => !DOC_FILE.test(target))) {
      return { kind: "code_edit", reason: "source_changed", paths };
    }
    if (DOC_FILE.test(path) && !CODE_FILE.test(path)) {
      return { kind: "docs_edit", reason: "documentation_changed", paths: [path] };
    }
    if (CONFIG_FILE.test(path) || CODE_FILE.test(path) || TEST_FILE.test(path)) {
      return { kind: "code_edit", reason: "source_changed", paths: paths.length ? paths : [path] };
    }
    return { kind: "code_edit", reason: "workspace_changed", paths: [path] };
  }
  if (["gui", "screenshot", "computer", "browser", "desktop", "window", "click", "screen"].some(name => tool.includes(name))) {
    return { kind: "gui_action", reason: "gui_state_changed", paths: [] };
  }
  return { kind: "unknown_mutation", reason: "unclassified_mutation", paths: [detectedPath].filter(Boolean) };
}

function normalizePath(path) {
  return String(path || "").replace(/^\.\//, "").replace(/^~\//, "").trim();
}

function sameOrRelatedPath(a, b) {
  const left = normalizePath(a), right = normalizePath(b);
  if (!left || !right) return false;
  if (left === right || left.endsWith(`/${right}`) || right.endsWith(`/${left}`)) return true;
  const leftDir = left.includes("/") ? left.slice(0, left.lastIndexOf("/")) : "";
  const rightDir = right.includes("/") ? right.slice(0, right.lastIndexOf("/")) : "";
  return leftDir && leftDir === rightDir && (TEST_FILE.test(left) || TEST_FILE.test(right) || CODE_FILE.test(left) && CODE_FILE.test(right));
}

function entryLocalPaths(entry, scope) {
  if (Array.isArray(entry.paths) && entry.paths.length) return entry.paths;
  const cmdPaths = entry.command ? pathsFromValue(entry.command) : [];
  if (cmdPaths.length > 1) return cmdPaths;
  return scope.path ? [scope.path] : [];
}

function invalidatesEntry(entry, impact) {
  const scope = entry.scope || classifyEvidenceScope(entry);
  if (impact.kind === "read_only" || impact.kind === "check") return false;
  if (impact.kind === "docs_edit") {
    if (scope.kind === "git" && scope.resource === "worktree") return true;
    const paths = entryLocalPaths(entry, scope);
    return scope.kind === "local_file" && paths.some(p => DOC_FILE.test(p)) &&
      (impact.paths.length === 0 || impact.paths.some(path => paths.some(p => sameOrRelatedPath(p, path))));
  }
  if (impact.kind === "code_edit") {
    if (scope.kind === "remote_api" || scope.kind === "gui") return false;
    if (scope.kind === "git" && scope.resource === "worktree") return true;
    if (scope.kind === "check_log_read") return true;
    if (scope.kind === "local_check") {
      // Only single-file checks have a known dependency boundary.
      const file = /^(?:rustfmt --check|git diff --check --) ([\w./-]+)$/.exec(checkCommand(entry))?.[1];
      if (!file || !impact.paths.length || file.includes("..")) return true;
      return impact.paths.some(target => {
        const a = normalizePath(file), b = normalizePath(target);
        return a === b || a.endsWith("/" + b) || b.endsWith("/" + a) || CONFIG_FILE.test(b);
      });
    }
    if (scope.kind === "local_file") {
      const entryPaths = entryLocalPaths(entry, scope);
      if (entryPaths.length > 0 && entryPaths.every(p => DOC_FILE.test(p) && !CODE_FILE.test(p)) &&
          !impact.paths.some(target => entryPaths.some(p => sameOrRelatedPath(p, target)))) {
        return false;
      }
      return impact.paths.length === 0 || entryPaths.length === 0 ||
        impact.paths.some(target => entryPaths.some(p => sameOrRelatedPath(p, target)));
    }
    return false;
  }
  if (impact.kind === "gui_action") return scope.kind === "gui";
  if (impact.kind === "git_mutation") return scope.kind === "git" || scope.kind === "local_check" || scope.kind === "check_log_read";
  if (impact.kind === "unknown_mutation") {
    const paths = entryLocalPaths(entry, scope);
    return scope.kind === "local_check" || scope.kind === "check_log_read" ||
      (scope.kind === "git" && scope.resource === "worktree") ||
      (scope.kind === "local_file" && (paths.length === 0 || paths.some(p => !DOC_FILE.test(p))));
  }
  return false;
}

export function applyAddressableMutation(task, event) {
  if (!task) return { kind: "none", invalidated: [], kept: [] };
  task.evidence = Array.isArray(task.evidence) ? task.evidence : [];
  task.evidenceArchive = Array.isArray(task.evidenceArchive) ? task.evidenceArchive : [];
  for (let index = 0; index < task.evidence.length; index += 1) {
    const normalized = normalizeEvidence(task.evidence[index], index, task.evidence[index]?.timestamp);
    if (normalized) {
      const verifier = verifiers.get(task.evidence[index]);
      if (verifier) verifiers.set(normalized, verifier);
      task.evidence[index] = normalized;
    }
  }
  const impact = mutationImpact(event);
  const invalidated = [];
  const kept = [];
  if (impact.kind === "read_only" || impact.kind === "check") {
    return { ...impact, invalidated, kept: task.evidence.map(entry => entry.id) };
  }
  for (const entry of task.evidence) {
    if (entry.status === "stale") continue;
    if (invalidatesEntry(entry, impact)) {
      entry.status = "stale";
      entry.ok = false;
      entry.phase = "pre_edit";
      if (entry.check && typeof entry.check === "object") {
        entry.check = { ...entry.check, freshness: "stale" };
      }
      entry.reason = `stale:${impact.kind}`;
      entry.discarded_reason = `invalidated_by:${impact.reason}`;
      invalidated.push(entry.id);
      task.evidenceArchive.push({ id: entry.id, reason: entry.discarded_reason, requirement_id: entry.requirement_id, timestamp: Date.now() });
    } else {
      kept.push(entry.id);
    }
  }
  if (task.evidenceArchive.length > 128) task.evidenceArchive = task.evidenceArchive.slice(-128);
  return { ...impact, invalidated, kept };
}

const NEGATIVE_STEP = /\b(?:not (?:completed|done|passed)|did not pass|in_progress|in progress|pending|running|queued|failed|failure|aborted|cancelled)\b/i;
const POSITIVE_STEP = /\b(?:completed|success|passed|green|done|pushed|published|merged|applied|verified)\b/i;

function stepComplete(entry) {
  if (NEGATIVE_STEP.test(entry.text) || !entry.ok) return false;
  return POSITIVE_STEP.test(entry.text) || Number.isInteger(entry.scope.step);
}

function stepMatches(entry, req, step, index) {
  if (entry.requirement_id && entry.requirement_id !== req.id) return false;
  const number = entry.scope.step ?? entry.step;
  if (number != null) return number === index && entry.requirement_id === req.id;
  if (entry.sequence_step) return entry.sequence_step === step && entry.requirement_id === req.id;
  // Accept a complete status line, not arbitrary words in a transcript.
  const text = entry.text.replace(/^[^\n]+ \[exit 0\]\n/, "").trim().toLowerCase();
  const name = step.trim().toLowerCase();
  if (text.startsWith(name + " ")) {
    const suffix = text.slice(name.length).trim();
    return [NEGATIVE_STEP, POSITIVE_STEP].some(pattern => suffix.match(pattern)?.[0] === suffix);
  }
  // An observed Git ref or CI commit must match the exact target identifier.
  if (entry.scope.kind !== "git") return false;
  const ref = step.match(/\b(?:commit [a-f0-9]{7,40}|tag v?\d+(?:\.\d+)+)\b/i)?.[0];
  return !!ref && text.split(/\s+(?:is|pushed|completed)\b/)[0].endsWith(ref.toLowerCase()) &&
    (NEGATIVE_STEP.test(text) || POSITIVE_STEP.test(text));
}

function chronological(entries) {
  const times = entries.map(e => new Date(e.timestamp).getTime());
  return times.every(Number.isFinite)
    ? entries.slice().sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))
    : entries;
}

function checkCommand(entry) {
  return String(entry.command || entry.scope.command ||
    (typeof entry.check?.normalized_invocation === "string"
      ? entry.check.normalized_invocation : "") ||
    entry.text.match(/^([^\n]+?) \[exit \d+\]/)?.[1] || "").trim();
}

function checkTarget(req, entry) {
  const command = checkCommand(entry);
  return entry.scope.kind === "local_check" && command &&
    req.text.replace(/^run\s+/i, "").trim() === command;
}

function typedProof(req, entry) {
  const toolLower = String(entry.tool || "").toLowerCase();
  if (toolLower === "run_check" && !(entry.check && typeof entry.check === "object")) {
    return false;
  }
  if (entry.check && typeof entry.check === "object") {
    const check = entry.check;
    const isRunCheck = toolLower === "run_check";
    if (!isRunCheck ||
        check.proof_eligible !== true ||
        check.status !== "passed" ||
        check.freshness !== "fresh" ||
        check.zero_tests !== false ||
        check.exit_code !== 0 ||
        Boolean(check.signal) ||
        typeof check.verification_scope !== "string" || !check.verification_scope.trim() ||
        check.verification_scope === "non_proof" ||
        typeof check.verifier_kind !== "string" || !check.verifier_kind.trim() ||
        check.verifier_kind === "unknown" ||
        check.authorization !== "allowed") {
      return false;
    }
  }
  const text = entry.scope.kind === "local_check" ? entry.text
    .replace(/\b0 (?:failed|cancelled|aborted|pending)\b/gi, "")
    .replace(/^(?:ℹ|#)?\s*(?:failed|cancelled|aborted|pending)\s+0\s*$/gim, "") : entry.text;
  if (!entry.ok || NEGATIVE_STEP.test(text)) return false;
  if (!entry.requirement_id) return checkTarget(req, entry);
  if (entry.requirement_id !== req.id) return false;
  if (entry.scope.kind === "local_check") return checkTarget(req, entry);
  if (entry.scope.kind === "local_file") {
    const requested = pathFromValue(req.text);
    return !entry.scope.mutation && !!entry.scope.path && /^(?:read|inspect)\b/i.test(req.text) &&
      (!requested || requested === entry.scope.path);
  }
  if (entry.scope.kind === "local_read") return !!entry.artifact && !/^run\b/i.test(req.text);
  if (entry.scope.kind === "git") return entry.text === req.text;
  return !!entry.artifact && req.kind === "verifiable_outcome";
}

export function evaluateStructuredRequirements(rawRequirements, rawEvidence = [], now = Date.now()) {
  const requirements = normalizeRequirements(rawRequirements);
  const evidence = rawEvidence.map((entry, index) => normalizeEvidence(entry, index, now)).filter(Boolean);
  const currentEvidence = evidence.filter(entry => entry.status !== "stale");
  const active = rawEvidence.every(e => e?.timestamp != null || e?.ts != null)
    ? chronological(currentEvidence) : currentEvidence;
  const items = [];
  const violations = [];
  for (const req of requirements) {
    const related = active.filter(e => e.requirement_id === req.id || (!e.requirement_id && checkTarget(req, e)));
    let status = "unverified";
    let reason = "no_current_evidence";
    let chosen = [];
    let extra = {};
    if (req.kind === "sequence") {
      const steps = req.members.map((step, index) => ({
        step, matches: active.filter(e => stepMatches(e, req, step, index)),
      }));
      reason = "sequence_incomplete";
      let violation;
      for (let i = 1; i < steps.length && !violation; i++) {
        const later = steps[i].matches.find(stepComplete);
        if (!later) continue;
        for (const prior of steps.slice(0, i)) {
          const earlier = prior.matches.filter(e => active.indexOf(e) < active.indexOf(later)).at(-1);
          if (earlier && stepComplete(earlier)) continue;
          const reversed = !earlier && prior.matches.find(stepComplete);
          if (!reversed && !(earlier && (NEGATIVE_STEP.test(earlier.text) || earlier.status === "failed"))) continue;
          chosen = [later.id, (earlier || reversed).id];
          reason = `${steps[i].step} occurred before completion of ${prior.step}`;
          violation = { kind: "sequence", requirement_id: req.id, earlier: prior.step,
            later: steps[i].step, reason, evidence: chosen };
          break;
        }
      }
      if (violation) {
        status = "failed";
        extra = { violation };
        violations.push(violation);
      } else if (steps.length >= 2 && steps.every(({ matches }) =>
        matches.length === 1 && matches[0].requirement_id === req.id &&
        Number.isInteger(matches[0].scope.step) && stepComplete(matches[0]))) {
        status = "verified";
        reason = "sequence_satisfied";
        chosen = steps.map(({ matches }) => matches[0].id);
      }
    } else if (req.kind === "prohibition") {
      const violation = related.find(e => e.status === "failed");
      if (violation) {
        status = "failed";
        reason = "prohibition_violated";
        chosen = [violation.id];
      } else reason = "prohibition_unverified";
    } else if (req.kind === "conditional") {
      const absent = active.filter(e => (e.requirement_id === req.id ||
        (!e.requirement_id && requirements.length === 1)) && e.status === "not_applicable");
      if (absent.length && related.every(e => absent.includes(e))) {
        status = "not_applicable";
        reason = "condition_did_not_occur";
        chosen = absent.map(e => e.id);
      }
    } else {
      // Only a rerun in the same scope supersedes a previous check.
      const latest = new Map();
      for (const entry of related) {
        const command = checkCommand(entry);
        const key = command && entry.scope.kind === "local_check"
          ? JSON.stringify([command, checkScope(entry)]) : entry;
        latest.set(key, entry);
      }
      const current = [...latest.values()];
      const failures = current.filter(e => e.status === "failed");
      if (failures.length && current.length === failures.length && req.kind !== "alternative") {
        status = "failed";
        reason = "observed_failure";
        chosen = failures.map(e => e.id);
      } else if (failures.length) {
        reason = "contradictory_evidence";
      } else if (req.kind === "alternative") {
        const proof = current.find(e => e.ok && e.requirement_id === req.id &&
          e.scope.kind === "remote_api" && e.scope.resource && req.members.includes(e.alternative) &&
          !NEGATIVE_STEP.test(e.text));
        if (proof && current.every(e => e.ok)) {
          status = "verified";
          reason = "alternative_satisfied";
          chosen = [proof.id];
          extra = { satisfied_alternative: proof.alternative };
        }
      } else if (current.length && current.every(e => typedProof(req, e))) {
        status = "verified";
        reason = "requirement_verified";
        chosen = current.map(e => e.id);
      }
    }
    items.push({
      item: req.text,
      requirement_id: req.id,
      kind: req.kind,
      status,
      evidence: [...new Set(chosen)],
      feedback: reason,
      reason,
      ...extra,
    });
  }
  const has = wanted => items.some(item => item.status === wanted);
  let status = "verified";
  if (items.length === 0) status = "unverified";
  else if (has("failed")) status = "failed";
  else if (items.every(item => item.status === "not_applicable")) status = "not_applicable";
  else if (has("unverified")) status = "unverified";
  return {
    status,
    items,
    violations,
    requirements,
    evidence: active,
    stale: evidence.filter(entry => entry.status === "stale"),
    evaluated: true,
  };
}

export function selectAddressableEvidence(task, items = [], kind = "acceptance") {
  const entries = (task.evidence || []).map((entry, index) => normalizeEvidence(entry, index, entry?.timestamp));
  const active = entries.filter(entry => entry && entry.status !== "stale");
  const selected = selectEvidence({ ...task, evidence: active }, items, kind);
  const selectedIds = new Set(selected.map(entry => entry.id));
  const report = [];
  for (const entry of entries) {
    if (!entry) continue;
    if (entry.status === "stale") {
      report.push({ id: entry.id, selected: false, reason: entry.discarded_reason || entry.reason || "stale" });
    } else if (selectedIds.has(entry.id)) {
      entry.selected_reason = entry.selected_reason || "selected_for_" + kind;
      report.push({ id: entry.id, selected: true, reason: entry.selected_reason });
    } else {
      entry.discarded_reason = entry.discarded_reason || "budget_or_relevance";
      report.push({ id: entry.id, selected: false, reason: entry.discarded_reason });
    }
  }
  task.evidenceReport = report;
  return selected;
}

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]));
  }
  return value;
}

export function verdictCacheKey(kind, payload = {}) {
  const summarize = (list) => Array.isArray(list) ? list.map(entry => ({
    id: entry.id, tool: entry.tool, ok: entry.ok, status: entry.status,
    phase: entry.phase || null,
    requirement_id: entry.requirement_id || null,
    fingerprint: entry.fingerprint || evidenceFingerprint(entry),
    scope: entry.scope, timestamp: entry.timestamp, revision: entry.revision, artifact: entry.artifact,
    text: digest(String(entry.text || "")).slice(0, 16),
    output_tail: entry.output_tail ? digest(String(entry.output_tail)).slice(0, 16) : null,
    excerpt: entry.excerpt ? digest(String(entry.excerpt)).slice(0, 16) : null,
    changed_files: Array.isArray(entry.changed_files) ? entry.changed_files : null,
    check: entry.check || null,
  })) : [];
  const evidence = summarize(payload.evidence);
  const extra_evidence = summarize(payload.extra_evidence);
  const requirements = normalizeRequirements(payload.requirements || []).map(req => ({
    id: req.id, kind: req.kind, text: req.text, members: req.members, condition: req.condition,
  }));
  return digest(JSON.stringify(stableValue({
    kind,
    goal: payload.goal || "",
    partial_goal: payload.partial_goal === true,
    requirements,
    requirement_specs: normalizeRequirements(payload.requirement_specs || payload.requirementSpecs || []).map(req => ({
      id: req.id, kind: req.kind, text: req.text, members: req.members, condition: req.condition,
    })),
    plan: payload.plan || "",
    items: Array.isArray(payload.items) ? payload.items : [],
    context: payload.context || "",
    evidence,
    extra_evidence,
  })));
}

export function rememberVerdict(task, kind, payload, verdict) {
  if (!task || !verdict || typeof verdict.status !== "string") return verdict;
  task.verdictCache = task.verdictCache instanceof Map ? task.verdictCache : new Map();
  const key = verdictCacheKey(kind, payload);
  task.verdictCache.set(key, { ...verdict, cached_at: Date.now() });
  if (task.verdictCache.size > 32) task.verdictCache.delete(task.verdictCache.keys().next().value);
  return verdict;
}

export function cachedVerdict(task, kind, payload) {
  if (!(task?.verdictCache instanceof Map)) return null;
  const hit = task.verdictCache.get(verdictCacheKey(kind, payload));
  return hit ? { ...hit, cache_hit: true } : null;
}

function deterministicItems(status, requirements, reason) {
  return requirements.map(req => ({
    item: req.text,
    requirement_id: req.id,
    kind: req.kind,
    status,
    evidence: [],
    feedback: reason,
    reason,
  }));
}

// Precheck returns a local verdict only when the answer is already determined:
// no current evidence (never ask the judge to guess), a concrete structured
// violation/all-verified evaluation, or an unchanged cached request. Anything
// left with residual uncertainty returns null and goes to the judge.
export function precheckDiagnostic(task, kind, payload = {}) {
  if (!task) return null;
  const cached = cachedVerdict(task, kind, payload);
  if (cached) return cached;
  if (!["acceptance", "review", "fact_check"].includes(kind)) return null;
  const explicitItems = kind === "fact_check" || kind === "review" || (Array.isArray(payload.items) && payload.items.length > 0);
  const targets = explicitItems ? payload.items :
    [payload.requirement_specs, payload.requirementSpecs, payload.requirements,
      task.requirementSpecs, task.requirements].find(list => list?.length);
  const requirements = normalizeRequirements(targets);
  const active = (payload.evidence || task.evidence || []).filter(e => e && typeof e === "object" && e.status !== "stale");
  if (active.length === 0) {
    return {
      status: "unverified",
      summary: "No current observations support acceptance; judge was not called.",
      items: deterministicItems("unverified", requirements, "insufficient_evidence:no_current_observations"),
      local: true,
      reason: "insufficient_evidence",
      diagnostic_kind: kind,
    };
  }
  if (requirements.length) {
    // IDs assigned to task obligations have no meaning in an ad hoc item list.
    const evaluated = evaluateStructuredRequirements(requirements, explicitItems
      ? active.map(e => ({ ...e, requirement_id: null, requirementId: null })) : active);
    const resolved = evaluated.items.every(item => item.status !== "unverified");
    const concreteViolation = evaluated.status === "failed";
    if (resolved || concreteViolation) {
      return {
        status: evaluated.status,
        summary: concreteViolation
          ? evaluated.violations.map(violation => violation.reason).join("; ") || "A required check failed."
          : "Structured requirements evaluated deterministically.",
        items: evaluated.items,
        violations: evaluated.violations,
        local: true,
        reason: concreteViolation ? "deterministic_violation" : "deterministic_verified",
        diagnostic_kind: kind,
      };
    }
  }
  return null;
}

export function compactObligations(rawRequirements, verdict = null) {
  const requirements = normalizeRequirements(rawRequirements);
  const itemsByReq = new Map((verdict?.items || []).map(item => [item.requirement_id, item]));
  const critical = requirements.filter(req => {
    const item = itemsByReq.get(req.id);
    if (item && item.status === "verified") return false;
    return req.kind === "prohibition" || req.kind === "required" || req.kind === "sequence" || req.kind === "conditional";
  });
  return {
    constraints: critical.filter(req => req.kind === "prohibition" || req.kind === "conditional").map(req => ({ id: req.id, kind: req.kind, text: req.text, condition: req.condition })),
    open: critical.filter(req => req.kind === "required" || req.kind === "sequence").map(req => ({ id: req.id, kind: req.kind, text: req.text, members: req.members })),
    summary: critical.slice(0, 8).map(req => `${req.kind}: ${req.text}`).join("; ").slice(0, 1200),
  };
}

export const WIRE_LIMITS = Object.freeze({
  idBytes: 128,
  toolBytes: 128,
  requirementIdBytes: 128,
  sourceBytes: 512,
  revisionBytes: 256,
  fingerprintBytes: 256,
  artifactBytes: 1024,
  reasonBytes: 1024,
  timestampJsonBytes: 128,
  scopeJsonBytes: 2048,
  textBytes: 2000,
  outputTailBytes: 1200,
  excerptBytes: 1200,
  changedFiles: 32,
  pathBytes: 512,
  checkIdBytes: 128,
  checkTokenBytes: 64,
  totalTextBytes: 24_000,
  maxItems: 24,
  maxBodyBytes: 248 * 1024,
});

function scrubClip(scrub, raw, maxBytes) {
  let cleaned = scrub(String(raw ?? ""));
  if (!cleaned) return "";
  let clipped = clipBytes(cleaned, maxBytes);
  const redIdx = clipped.lastIndexOf("[redac");
  if (redIdx >= 0 && clipped.length - redIdx < "[redacted]".length &&
      cleaned.slice(redIdx).startsWith("[redacted]")) {
    clipped = clipped.slice(0, redIdx);
  }
  const rescrubbed = scrub(clipped);
  if (Buffer.byteLength(rescrubbed) <= maxBytes) return rescrubbed;
  return clipBytes(rescrubbed, Math.max(0, maxBytes - 16));
}

function scrubClipJson(scrub, raw, maxJsonBytes) {
  let value = scrubClip(scrub, raw, Math.max(0, maxJsonBytes - 2));
  while (value && Buffer.byteLength(JSON.stringify(value)) > maxJsonBytes) {
    value = clipBytes(value, Math.max(0, Buffer.byteLength(value) - 4));
  }
  return value;
}

function wireCheckMetadata(check, scrub) {
  if (!check || typeof check !== "object") return null;
  const out = {};
  const str = (key, max) => {
    const raw = check[key];
    if (typeof raw !== "string" || !raw.trim()) return;
    const cleaned = scrubClip(scrub, raw, max);
    if (cleaned.trim()) out[key] = cleaned;
  };
  const nonNegInt = (key) => {
    const raw = check[key];
    if (Number.isSafeInteger(raw) && raw >= 0) out[key] = raw;
  };
  str("check_id", WIRE_LIMITS.checkIdBytes);
  str("verifier_kind", WIRE_LIMITS.checkTokenBytes);
  str("verification_scope", WIRE_LIMITS.checkTokenBytes);
  if (typeof check.proof_eligible === "boolean") out.proof_eligible = check.proof_eligible;
  str("authorization", WIRE_LIMITS.checkTokenBytes);
  if (typeof check.cleanup_incomplete === "boolean") out.cleanup_incomplete = check.cleanup_incomplete;
  if (Number.isSafeInteger(check.exit_code) && check.exit_code >= -2147483648 && check.exit_code <= 2147483647) {
    out.exit_code = check.exit_code;
  }
  str("signal", WIRE_LIMITS.checkTokenBytes);
  str("freshness", WIRE_LIMITS.checkTokenBytes);
  if (typeof check.zero_tests === "boolean") out.zero_tests = check.zero_tests;
  str("test_outcome", WIRE_LIMITS.checkTokenBytes);
  const invocation = check.invocation;
  if (invocation && Array.isArray(invocation.args) && invocation.args.length <= 128) {
    const fields = ["spec_id", "runner", "subcommand", "target_kind", "package", "target", "cwd_rel"];
    const metadata = { args: invocation.args };
    for (const key of fields) {
      if (typeof invocation[key] === "string") metadata[key] = invocation[key];
    }
    // Never truncate selectors or turn redacted arguments into a different match.
    const values = [...metadata.args, ...fields.map(key => metadata[key] ?? "")];
    const sensitive = /(?:api[_-]?key|token|password|passwd|secret|authorization|cookie)\b/i;
    if (values.every(v => typeof v === "string" && !sensitive.test(v) && Buffer.byteLength(v) <= 512 && scrub(v) === v) &&
        scrub(values.join(" ")) === values.join(" ") && Buffer.byteLength(JSON.stringify(metadata)) <= 4096) {
      out.invocation = metadata;
    }
  }
  str("log_status", WIRE_LIMITS.checkTokenBytes);
  nonNegInt("check_seq");
  nonNegInt("start_revision");
  nonNegInt("end_revision");
  nonNegInt("workspace_revision");
  return Object.keys(out).length ? out : null;
}

const OPTIONAL_STRING_CAPS = [
  ["requirement_id", WIRE_LIMITS.requirementIdBytes],
  ["source", WIRE_LIMITS.sourceBytes],
  ["revision", WIRE_LIMITS.revisionBytes],
  ["fingerprint", WIRE_LIMITS.fingerprintBytes],
  ["artifact", WIRE_LIMITS.artifactBytes],
  ["reason", WIRE_LIMITS.reasonBytes],
];

export function serializeWireEvidence(entries, scrub = (value) => String(value ?? "")) {
  const outList = [];
  const seenIds = new Set();
  let usedTextBytes = 0;
  for (const entry of entries || []) {
    if (outList.length >= WIRE_LIMITS.maxItems) break;
    const remainingText = WIRE_LIMITS.totalTextBytes - usedTextBytes;
    if (remainingText <= 0) break;
    const originalTimestamp = entry?.timestamp ?? entry?.ts;
    const normalized = normalizeEvidence(entry);
    if (!normalized) continue;
    const cleanId = scrubClip(scrub, normalized.id, WIRE_LIMITS.idBytes);
    const cleanTool = scrubClip(scrub, normalized.tool, WIRE_LIMITS.toolBytes);
    if (!cleanId.trim() || !cleanTool.trim() || cleanTool.startsWith("witness_") || seenIds.has(cleanId)) continue;
    const textCap = Math.min(WIRE_LIMITS.textBytes, remainingText);
    const scrubbedText = scrub(normalized.text);
    const cleanText = clipExcerpt(scrubbedText, textCap);
    if (!cleanText.trim()) continue;
    const finalText = Buffer.byteLength(scrub(cleanText)) <= textCap
      ? scrub(cleanText)
      : clipBytes(cleanText, textCap);
    if (!finalText.trim()) continue;
    usedTextBytes += Buffer.byteLength(finalText);
    const out = {
      id: cleanId,
      tool: cleanTool,
      text: finalText,
      ok: normalized.ok,
      status: normalized.status,
    };
    for (const [key, cap] of OPTIONAL_STRING_CAPS) {
      if (typeof normalized[key] === "string" && normalized[key]) {
        const cleaned = scrubClip(scrub, normalized[key], cap);
        if (cleaned && (key !== "requirement_id" || cleaned.trim())) out[key] = cleaned;
      }
    }
    if (normalized.phase === "pre_edit" || normalized.phase === "current") {
      out.phase = normalized.phase;
    }
    if (originalTimestamp != null && normalized.timestamp != null) {
      if (typeof normalized.timestamp === "number" && Number.isFinite(normalized.timestamp)) {
        if (Buffer.byteLength(JSON.stringify(normalized.timestamp)) <= WIRE_LIMITS.timestampJsonBytes) {
          out.timestamp = normalized.timestamp;
        }
      } else if (typeof normalized.timestamp === "string") {
        const ts = scrubClipJson(scrub, normalized.timestamp, WIRE_LIMITS.timestampJsonBytes);
        if (ts) out.timestamp = ts;
      }
    }
    const scope = normalized.scope;
    if (scope && typeof scope === "object") {
      const clean = {};
      for (const key of ["kind", "resource", "path", "target", "step"]) {
        const value = scope[key];
        if (typeof value === "string") clean[key] = scrubClip(scrub, value, WIRE_LIMITS.pathBytes);
        else if (Number.isInteger(value)) clean[key] = value;
      }
      for (const dropKey of ["step", "target", "resource", "path"]) {
        if (Buffer.byteLength(JSON.stringify(clean)) <= WIRE_LIMITS.scopeJsonBytes) break;
        delete clean[dropKey];
      }
      if (Object.keys(clean).length &&
          Buffer.byteLength(JSON.stringify(clean)) <= WIRE_LIMITS.scopeJsonBytes) {
        out.scope = clean;
      }
    }
    if (typeof normalized.output_tail === "string" && normalized.output_tail.length > 0) {
      const tail = clipTailBytes(scrub(normalized.output_tail), WIRE_LIMITS.outputTailBytes);
      const safeTail = Buffer.byteLength(scrub(tail)) <= WIRE_LIMITS.outputTailBytes ? scrub(tail) : clipTailBytes(tail, Math.max(0, WIRE_LIMITS.outputTailBytes - 16));
      if (safeTail) out.output_tail = safeTail;
    }
    if (typeof normalized.excerpt === "string" && normalized.excerpt.length > 0) {
      const excerpt = clipExcerpt(scrub(normalized.excerpt), WIRE_LIMITS.excerptBytes);
      const safeExcerpt = Buffer.byteLength(scrub(excerpt)) <= WIRE_LIMITS.excerptBytes ? scrub(excerpt) : clipExcerpt(excerpt, Math.max(0, WIRE_LIMITS.excerptBytes - 16));
      if (safeExcerpt) out.excerpt = safeExcerpt;
    }
    if (Array.isArray(normalized.changed_files) && normalized.changed_files.length > 0) {
      const seen = new Set();
      const files = [];
      for (const file of normalized.changed_files) {
        if (files.length >= WIRE_LIMITS.changedFiles) break;
        if (typeof file !== "string" || !file.trim()) continue;
        const clean = scrubClip(scrub, file.trim(), WIRE_LIMITS.pathBytes);
        if (!clean || !clean.trim() || seen.has(clean)) continue;
        seen.add(clean);
        files.push(clean);
      }
      if (files.length) out.changed_files = files;
    }
    const check = wireCheckMetadata(normalized.check, scrub);
    if (check) out.check = check;
    seenIds.add(cleanId);
    outList.push(out);
  }
  return outList;
}

export function planSignature(plan) {
  let parsed = null;
  try {
    parsed = typeof plan === "string" ? JSON.parse(plan) : plan;
  } catch {
    parsed = null;
  }
  if (Array.isArray(parsed)) {
    return parsed.map(item => {
      if (!item || typeof item !== "object") return String(item || "").trim();
      const content = item.content ?? item.title ?? item.text ?? item.task ?? "";
      return String(content).replace(/\s+/g, " ").trim();
    }).filter(Boolean).join("\n");
  }
  return String(plan || "").replace(/\s+/g, " ").trim();
}

export function planChangedSignificantly(previous, next) {
  const before = planSignature(previous);
  const after = planSignature(next);
  if (!before && after) return true;
  if (before === after) return false;
  const beforeLines = new Set(before.split("\n").filter(Boolean));
  const afterLines = new Set(after.split("\n").filter(Boolean));
  let added = 0, removed = 0;
  for (const line of afterLines) if (!beforeLines.has(line)) added += 1;
  for (const line of beforeLines) if (!afterLines.has(line)) removed += 1;
  // Status-only todo flips preserve the content lines; a genuinely different
  // plan adds/removes/rewords at least one obligation or changes materially.
  if (beforeLines.size === 0 || afterLines.size === 0) return true;
  return added > 0 || removed > 0;
}
