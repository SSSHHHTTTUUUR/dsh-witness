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
// feature cannot evict the only result for another. Common terms carry less
// weight. Break ties in favor of checks, then newer results.
function ranked(entries, targets) {
  const recent = [...entries].reverse();
  const checksFirst = recent.sort((a, b) => Number(verifiers.has(b)) - Number(verifiers.has(a)));
  const words = checksFirst.map(e => terms(e.text));
  const counts = new Map();
  for (const set of words) {
    for (const word of set) counts.set(word, (counts.get(word) || 0) + 1);
  }
  const picked = new Set();
  const anchors = [];
  // Preserve every failed observation, including a piped verifier whose
  // exit status is not proof, even when it has no lexical overlap.
  for (const e of checksFirst) if (!e.ok) picked.add(e);
  for (const target of targets) {
    const wanted = terms(target);
    let best, highest = 0;
    for (const [i, set] of words.entries()) {
      let score = 0;
      for (const word of wanted) if (set.has(word)) score += 1 / counts.get(word);
      if (score > highest) {
        best = checksFirst[i];
        highest = score;
      }
    }
    if (best && !picked.has(best)) {
      picked.add(best);
      anchors.push(best);
    }
  }
  for (const e of checksFirst) if (!e.ok) picked.add(e);
  for (const e of checksFirst) picked.add(e);
  return { anchors, order: [...picked] };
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

export function recordEvidence(task, entry, command = "") {
  const check = command && digest(command);
  // A failed or empty rerun supersedes the old success too.
  if (check) task.evidence = task.evidence.filter(e => verifiers.get(e) !== check);
  if (!entry) return;
  if (check) verifiers.set(entry, check);
  task.evidence = task.evidence.filter(e =>
    e.tool !== entry.tool || e.text !== entry.text || e.ok !== entry.ok || verifiers.get(e) !== (check || undefined));
  task.evidence.push(entry);
  // Compact in batches for long sessions. Preserve obligation matches and
  // verification results ahead of unrelated reads, even at the memory cap.
  if (task.evidence.length > 256) {
    const keep = new Set(ranked(task.evidence, task.requirements).order.slice(0, 192));
    task.evidence = task.evidence.filter(e => keep.has(e));
  }
}

export function selectEvidence(task, items = [], kind = "acceptance") {
  const targets = items.length ? items : task.requirements;
  if (task.evidence.length <= 12) return task.evidence;
  const { anchors, order } = ranked(task.evidence, targets.length ? targets : [task.goal]);
  const failed = order.filter((entry) => !entry.ok);
  const limit = ["acceptance", "review", "fact_check"].includes(kind)
    ? Math.min(24, Math.max(12, targets.length + Math.min(failed.length, 12))) : 12;
  // Reserve one bounded excerpt for every obligation before optional records,
  // so 24 wide observations cannot consume the budget in input order.
  const slots = Math.max(1, Math.min(limit, targets.length || 1));
  const reserve = Math.min(2000, Math.max(320, Math.floor(24_000 / slots)));
  let bytes = 24_000;
  const selected = new Map();
  const add = (entry, cap) => {
    if (selected.has(entry) || bytes <= 0) return;
    const text = clipExcerpt(entry.text, Math.min(2000, cap, bytes));
    if (!text) return;
    selected.set(entry, text);
    bytes -= Buffer.byteLength(text);
  };
  // A passing anchor must not evict the only failed check. Failed checks
  // come first; if there are many, each still gets a bounded head+tail.
  const failedCap = Math.min(2000, Math.max(320, Math.floor(24_000 / Math.max(1, failed.length))));
  for (const entry of failed.slice(0, limit)) add(entry, failedCap);
  for (const entry of anchors.slice(0, limit)) add(entry, reserve);
  for (const entry of order) {
    if (selected.size >= limit) break;
    add(entry, 2000);
  }
  return task.evidence.filter(e => selected.has(e)).map(e => {
    const text = selected.get(e);
    return text === e.text ? e : { ...e, text };
  });
}

const MAX_CHECKPOINT = 192 * 1024;
function location(headers, create = false) {
  const dir = process.env.DSH_JEV_DIAGNOSTIC_DIR;
  const session = headers?.["x-jev-session"], agent = headers?.["x-jev-agent"];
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
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter } = task;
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
  return { goal, partial, requirements, plan, workerPlan, revision, seq, sourceRevision,
    phase, classification, planStatus, course, finished, progress, turn, pendingWriter,
    pendingWriters, historicalCount, outcome };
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
    (task.pendingWriter == null || typeof task.pendingWriter === "boolean") &&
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
      return { ...snapshot({ ...state, historicalOutcome: null, evidence: [] }), evidence: [], trace: [] };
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
