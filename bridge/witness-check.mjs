// Structured check execution for DSH's injected sandbox, subprocess,
// working-directory and shell services. This module is deliberately free of
// child_process imports: checks only run through the services supplied in ctx.
import { randomBytes } from "node:crypto";
import {
  accessSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync,
  readSync, readdirSync, realpathSync, rmdirSync, statSync, unlinkSync, writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, normalize, relative, resolve, sep } from "node:path";
import { performance } from "node:perf_hooks";

export const DEFAULT_TIMEOUT_MS = 120_000;
export const MAX_TIMEOUT_MS = 600_000;
export const DEFAULT_GRACE_MS = 3_000;
export const DEFAULT_TAIL_BYTES = 8192;
export const MAX_TAIL_BYTES = 16384;
export const DEFAULT_MAX_LOG_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_RUN_BYTES = 128 * 1024 * 1024;
export const DEFAULT_MAX_TOTAL_RUNS = 20;
export const DEFAULT_MAX_CHECKS_PER_RUN = 200;
export const CHECK_STATUSES = [
  "passed",
  "failed",
  "signaled",
  "timeout",
  "cancelled",
  "spawn_error",
  "denied",
  "infrastructure_error",
  "zero_tests",
];

const STDOUT = "stdout";
const STDERR = "stderr";
const STDERR_MARKER = Buffer.from("[stderr] ", "utf8");
const LOG_STATUSES = ["complete", "incomplete", "truncated", "write_error", "unavailable", "evicted"];

function canonicalPathOr(pathValue, fallback = null) {
  if (typeof pathValue !== "string" || pathValue.length === 0 || pathValue.includes("\0")) {
    return fallback;
  }
  try {
    return realpathSync(pathValue);
  } catch {
    return fallback;
  }
}

function toBuffer(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string") return Buffer.from(value, "utf8");
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  if (ArrayBuffer.isView(value)) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value == null) return Buffer.alloc(0);
  return Buffer.from(value);
}

const isContinuation = byte => (byte & 0xc0) === 0x80;

function utf8SequenceLength(byte) {
  if (byte < 0x80) return 1;
  if (byte >= 0xc2 && byte <= 0xdf) return 2;
  if (byte >= 0xe0 && byte <= 0xef) return 3;
  if (byte >= 0xf0 && byte <= 0xf4) return 4;
  return 1;
}

function integerOr(value, fallback) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.trunc(value);
  }
  return fallback;
}

function clamp(value, low, high) {
  return Math.max(low, Math.min(high, value));
}

// Slice a byte buffer while keeping UTF-8 sequences at a cut boundary whole.
// `trimHead` means the head boundary is a real cut (not the start of input),
// and likewise `trimTail` means the tail boundary cut through the input.
function alignedUtf8Slice(buffer, start, end, trimHead, trimTail) {
  const len = buffer.length;
  let s = clamp(integerOr(start, 0), 0, len);
  let e = clamp(integerOr(end, len), 0, len);
  if (e < s) return { startByte: s, endByte: s, text: "" };
  if (trimHead) {
    while (s < e && isContinuation(buffer[s])) s += 1;
    if (s < e && s < len) {
      const need = utf8SequenceLength(buffer[s]);
      if (need > 1) {
        const available = Math.min(need - 1, len - s - 1);
        let validPrefix = true;
        for (let i = 1; i <= available; i += 1) {
          if (!isContinuation(buffer[s + i])) {
            validPrefix = false;
            break;
          }
        }
        if (s + need > len && validPrefix) {
          // A genuinely truncated trailing lead sequence at the head cut:
          // drop it rather than emitting a dangling partial character.
          s += 1 + available;
        }
      }
    }
  }
  if (trimTail && e < len) {
    while (e > 0 && isContinuation(buffer[e])) e -= 1;
  }
  if (e < s) e = s;
  return { startByte: s, endByte: e, text: buffer.toString("utf8", s, e) };
}

export function safeUtf8Tail(buffer, maxBytes = DEFAULT_TAIL_BYTES) {
  const buf = toBuffer(buffer);
  const len = buf.length;
  const max = Number.isFinite(maxBytes) ? Math.max(0, Math.trunc(maxBytes)) : len;
  if (max >= len) {
    return { text: buf.toString("utf8"), truncated: false };
  }
  if (max <= 0) return { text: "", truncated: len > 0 };
  const start = len - max;
  const aligned = alignedUtf8Slice(buf, start, len, true, false);
  return { text: aligned.text, truncated: true };
}

export function safeUtf8Slice(buffer, start = 0, end) {
  const buf = toBuffer(buffer);
  const len = buf.length;
  const s = clamp(integerOr(start, 0), 0, len);
  const e = end === undefined ? len : clamp(integerOr(end, len), 0, len);
  if (e < s) return { text: "", startByte: s, endByte: s };
  const aligned = alignedUtf8Slice(buf, s, e, s > 0, e < len);
  return {
    text: aligned.text,
    startByte: aligned.startByte,
    endByte: aligned.endByte,
  };
}

export function createBoundedTailBuffer(maxBytes = DEFAULT_TAIL_BYTES) {
  const cap = Number.isFinite(maxBytes) ? Math.max(0, Math.trunc(maxBytes)) : DEFAULT_TAIL_BYTES;
  const storage = cap > 0 ? Buffer.allocUnsafe(cap) : Buffer.alloc(0);
  let head = 0;
  let length = 0;
  let total = 0;

  function readRaw() {
    if (length <= 0) return Buffer.alloc(0);
    const out = Buffer.allocUnsafe(length);
    const first = Math.min(length, cap - head);
    storage.copy(out, 0, head, head + first);
    if (first < length) storage.copy(out, first, 0, length - first);
    return out;
  }

  return {
    push(chunk) {
      const bytes = toBuffer(chunk);
      if (bytes.length === 0) return;
      total += bytes.length;
      if (cap === 0) return;
      if (bytes.length >= cap) {
        bytes.copy(storage, 0, bytes.length - cap, bytes.length);
        head = 0;
        length = cap;
        return;
      }
      if (length + bytes.length > cap) {
        const drop = length + bytes.length - cap;
        head = (head + drop) % cap;
        length -= drop;
      }
      const pos = (head + length) % cap;
      const first = Math.min(bytes.length, cap - pos);
      bytes.copy(storage, pos, 0, first);
      if (first < bytes.length) bytes.copy(storage, 0, first, bytes.length);
      length += bytes.length;
    },
    totalBytes() {
      return total;
    },
    readRaw,
    read() {
      const raw = readRaw();
      const aligned = alignedUtf8Slice(raw, 0, raw.length, total > cap, false);
      return {
        text: aligned.text,
        truncated: total > cap,
        bytes: raw.length,
      };
    },
  };
}

export function createBoundedStderrCapture(headBytes = 8192, tailBytes = 16384) {
  const headCap = Number.isFinite(headBytes) ? Math.max(0, Math.trunc(headBytes)) : 8192;
  const tailCap = Number.isFinite(tailBytes) ? Math.max(0, Math.trunc(tailBytes)) : 16384;
  const head = headCap > 0 ? Buffer.allocUnsafe(headCap) : Buffer.alloc(0);
  let headLen = 0;
  let total = 0;
  const tail = createBoundedTailBuffer(tailCap);

  return {
    push(chunk) {
      const bytes = toBuffer(chunk);
      if (bytes.length === 0) return;
      total += bytes.length;
      if (headLen < headCap) {
        const take = Math.min(headCap - headLen, bytes.length);
        bytes.copy(head, headLen, 0, take);
        headLen += take;
      }
      tail.push(bytes);
    },
    totalBytes() {
      return total;
    },
    text() {
      const headRaw = head.subarray(0, headLen);
      const tailRaw = tail.readRaw();
      if (total <= headCap) return headRaw.toString("utf8");
      if (total <= tailCap) return tailRaw.toString("utf8");
      const tailStart = total - tailRaw.length;
      if (headLen >= tailStart) {
        const skip = headLen - tailStart;
        if (skip >= tailRaw.length) return headRaw.toString("utf8");
        return Buffer.concat([headRaw, tailRaw.subarray(skip)]).toString("utf8");
      }
      // Head and tail are separate slices of the output. Keep their UTF-8
      // boundaries intact and insert a newline so a tail line signature such
      // as `bwrap: execvp ...` is never glued to the end of the head slice.
      const headText = utf8PrefixText(headRaw);
      const tailAligned = alignedUtf8Slice(tailRaw, 0, tailRaw.length, true, false);
      return `${headText}\n${tailAligned.text}`;
    },
  };
}

export function validatePrivateDir(dir, { create = false } = {}) {
  if (typeof dir !== "string" || dir.length === 0) {
    throw new Error("private directory path must be a non-empty string");
  }
  if (dir.includes("\0")) {
    throw new Error("private directory path contains a NUL byte");
  }
  if (!isAbsolute(dir)) {
    throw new Error("private directory path must be absolute");
  }
  const rawParts = dir.split(/[\\/]+/).filter(Boolean);
  if (rawParts.includes("..")) {
    throw new Error("private directory path must not contain parent segments");
  }
  const resolved = normalize(dir);
  const parts = resolved.split(sep).filter(Boolean);
  if (parts.length === 0) {
    throw new Error("refusing to use the filesystem root as a private directory");
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  let current = sep;
  for (let i = 0; i < parts.length; i += 1) {
    current = join(current, parts[i]);
    const isLeaf = i === parts.length - 1;
    let st;
    try {
      st = lstatSync(current);
    } catch (error) {
      if (error?.code === "ENOENT" && create) {
        try {
          mkdirSync(current, { mode: 0o700 });
        } catch (mkdirError) {
          if (mkdirError?.code !== "EEXIST") {
            throw new Error(`cannot create private directory: ${mkdirError?.code || mkdirError?.message}`);
          }
        }
        try {
          st = lstatSync(current);
        } catch (secondError) {
          throw new Error(`private directory unavailable: ${secondError?.code || secondError?.message}`);
        }
      } else {
        throw new Error(`private directory unavailable: ${error?.code || error?.message}`);
      }
    }
    if (st.isSymbolicLink()) {
      throw new Error("private directory path contains a symlink");
    }
    if (!st.isDirectory()) {
      throw new Error("private directory path is not a directory");
    }
    if (isLeaf) {
      if (uid !== null && st.uid !== uid) {
        throw new Error("private directory is not owned by the current user");
      }
      if ((st.mode & 0o077) !== 0) {
        throw new Error("private directory permissions are not private");
      }
    }
  }
  return resolved;
}

export function resolveCheckLogRoot(env = process.env) {
  const explicit = env && typeof env === "object" ? env.DSH_WITNESS_CHECK_LOG_DIR : undefined;
  if (typeof explicit === "string" && explicit.length > 0) {
    try {
      return { root: validatePrivateDir(explicit, { create: true }), error: null };
    } catch (error) {
      return { root: null, error: String(error?.message || error) };
    }
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  try {
    const root = validatePrivateDir(`/var/tmp/witness-checks-${uid}`, { create: true });
    return { root, error: null };
  } catch (primaryError) {
    try {
      const root = validatePrivateDir(join(tmpdir(), `witness-checks-${uid}`), { create: true });
      return { root, error: null };
    } catch (fallbackError) {
      return { root: null, error: String(fallbackError?.message || fallbackError) };
    }
  }
}

function createRunTracker() {
  let used = 0;
  return {
    remainingBytes(maxRunBytes) {
      const max = Number.isFinite(maxRunBytes) ? Math.max(0, Math.trunc(maxRunBytes)) : DEFAULT_MAX_RUN_BYTES;
      return Math.max(0, max - used);
    },
    addBytes(count) {
      if (typeof count === "number" && Number.isFinite(count) && count > 0) {
        used += Math.trunc(count);
      }
    },
    consume(count) {
      this.addBytes(count);
    },
    recordBytes(count) {
      this.addBytes(count);
    },
    usedBytes() {
      return used;
    },
  };
}

function errorCode(error, fallback) {
  if (error && typeof error === "object") {
    if (typeof error.code === "string" && error.code) return error.code;
    if (typeof error.errno === "string" && error.errno) return error.errno;
  }
  return fallback;
}

function normalizeLogLimit(value, fallback) {
  if (typeof value === "number" && Number.isFinite(value)) {
    return Math.max(0, Math.trunc(value));
  }
  return fallback;
}

const SECRET_ENV_NAMES = new Set([
  "OPENCODE_GO_API_KEY",
  "OPENROUTER_API_KEY",
  "OPENCODE_API_KEY",
  "ANTHROPIC_API_KEY",
  "OPENAI_API_KEY",
  "DEEPSEEK_API_KEY",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
]);
const SECRET_ENV_MARKERS = [
  "API_KEY",
  "APIKEY",
  "SECRET",
  "TOKEN",
  "PASSWORD",
];
const SECRET_ENV_SUFFIXES = [
  "_CREDENTIALS",
  "_CREDENTIAL",
  "_PRIVATE_KEY",
];

function isSecretEnvName(name) {
  const upper = String(name || "").toUpperCase();
  if (upper.startsWith("DSH_WITNESS_")) return true;
  if (SECRET_ENV_NAMES.has(upper)) return true;
  if (SECRET_ENV_MARKERS.some(marker => upper.includes(marker))) return true;
  return SECRET_ENV_SUFFIXES.some(suffix => upper.endsWith(suffix));
}

export function createCheckLogWriter({ runDir, checkId, limits, runTracker } = {}) {
  const maxLogBytes = normalizeLogLimit(
    limits?.maxLogBytes ?? limits?.max_log_bytes,
    DEFAULT_MAX_LOG_BYTES,
  );
  const maxRunBytes = normalizeLogLimit(
    limits?.maxRunBytes ?? limits?.max_run_bytes,
    DEFAULT_MAX_RUN_BYTES,
  );
  const state = {
    fd: -1,
    closed: false,
    log_path: null,
    log_bytes: 0,
    log_truncated: false,
    log_complete: false,
    log_status: "unavailable",
    log_error: null,
    output_bytes: 0,
    last_stream: null,
    at_line_start: true,
    run_fallback_used: 0,
  };
  const trackerHasConsume = Boolean(
    runTracker &&
    (typeof runTracker.addBytes === "function" ||
      typeof runTracker.consume === "function" ||
      typeof runTracker.recordBytes === "function" ||
      typeof runTracker.add === "function"),
  );

  function closeFd() {
    if (state.fd < 0) return null;
    const fd = state.fd;
    state.fd = -1;
    try {
      closeSync(fd);
      return null;
    } catch (error) {
      return errorCode(error, "EIO");
    }
  }

  function currentRunRemaining() {
    let remaining = maxRunBytes;
    if (runTracker && typeof runTracker.remainingBytes === "function") {
      try {
        const value = Number(runTracker.remainingBytes(maxRunBytes));
        if (Number.isFinite(value)) remaining = Math.max(0, Math.trunc(value));
      } catch {
        remaining = 0;
      }
    }
    if (!trackerHasConsume) {
      remaining = Math.max(0, remaining - state.run_fallback_used);
    }
    return remaining;
  }

  function noteRunWritten(count) {
    if (!Number.isFinite(count) || count <= 0) return;
    if (trackerHasConsume) {
      try {
        if (typeof runTracker.addBytes === "function") runTracker.addBytes(count);
        else if (typeof runTracker.consume === "function") runTracker.consume(count);
        else if (typeof runTracker.recordBytes === "function") runTracker.recordBytes(count);
        else if (typeof runTracker.add === "function") runTracker.add(count);
      } catch {
        // Run accounting is best effort; the per-check cap still applies.
      }
      return;
    }
    state.run_fallback_used += Math.trunc(count);
  }

  function failWrite(error) {
    state.log_error = errorCode(error, "write_error");
    state.log_status = "write_error";
    state.log_complete = false;
    state.log_truncated = true;
    const closeError = closeFd();
    if (closeError && !state.log_error) state.log_error = closeError;
  }

  function writePayload(payload) {
    let offset = 0;
    while (offset < payload.length) {
      const logRemaining = maxLogBytes - state.log_bytes;
      const runRemaining = currentRunRemaining();
      const allowed = Math.min(payload.length - offset, logRemaining, runRemaining);
      if (allowed <= 0) {
        state.log_truncated = true;
        state.log_complete = false;
        state.log_status = "truncated";
        return;
      }
      let written;
      try {
        written = writeSync(state.fd, payload, offset, allowed);
      } catch (error) {
        failWrite(error);
        return;
      }
      if (!Number.isFinite(written) || written <= 0) {
        failWrite({ code: "EIO" });
        return;
      }
      if (written > allowed) written = allowed;
      state.log_bytes += written;
      noteRunWritten(written);
      offset += written;
    }
  }

  // Open the private log file. All failures degrade to an unavailable log
  // rather than throwing.
  try {
    if (typeof runDir !== "string" || !isAbsolute(runDir) || runDir.includes("\0")) {
      const error = new Error("invalid log directory");
      error.code = "EINVAL";
      throw error;
    }
    if (
      typeof checkId !== "string" ||
      !/^[A-Za-z0-9._-]+$/.test(checkId) ||
      checkId === "." ||
      checkId === ".."
    ) {
      const error = new Error("invalid check id");
      error.code = "EINVAL";
      throw error;
    }
    const dirStat = lstatSync(runDir);
    if (dirStat.isSymbolicLink()) {
      const error = new Error("log directory is a symlink");
      error.code = "ELOOP";
      throw error;
    }
    if (!dirStat.isDirectory()) {
      const error = new Error("log directory is not a directory");
      error.code = "ENOTDIR";
      throw error;
    }
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    if (uid !== null && dirStat.uid !== uid) {
      const error = new Error("log directory is not owned by the current user");
      error.code = "EPERM";
      throw error;
    }
    if ((dirStat.mode & 0o077) !== 0) {
      const error = new Error("log directory permissions are not private");
      error.code = "EPERM";
      throw error;
    }
    const logPath = join(runDir, `${checkId}.log`);
    const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL |
      (constants.O_NOFOLLOW || 0);
    const fd = openSync(logPath, flags, 0o600);
    try {
      const fdStat = fstatSync(fd);
      if (
        !fdStat.isFile() ||
        (uid !== null && fdStat.uid !== uid) ||
        (fdStat.mode & 0o077) !== 0 ||
        fdStat.nlink !== 1
      ) {
        const error = new Error("log file failed private-file validation");
        error.code = "EPERM";
        throw error;
      }
    } catch (error) {
      try {
        closeSync(fd);
      } catch {
        // Best-effort close of a rejected log descriptor.
      }
      try {
        unlinkSync(logPath);
      } catch {
        // The rejected file may already be gone.
      }
      throw error;
    }
    state.fd = fd;
    state.log_path = logPath;
    state.log_status = "complete";
    state.log_complete = false;
    state.log_truncated = false;
    state.log_error = null;
  } catch (error) {
    state.fd = -1;
    state.log_path = null;
    state.log_status = "unavailable";
    state.log_complete = false;
    state.log_truncated = false;
    state.log_error = errorCode(error, "open_error");
  }

  function write(streamLabel, chunk) {
    try {
      if (state.closed) return;
      const bytes = toBuffer(chunk);
      if (bytes.length === 0) return;
      state.output_bytes += bytes.length;
      if (
        state.fd < 0 ||
        state.log_status === "unavailable" ||
        state.log_status === "write_error" ||
        state.log_status === "truncated" ||
        state.log_truncated
      ) {
        return;
      }
      const label = streamLabel === STDERR ? STDERR : STDOUT;
      const needsMarker = label === STDERR &&
        (state.last_stream !== STDERR || state.at_line_start);
      const payload = needsMarker ? Buffer.concat([STDERR_MARKER, bytes]) : bytes;
      state.last_stream = label;
      state.at_line_start = bytes[bytes.length - 1] === 0x0a;
      writePayload(payload);
    } catch {
      // Logging must never alter or abort a check.
    }
  }

  function close({ incomplete = false } = {}) {
    try {
      if (state.closed) return;
      state.closed = true;
      if (state.fd >= 0) {
        const closeError = closeFd();
        if (closeError) {
          state.log_error = closeError;
          state.log_status = "write_error";
          state.log_complete = false;
          state.log_truncated = true;
          return;
        }
      }
      if (incomplete && (state.log_status === "complete" || state.log_status === "truncated")) {
        state.log_status = "incomplete";
        state.log_complete = false;
        state.log_truncated = true;
      } else if (state.log_status === "complete") {
        state.log_complete = true;
      } else if (state.log_status === "truncated") {
        state.log_complete = false;
        state.log_truncated = true;
      } else {
        state.log_complete = false;
      }
    } catch {
      // Closing must never throw.
    }
  }

  return {
    write,
    close,
    get log_path() { return state.log_path; },
    get log_bytes() { return state.log_bytes; },
    get log_truncated() { return state.log_truncated; },
    get log_complete() { return state.log_complete; },
    get log_status() { return state.log_status; },
    get log_error() { return state.log_error; },
    get output_bytes() { return state.output_bytes; },
    snapshot() {
      return {
        log_path: state.log_path,
        log_bytes: state.log_bytes,
        log_truncated: state.log_truncated,
        log_complete: state.log_complete,
        log_status: state.log_status,
        log_error: state.log_error,
        output_bytes: state.output_bytes,
      };
    },
  };
}

function strictlyInside(dir, file) {
  if (
    typeof dir !== "string" ||
    typeof file !== "string" ||
    !isAbsolute(dir) ||
    !isAbsolute(file) ||
    dir.includes("\0") ||
    file.includes("\0")
  ) {
    return false;
  }
  const rel = relative(dir, file);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

function readExact(fd, position, length) {
  const out = Buffer.allocUnsafe(length);
  let filled = 0;
  while (filled < length) {
    const count = readSync(fd, out, filled, length - filled, position + filled);
    if (!Number.isFinite(count) || count <= 0) break;
    filled += count;
  }
  return filled === length ? out : out.subarray(0, filled);
}

function utf8PrefixText(buffer) {
  let end = buffer.length;
  if (end === 0) return "";
  let i = end - 1;
  let continuation = 0;
  while (i >= 0 && continuation < 3 && isContinuation(buffer[i])) {
    i -= 1;
    continuation += 1;
  }
  if (i >= 0) {
    const need = utf8SequenceLength(buffer[i]);
    if (need > 1 && end - i < need) end = i;
  }
  return buffer.toString("utf8", 0, end);
}

function emptyReadResult(record, status, totalLogBytes = 0) {
  return {
    check_id: typeof record?.check_id === "string" ? record.check_id : String(record?.check_id ?? ""),
    content: "",
    offset_bytes: 0,
    next_offset_bytes: 0,
    total_log_bytes: totalLogBytes,
    eof: true,
    log_complete: false,
    log_status: status,
    truncated: false,
  };
}

function searchLog(fd, total, startOffset, maxBytes, searchText) {
  const searchBuf = Buffer.from(searchText, "utf8");
  const searchLen = searchBuf.length;
  const start = Math.min(Math.max(0, Math.trunc(startOffset)), total);
  const chunkSize = 64 * 1024;
  let position = start;
  let lineStart = start;
  let lineMatched = false;
  let lineCarry = Buffer.alloc(0);
  const linePrefix = Buffer.allocUnsafe(maxBytes);
  let linePrefixLen = 0;
  let lineActualLength = 0;
  let contentBytes = 0;
  const parts = [];
  let stopped = false;
  let clipped = false;
  let nextOffset = start;

  function feedSegment(segment) {
    if (segment.length === 0) return;
    lineActualLength += segment.length;
    if (linePrefixLen < maxBytes) {
      const take = Math.min(maxBytes - linePrefixLen, segment.length);
      segment.copy(linePrefix, linePrefixLen, 0, take);
      linePrefixLen += take;
    }
    if (lineMatched) return;
    if (searchLen === 0) return;
    const combined = lineCarry.length > 0
      ? Buffer.concat([lineCarry, segment])
      : segment;
    if (combined.indexOf(searchBuf) !== -1) {
      lineMatched = true;
      lineCarry = Buffer.alloc(0);
      return;
    }
    if (searchLen > 1) {
      const keep = Math.min(searchLen - 1, combined.length);
      lineCarry = Buffer.from(combined.subarray(combined.length - keep));
    } else {
      lineCarry = Buffer.alloc(0);
    }
  }

  function resetLine(nextLineStart) {
    lineStart = nextLineStart;
    lineMatched = false;
    lineCarry = Buffer.alloc(0);
    linePrefixLen = 0;
    lineActualLength = 0;
  }

  function finishLine(lineEndOffset) {
    if (!lineMatched) return;
    let prefix = linePrefix.subarray(0, linePrefixLen);
    if (lineActualLength > linePrefixLen) {
      clipped = true;
    }
    if (prefix.length > 0 && prefix[prefix.length - 1] === 0x0d) {
      prefix = prefix.subarray(0, prefix.length - 1);
    }
    const text = lineActualLength > linePrefixLen
      ? utf8PrefixText(prefix)
      : prefix.toString("utf8");
    const rendered = `${lineStart}: ${text}\n`;
    const remaining = maxBytes - contentBytes;
    if (remaining <= 0) {
      stopped = true;
      clipped = true;
      nextOffset = lineEndOffset;
      return;
    }
    const renderedBytes = Buffer.from(rendered, "utf8");
    if (renderedBytes.length <= remaining) {
      parts.push(rendered);
      contentBytes += renderedBytes.length;
    } else {
      const piece = safeUtf8Slice(renderedBytes, 0, remaining).text;
      if (piece.length > 0) {
        parts.push(piece);
        contentBytes += Buffer.byteLength(piece, "utf8");
      }
      clipped = true;
      stopped = true;
      nextOffset = lineEndOffset;
      return;
    }
    if (contentBytes >= maxBytes) {
      stopped = true;
      nextOffset = lineEndOffset;
    }
  }

  while (position < total && !stopped) {
    const want = Math.min(chunkSize, total - position);
    const chunk = readExact(fd, position, want);
    if (chunk.length === 0) break;
    let index = 0;
    while (index < chunk.length && !stopped) {
      const newline = chunk.indexOf(0x0a, index);
      const segmentEnd = newline === -1 ? chunk.length : newline;
      if (segmentEnd > index) {
        feedSegment(chunk.subarray(index, segmentEnd));
      }
      if (newline === -1) {
        index = chunk.length;
      } else {
        const absoluteNewline = position + newline;
        const after = absoluteNewline + 1;
        finishLine(after);
        if (stopped) {
          nextOffset = after;
          break;
        }
        resetLine(after);
        index = newline + 1;
      }
    }
    position += chunk.length;
    if (stopped) break;
    if (contentBytes >= maxBytes && position < total) {
      stopped = true;
      clipped = true;
      nextOffset = position;
      break;
    }
  }
  if (!stopped) {
    if (lineActualLength > 0) {
      finishLine(position);
    }
    if (!stopped) nextOffset = total;
  }
  const eof = nextOffset >= total;
  return {
    content: parts.join(""),
    offset_bytes: start,
    next_offset_bytes: nextOffset,
    total_log_bytes: total,
    eof,
    log_complete: false,
    log_status: "unavailable",
    truncated: clipped || !eof,
  };
}

export function readCheckLogSlice({
  record,
  offset_bytes = 0,
  max_bytes = DEFAULT_TAIL_BYTES,
  from_end = false,
  search = "",
} = {}) {
  if (!record || typeof record !== "object") {
    return emptyReadResult(null, "unavailable");
  }
  if (record.log_status === "evicted") {
    return emptyReadResult(record, "evicted");
  }
  if (!record.log_path) {
    return emptyReadResult(
      record,
      record.log_status === "write_error" ? "write_error" : "unavailable",
    );
  }
  if (!strictlyInside(record.run_dir, record.log_path)) {
    const error = new Error("check log path is outside its run directory");
    error.code = "UNSAFE_LOG_PATH";
    throw error;
  }
  // The run directory is validated again at read time so a later permission
  // change or symlink replacement cannot expose another directory's log.
  try {
    validatePrivateDir(record.run_dir, { create: false });
  } catch (error) {
    const message = String(error?.message || error);
    if (message.includes("ENOENT")) {
      return emptyReadResult(record, "evicted");
    }
    const wrapped = new Error(`check run directory failed private validation: ${message}`);
    wrapped.code = "UNSAFE_RUN_DIR";
    throw wrapped;
  }
  const max = clamp(
    typeof max_bytes === "number" && Number.isFinite(max_bytes)
      ? Math.trunc(max_bytes)
      : DEFAULT_TAIL_BYTES,
    7,
    MAX_TAIL_BYTES,
  );
  const requestedOffset = Math.max(
    0,
    typeof offset_bytes === "number" && Number.isFinite(offset_bytes)
      ? Math.trunc(offset_bytes)
      : 0,
  );
  let searchText = "";
  if (typeof search === "string" && search.length > 0) {
    const searchBytes = Buffer.from(search, "utf8");
    searchText = searchBytes.length > 256
      ? safeUtf8Slice(searchBytes, 0, 256).text
      : search;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  const flags = constants.O_RDONLY |
    (constants.O_NOFOLLOW || 0) |
    (constants.O_NONBLOCK || 0);
  let fd = -1;
  try {
    fd = openSync(record.log_path, flags);
    const st = fstatSync(fd);
    if (
      !st.isFile() ||
      (uid !== null && st.uid !== uid) ||
      (st.mode & 0o077) !== 0 ||
      st.nlink !== 1
    ) {
      const error = new Error("check log file failed private-file validation");
      error.code = "UNSAFE_LOG_FILE";
      throw error;
    }
    const total = st.size;
    const base = {
      check_id: typeof record.check_id === "string" ? record.check_id : String(record.check_id ?? ""),
      content: "",
      offset_bytes: 0,
      next_offset_bytes: total,
      total_log_bytes: total,
      eof: true,
      log_complete: record.log_complete === true,
      log_status: typeof record.log_status === "string" ? record.log_status : "unavailable",
      truncated: false,
    };
    if (searchText.length > 0) {
      const found = searchLog(fd, total, requestedOffset, max, searchText);
      return {
        ...base,
        content: found.content,
        offset_bytes: found.offset_bytes,
        next_offset_bytes: found.next_offset_bytes,
        total_log_bytes: found.total_log_bytes,
        eof: found.eof,
        truncated: found.truncated,
      };
    }
    if (from_end) {
      const start = Math.max(0, total - max);
      const raw = start < total ? readExact(fd, start, total - start) : Buffer.alloc(0);
      const aligned = alignedUtf8Slice(raw, 0, raw.length, start > 0, false);
      const startByte = start + aligned.startByte;
      return {
        ...base,
        content: aligned.text,
        offset_bytes: startByte,
        next_offset_bytes: total,
        eof: true,
        truncated: startByte > 0,
      };
    }
    if (requestedOffset >= total) {
      return {
        ...base,
        content: "",
        offset_bytes: total,
        next_offset_bytes: total,
        eof: true,
        truncated: false,
      };
    }
    const readLength = Math.min(total - requestedOffset, max + 4);
    const raw = readExact(fd, requestedOffset, readLength);
    const localEnd = Math.min(max, raw.length);
    const globalEnd = requestedOffset + localEnd;
    const aligned = alignedUtf8Slice(
      raw,
      0,
      localEnd,
      requestedOffset > 0,
      globalEnd < total,
    );
    const startByte = requestedOffset + aligned.startByte;
    let endByte = requestedOffset + aligned.endByte;
    if (endByte <= startByte && startByte < total) {
      // Never stall a forward reader at the same offset with eof=false, and
      // never skip the rest of the log: advance past one UTF-8 sequence.
      const localIndex = aligned.startByte;
      const lead = localIndex >= 0 && localIndex < raw.length
        ? raw[localIndex]
        : null;
      const sequenceBytes = lead === null ? 1 : Math.max(1, utf8SequenceLength(lead));
      endByte = Math.min(total, startByte + Math.min(4, sequenceBytes));
    }
    return {
      ...base,
      content: aligned.text,
      offset_bytes: startByte,
      next_offset_bytes: endByte,
      eof: endByte >= total,
      truncated: endByte < total,
    };
  } catch (error) {
    if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
      return emptyReadResult(
        record,
        record.log_status === "unavailable" ? "unavailable" : "evicted",
      );
    }
    if (error?.code === "ELOOP") {
      const wrapped = new Error("check log path is a symlink");
      wrapped.code = "UNSAFE_LOG_PATH";
      throw wrapped;
    }
    throw error;
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // Reading is already finished; closing failures do not change output.
      }
    }
  }
}

function toMatcher(pattern) {
  if (typeof pattern === "function") {
    return line => {
      try {
        return Boolean(pattern(line));
      } catch {
        return false;
      }
    };
  }
  if (pattern instanceof RegExp) {
    let regex;
    try {
      const flags = pattern.flags.includes("i") ? pattern.flags : `${pattern.flags}i`;
      regex = new RegExp(pattern.source, flags);
    } catch {
      regex = pattern;
    }
    return line => regex.test(line);
  }
  if (typeof pattern === "string") {
    if (pattern.length === 0) return () => false;
    const literal = pattern.toLowerCase();
    let regex = null;
    try {
      regex = new RegExp(pattern, "i");
    } catch {
      regex = null;
    }
    return line => {
      if (line.toLowerCase().includes(literal)) return true;
      if (regex) {
        try {
          return regex.test(line);
        } catch {
          return false;
        }
      }
      return false;
    };
  }
  return () => false;
}

function addPatterns(target, value, depth = 0) {
  if (value === undefined || value === null || depth > 6) return;
  if (typeof value === "string" || value instanceof RegExp || typeof value === "function") {
    target.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) addPatterns(target, item, depth + 1);
    return;
  }
  if (typeof value === "object") {
    let found = false;
    for (const key of [
      "pattern",
      "patterns",
      "signature",
      "signatures",
      "regex",
      "match",
      "fatalSignatures",
      "denialSignatures",
    ]) {
      if (value[key] !== undefined) {
        addPatterns(target, value[key], depth + 1);
        found = true;
      }
    }
    if (!found) {
      for (const item of Object.values(value)) addPatterns(target, item, depth + 1);
    }
  }
}

function addAllowedExitCodes(target, value, depth = 0) {
  if (value === undefined || value === null || depth > 4) return;
  if (typeof value === "number" && Number.isFinite(value)) {
    target.add(Math.trunc(value));
    return;
  }
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    target.add(Number.parseInt(value.trim(), 10));
    return;
  }
  if (Array.isArray(value) || value instanceof Set) {
    for (const item of value) addAllowedExitCodes(target, item, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const item of Object.values(value)) addAllowedExitCodes(target, item, depth + 1);
  }
}

function extractRunnerRules(confined) {
  const fatalKeys = [
    "fatalSignatures",
    "fatal_signatures",
    "signatures",
    "patterns",
    "pattern",
    "signature",
    "regex",
    "linePattern",
    "line_pattern",
    "lineRegex",
    "line_regex",
    "match",
    "lineIncludes",
    "contains",
    "stderrSignatures",
    "fatal",
  ];
  const infoKeys = [
    "informationalLines",
    "informational_lines",
    "informational",
    "ignoreLines",
    "excludeLines",
  ];
  const allowedKeys = [
    "allowedExitCodes",
    "allowed_exit_codes",
    "exitCodes",
    "exit_codes",
  ];

  function ruleFromNode(node) {
    if (!node || typeof node !== "object" || Array.isArray(node)) return null;
    const fatal = [];
    const informational = [];
    const allowed = new Set();
    let found = false;
    for (const key of fatalKeys) {
      if (node[key] !== undefined) {
        addPatterns(fatal, node[key]);
        found = true;
      }
    }
    if (!found || fatal.length === 0) return null;
    for (const key of infoKeys) {
      if (node[key] !== undefined) addPatterns(informational, node[key]);
    }
    for (const key of allowedKeys) {
      if (node[key] !== undefined) addAllowedExitCodes(allowed, node[key]);
    }
    return {
      fatal: fatal.map(toMatcher),
      informational: informational.map(toMatcher),
      allowedExitCodes: allowed,
    };
  }

  function collectRules(node, depth = 0) {
    if (node === undefined || node === null || depth > 5) return [];
    if (typeof node === "string" || node instanceof RegExp || typeof node === "function") {
      return [{
        fatal: [toMatcher(node)],
        informational: [],
        allowedExitCodes: new Set(),
      }];
    }
    if (Array.isArray(node)) {
      return node.flatMap(item => collectRules(item, depth + 1));
    }
    if (typeof node === "object") {
      const rule = ruleFromNode(node);
      if (rule) return [rule];
      // Only an explicit container key is traversed; arbitrary keys such as
      // `{ label: "error" }` must never become fatal signatures.
      if (node.rules !== undefined) return collectRules(node.rules, depth + 1);
    }
    return [];
  }

  const rules = [];
  if (confined.runnerFailureRules !== undefined) {
    rules.push(...collectRules(confined.runnerFailureRules));
  }
  if (confined.runner_failure_rules !== undefined) {
    rules.push(...collectRules(confined.runner_failure_rules));
  }
  const topFatal = [];
  const topInformational = [];
  const topAllowed = new Set();
  for (const key of ["fatalSignatures", "fatal_signatures"]) {
    if (confined[key] !== undefined) addPatterns(topFatal, confined[key]);
  }
  for (const key of ["informationalLines", "informational_lines"]) {
    if (confined[key] !== undefined) addPatterns(topInformational, confined[key]);
  }
  for (const key of ["allowedExitCodes", "allowed_exit_codes"]) {
    if (confined[key] !== undefined) addAllowedExitCodes(topAllowed, confined[key]);
  }
  if (topFatal.length > 0) {
    rules.push({
      fatal: topFatal.map(toMatcher),
      informational: topInformational.map(toMatcher),
      allowedExitCodes: topAllowed,
    });
  }
  // Built-in safe rules keep runner failures identifiable even when custom
  // runnerFailureRules omit bwrap signatures. Explicit informational lines
  // from either the top level or custom rules still exempt those lines.
  const builtInInformational = [
    ...topInformational.map(toMatcher),
    ...rules.flatMap(rule => rule.informational || []),
  ];
  rules.push({
    fatal: [toMatcher(/^bwrap:\s+execvp\b/i), toMatcher(/^bwrap:/i)],
    informational: builtInInformational,
    allowedExitCodes: new Set(),
  });
  return rules;
}

function extractDenialMatchers(confined) {
  const patterns = [];
  addPatterns(patterns, confined.denialSignatures);
  addPatterns(patterns, confined.denial_signatures);
  addPatterns(patterns, confined.denialSignature);
  return patterns.map(toMatcher);
}

function runnerFailureOutcome(matchedLine, exitCode) {
  const line = String(matchedLine);
  if (/^bwrap:\s+execvp\b/i.test(line.trim())) {
    return {
      status: "spawn_error",
      exit_code: exitCode,
      signal: null,
      detail: line.trim(),
    };
  }
  return {
    status: "infrastructure_error",
    exit_code: exitCode,
    signal: null,
    detail: line.trim(),
  };
}

export function classifyProcessOutcome({
  firstCause = null,
  exitCode = null,
  signal = null,
  stderrText = "",
  confined = null,
  program = "",
  testOutcome = null,
  invocation = null,
} = {}) {
  const code = typeof exitCode === "number" && Number.isFinite(exitCode)
    ? Math.trunc(exitCode)
    : null;
  const sig = typeof signal === "string" && signal.length > 0 ? signal : null;

  if (firstCause === "timeout") {
    return { status: "timeout", exit_code: null, signal: sig };
  }
  if (firstCause === "cancelled") {
    return { status: "cancelled", exit_code: null, signal: sig };
  }

  const stderr = typeof stderrText === "string" ? stderrText : String(stderrText ?? "");

  if (confined && code !== null && code !== 0) {
    const rules = extractRunnerRules(confined);
    const lines = stderr.split(/\r?\n/);
    for (const rule of rules) {
      const exitAllowed = rule.allowedExitCodes.size === 0 || rule.allowedExitCodes.has(code);
      if (!exitAllowed || rule.fatal.length === 0) continue;
      for (const rawLine of lines) {
        const line = rawLine;
        const trimmed = line.trim();
        if (!trimmed) continue;
        const excluded = rule.informational.some(matcher => matcher(line) || matcher(trimmed));
        if (excluded) continue;
        const matched = rule.fatal.some(matcher => matcher(line) || matcher(trimmed));
        if (matched) return runnerFailureOutcome(trimmed, code);
      }
    }
  }

  if (sig !== null) {
    return { status: "signaled", exit_code: null, signal: sig };
  }

  if (confined && code !== null && code !== 0) {
    const denial = extractDenialMatchers(confined);
    if (denial.length > 0) {
      const lines = stderr.split(/\r?\n/);
      let denied = denial.some(matcher => {
        try {
          return matcher(stderr);
        } catch {
          return false;
        }
      });
      if (!denied) {
        for (const rawLine of lines) {
          const line = rawLine;
          const trimmed = line.trim();
          if (!trimmed) continue;
          if (denial.some(matcher => matcher(line) || matcher(trimmed))) {
            denied = true;
            break;
          }
        }
      }
      if (denied) {
        return {
          status: "denied",
          exit_code: code,
          signal: null,
          authorization: "denied",
          authorization_reason: "sandbox_denied",
        };
      }
    }
  }

  const zeroTests = testOutcome?.zero_tests;
  const testRunner = invocation?.test_runner ?? null;
  if (zeroTests === true || (testRunner != null && code === 0 && zeroTests !== false)) {
    return {
      status: "zero_tests",
      exit_code: code,
      signal: null,
      eligibility_reason: testOutcome?.reason || "zero_tests",
    };
  }

  if (code === 0) {
    return { status: "passed", exit_code: 0, signal: null };
  }
  return { status: "failed", exit_code: code, signal: null };
}

const nullable = schema => ({ oneOf: [schema, { type: "null" }] });

const RUN_CHECK_INPUT_SCHEMA = {
  type: "object",
  properties: {
    program: {
      type: "string",
      description: "Executable name or path to run without a shell.",
    },
    args: {
      type: "array",
      items: { type: "string" },
      description: "Structured argv entries passed to the executable after program.",
    },
    workdir: {
      type: "string",
      description: "Working directory resolved against the session working directory.",
    },
    timeout_ms: {
      type: "integer",
      description: "Timeout in milliseconds, clamped to the configured maximum.",
    },
    tail_bytes: {
      type: "integer",
      description: "Maximum UTF-8 tail bytes returned in output_tail (up to 16384).",
    },
  },
  required: ["program"],
  additionalProperties: false,
};

const RUN_CHECK_OUTPUT_SCHEMA = {
  type: "object",
  properties: {
    check_id: { type: "string", description: "Opaque check identifier for read_check_log." },
    check_seq: { type: "integer", description: "Monotonic sequence number within the scope run." },
    status: { type: "string", enum: CHECK_STATUSES, description: "Classified process outcome." },
    exit_code: nullable({ type: "integer" }),
    signal: nullable({ type: "string" }),
    duration_ms: { type: "integer", description: "Elapsed check duration in milliseconds." },
    output_tail: { type: "string", description: "Bounded UTF-8-safe tail of process output." },
    output_bytes: { type: "integer", description: "Raw process stdout plus stderr byte count." },
    truncated: { type: "boolean", description: "Whether output_tail omits earlier process bytes." },
    log_path: nullable({ type: "string" }),
    log_bytes: { type: "integer", description: "Bytes written to the disk-backed log." },
    log_complete: { type: "boolean" },
    log_truncated: { type: "boolean" },
    log_status: { type: "string", enum: LOG_STATUSES },
    log_error: nullable({ type: "string" }),
    workspace_revision: { type: "integer" },
    start_revision: { type: "integer" },
    end_revision: { type: "integer" },
    verifier_kind: { type: "string" },
    verification_scope: { type: "string" },
    proof_eligible: { type: "boolean" },
    eligibility_reason: nullable({ type: "string" }),
    freshness: { type: "string", enum: ["fresh", "stale"] },
    invalidation_reason: nullable({ type: "string" }),
    zero_tests: nullable({ type: "boolean" }),
    tests_passed: nullable({ type: "integer" }),
    tests_failed: nullable({ type: "integer" }),
    normalized_invocation: {
      description: "Verifier-normalized invocation for the check.",
      oneOf: [
        { type: "string" },
        { type: "array", items: { type: "string" } },
        {
          type: "object",
          properties: {
            program: { type: "string" },
            args: { type: "array", items: { type: "string" } },
          },
          required: ["program", "args"],
          additionalProperties: false,
        },
      ],
    },
    workdir: { type: "string" },
    sandbox_mode: { type: "string" },
    authorization: { type: "string", enum: ["allowed", "denied"] },
    authorization_reason: nullable({ type: "string" }),
    cleanup_incomplete: { type: "boolean" },
    process_spawned: { type: "boolean", description: "Whether subprocess.spawn was invoked for this check." },
  },
  required: [
    "check_id",
    "check_seq",
    "status",
    "exit_code",
    "signal",
    "duration_ms",
    "output_tail",
    "output_bytes",
    "truncated",
    "log_path",
    "log_bytes",
    "log_complete",
    "log_truncated",
    "log_status",
    "log_error",
    "workspace_revision",
    "start_revision",
    "end_revision",
    "verifier_kind",
    "verification_scope",
    "proof_eligible",
    "eligibility_reason",
    "freshness",
    "invalidation_reason",
    "zero_tests",
    "tests_passed",
    "tests_failed",
    "normalized_invocation",
    "workdir",
    "sandbox_mode",
    "authorization",
    "authorization_reason",
    "cleanup_incomplete",
    "process_spawned",
  ],
  additionalProperties: false,
};

const READ_CHECK_LOG_INPUT_SCHEMA = {
  type: "object",
  properties: {
    check_id: {
      type: "string",
      description: "check_id returned by a prior run_check in this session.",
    },
    offset_bytes: {
      type: "integer",
      description: "Starting byte offset for forward reads or search scans.",
    },
    max_bytes: {
      type: "integer",
      description: "Maximum bytes to return, clamped to 4..16384.",
    },
    from_end: {
      type: "boolean",
      description: "Read the last max_bytes of the log instead of from offset_bytes.",
    },
    search: {
      type: "string",
      description: "Optional substring; return matching lines with their byte offsets.",
    },
  },
  required: ["check_id"],
  additionalProperties: false,
};

const READ_CHECK_LOG_OUTPUT_SCHEMA = {
  type: "object",
  properties: {
    check_id: { type: "string" },
    content: { type: "string" },
    offset_bytes: { type: "integer" },
    next_offset_bytes: { type: "integer" },
    total_log_bytes: { type: "integer" },
    eof: { type: "boolean" },
    log_complete: { type: "boolean" },
    log_status: { type: "string", enum: LOG_STATUSES },
    truncated: { type: "boolean" },
  },
  required: [
    "check_id",
    "content",
    "offset_bytes",
    "next_offset_bytes",
    "total_log_bytes",
    "eof",
    "log_complete",
    "log_status",
    "truncated",
  ],
  additionalProperties: false,
};

export const RUN_CHECK_TOOL_DESCRIPTION =
  "Run a verification command with structured argv (no shell) under the session sandbox. " +
  "Use for tests, builds, lints, format and diff checks to preserve native exit codes, " +
  "signals, bounded UTF-8 tails, disk-backed logs, and verification evidence. Status " +
  "distinguishes passed, failed, signaled, timeout, cancelled, spawn_error, denied, " +
  "infrastructure_error, and zero_tests. When truncated is true or you need earlier lines, " +
  "call read_check_log with check_id.";

export const READ_CHECK_LOG_TOOL_DESCRIPTION =
  "Inspect retained diagnostics from a prior run_check in this session using check_id, " +
  "offset_bytes, max_bytes (max 16384), from_end, or optional substring search. Read-only and bounded.";

export function renderCheckValue(value = {}) {
  const exit = value.exit_code === null || value.exit_code === undefined
    ? "null"
    : String(value.exit_code);
  const signal = value.signal === null || value.signal === undefined
    ? "null"
    : String(value.signal);
  const logPath = value.log_path === null || value.log_path === undefined
    ? "null"
    : String(value.log_path);
  const header = [
    `check_id=${value.check_id ?? ""}`,
    `status=${value.status ?? ""}`,
    `exit_code=${exit}`,
    `signal=${signal}`,
    `duration_ms=${value.duration_ms ?? 0}`,
    `verifier_kind=${value.verifier_kind ?? ""}`,
    `verification_scope=${value.verification_scope ?? ""}`,
    `freshness=${value.freshness ?? ""}`,
    `log_path=${logPath}`,
    `log_status=${value.log_status ?? ""}`,
    `output_bytes=${value.output_bytes ?? 0}`,
    `truncated=${value.truncated === true}`,
  ].join(" ");
  const tail = typeof value.output_tail === "string" ? value.output_tail : "";
  return tail.length > 0 ? `${header}\n${tail}` : header;
}

function renderReadLogValue(value = {}) {
  const header = [
    `check_id=${value.check_id ?? ""}`,
    `offset_bytes=${value.offset_bytes ?? 0}`,
    `next_offset_bytes=${value.next_offset_bytes ?? 0}`,
    `total_log_bytes=${value.total_log_bytes ?? 0}`,
    `eof=${value.eof === true}`,
    `log_complete=${value.log_complete === true}`,
    `log_status=${value.log_status ?? ""}`,
    `truncated=${value.truncated === true}`,
  ].join(" ");
  const content = typeof value.content === "string" ? value.content : "";
  return content.length > 0 ? `${header}\n${content}` : header;
}

function zeroClassification(program = "", args = []) {
  return {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    may_mutate: true,
    test_runner: null,
    eligibility_reason: null,
    normalized_invocation: { program: String(program), args: Array.isArray(args) ? [...args] : [] },
  };
}

function normalizeVerifier(verifier) {
  const source = verifier && typeof verifier === "object" ? verifier : {};
  return {
    classifyCheckInvocation:
      typeof source.classifyCheckInvocation === "function"
        ? source.classifyCheckInvocation.bind(source)
        : invocation => zeroClassification(invocation?.program, invocation?.args),
    createTestOutcomeTracker:
      typeof source.createTestOutcomeTracker === "function"
        ? source.createTestOutcomeTracker.bind(source)
        : () => null,
  };
}

function normalizeClassification(raw, program, args) {
  const fallback = zeroClassification(program, args);
  if (!raw || typeof raw !== "object") return fallback;
  const verifierKind = typeof raw.verifier_kind === "string"
    ? raw.verifier_kind
    : (typeof raw.kind === "string" ? raw.kind : fallback.verifier_kind);
  const scope = typeof raw.verification_scope === "string"
    ? raw.verification_scope
    : (typeof raw.scope === "string" ? raw.scope : fallback.verification_scope);
  const testRunner = raw.test_runner !== undefined
    ? raw.test_runner
    : (raw.testRunner !== undefined ? raw.testRunner : null);
  let normalized = raw.normalized_invocation ?? raw.normalizedInvocation ?? raw.invocation;
  if (typeof normalized === "string") {
    normalized = normalized;
  } else if (Array.isArray(normalized) && normalized.every(item => typeof item === "string")) {
    normalized = [...normalized];
  } else if (normalized && typeof normalized === "object") {
    normalized = {
      program: typeof normalized.program === "string" ? normalized.program : program,
      args: Array.isArray(normalized.args)
        ? normalized.args.filter(item => typeof item === "string")
        : [...args],
    };
  } else {
    normalized = fallback.normalized_invocation;
  }
  const reason = raw.eligibility_reason ?? raw.eligibilityReason ?? raw.reason;
  return {
    verifier_kind: verifierKind,
    verification_scope: scope,
    proof_eligible: raw.proof_eligible === true,
    may_mutate: raw.may_mutate !== false,
    test_runner: testRunner,
    eligibility_reason: reason == null ? null : String(reason),
    normalized_invocation: normalized,
  };
}

function validateRunArgs(rawArgs) {
  if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
    return { error: "run_check arguments must be an object" };
  }
  if (typeof rawArgs.program !== "string" || rawArgs.program.trim().length === 0) {
    return { error: "program must be a non-empty string" };
  }
  if (rawArgs.program.includes("\0")) {
    return { error: "program must not contain NUL bytes" };
  }
  if (Buffer.byteLength(rawArgs.program, "utf8") > 4096) {
    return { error: "program exceeds 4096 bytes" };
  }
  let normalizedArgs = [];
  if (rawArgs.args !== undefined) {
    if (!Array.isArray(rawArgs.args)) {
      return { error: "args must be an array of strings" };
    }
    if (rawArgs.args.length > 256) {
      return { error: "args exceeds 256 items" };
    }
    let total = 0;
    for (const item of rawArgs.args) {
      if (typeof item !== "string") {
        return { error: "args entries must be strings" };
      }
      if (item.includes("\0")) {
        return { error: "args entries must not contain NUL bytes" };
      }
      total += Buffer.byteLength(item, "utf8");
      if (total > 65536) {
        return { error: "args exceeds 65536 bytes" };
      }
      normalizedArgs.push(item);
    }
  }
  if (rawArgs.workdir !== undefined) {
    if (typeof rawArgs.workdir !== "string") {
      return { error: "workdir must be a string" };
    }
    if (rawArgs.workdir.includes("\0")) {
      return { error: "workdir must not contain NUL bytes" };
    }
  }
  if (rawArgs.timeout_ms !== undefined) {
    if (
      typeof rawArgs.timeout_ms !== "number" ||
      !Number.isFinite(rawArgs.timeout_ms) ||
      !Number.isInteger(rawArgs.timeout_ms) ||
      rawArgs.timeout_ms <= 0
    ) {
      return { error: "timeout_ms must be a positive finite integer" };
    }
  }
  if (rawArgs.tail_bytes !== undefined) {
    if (
      typeof rawArgs.tail_bytes !== "number" ||
      !Number.isFinite(rawArgs.tail_bytes) ||
      !Number.isInteger(rawArgs.tail_bytes) ||
      rawArgs.tail_bytes <= 0
    ) {
      return { error: "tail_bytes must be a positive finite integer" };
    }
  }
  return {
    program: rawArgs.program,
    args: normalizedArgs,
    workdir: rawArgs.workdir,
    timeout_ms: rawArgs.timeout_ms,
    tail_bytes: rawArgs.tail_bytes,
  };
}

async function readShellDefaults(shell) {
  if (!shell || typeof shell !== "object") return {};
  const sources = [];
  try {
    if (typeof shell.resolve === "function") {
      let resolved = shell.resolve();
      if (resolved && typeof resolved.then === "function") resolved = await resolved;
      if (resolved && typeof resolved === "object") {
        sources.push(resolved);
        if (resolved.config && typeof resolved.config === "object") sources.push(resolved.config);
      }
    }
  } catch {
    // Optional shell defaults fall back to constants.
  }
  try {
    if (shell.config && typeof shell.config === "object") sources.push(shell.config);
  } catch {
    // Ignore a throwing config getter.
  }
  sources.push(shell);
  const pick = (...keys) => {
    for (const source of sources) {
      if (!source || typeof source !== "object") continue;
      for (const key of keys) {
        if (source[key] !== undefined) return source[key];
      }
    }
    return undefined;
  };
  const positive = value => {
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return undefined;
    return Math.max(1, Math.trunc(value));
  };
  const nonnegative = value => {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return undefined;
    return Math.max(0, Math.trunc(value));
  };
  return {
    timeoutMs: positive(pick("timeoutMs", "timeout_ms")),
    maxTimeoutMs: positive(pick("maxTimeoutMs", "max_timeout_ms")),
    graceMs: nonnegative(pick("graceMs", "grace_ms")),
  };
}

function getService(ctx, name) {
  if (!ctx) return undefined;
  try {
    if (typeof ctx.get === "function") return ctx.get(name);
    if (typeof ctx === "object" && name in ctx) return ctx[name];
  } catch {
    return undefined;
  }
  return undefined;
}

const emptyScopeIds = new WeakMap();
let emptyScopeCounter = 0;

function scopeKey(exec) {
  const agent = exec?.agent;
  const session = agent?.session ?? exec?.session;
  const sessionId = session?.id ?? agent?.sessionId ?? agent?.session_id ??
    exec?.session_id ?? exec?.sessionId ?? "";
  const agentId = agent?.id ?? agent?.agentId ?? agent?.agent_id ??
    exec?.agent_id ?? exec?.agentId ?? "";
  const sessionText = String(sessionId);
  const agentText = String(agentId);
  if (sessionText === "" && agentText === "") {
    const object = exec && typeof exec === "object" ? exec : null;
    if (object) {
      let id = emptyScopeIds.get(object);
      if (id === undefined) {
        emptyScopeCounter += 1;
        id = emptyScopeCounter;
        emptyScopeIds.set(object, id);
      }
      return JSON.stringify(["", "", id]);
    }
    return JSON.stringify(["", "", 0]);
  }
  return JSON.stringify([sessionText, agentText]);
}

function normalizeRevision(value) {
  return typeof value === "number" && Number.isFinite(value) && Number.isInteger(value)
    ? value
    : (typeof value === "number" && Number.isFinite(value) ? Math.trunc(value) : 0);
}

function isSandboxUnavailable(error) {
  if (!error || typeof error !== "object") return false;
  const name = String(error.name || "");
  const code = String(error.code || "");
  const message = String(error.message || "");
  if (name === "SandboxUnavailableError" || name === "SandboxPreparationError") return true;
  if (code === "SANDBOX_UNAVAILABLE" || code === "SANDBOX_PREPARATION_ERROR") return true;
  if (message.includes("SANDBOX_UNAVAILABLE") || message.includes("SandboxUnavailableError") ||
    message.includes("SandboxPreparationError")) {
    return true;
  }
  return false;
}

function isAbortError(error) {
  return Boolean(
    error &&
    (error.name === "AbortError" ||
      error.code === "ABORT_ERR" ||
      /aborted|abort/i.test(String(error.message || ""))),
  );
}

function isSpawnNotFound(error, message) {
  if (!error) return false;
  const code = error.code;
  const name = String(error.name || "");
  const ctorName = String(error.constructor?.name || "");
  const errorMessage = String(error.message || "");
  if (name === "SubprocessExecutableNotFoundError") return true;
  if (ctorName === "SubprocessExecutableNotFoundError") return true;
  if (errorMessage.includes("SubprocessExecutableNotFoundError")) return true;
  if (code === "ENOENT" || code === "EACCES") return true;
  return /\bbwrap:\s+execvp\b/i.test(String(message || ""));
}

function settleWithTimeout(promise, timeoutMs) {
  return new Promise(resolvePromise => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolvePromise({ settled: false, value: undefined, error: null });
    }, Math.max(0, timeoutMs));
    Promise.resolve(promise).then(
      value => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolvePromise({ settled: true, value, error: null });
      },
      error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolvePromise({ settled: true, value: undefined, error });
      },
    );
  });
}

function extractExitValue(doneValue, handle) {
  const sources = [doneValue, handle?.result, handle];
  if (typeof doneValue === "number" && Number.isFinite(doneValue)) {
    return { exitCode: Math.trunc(doneValue), signal: null };
  }
  let exitCode = null;
  let signal = null;
  for (const source of sources) {
    if (!source || typeof source !== "object") continue;
    if (exitCode === null) {
      for (const key of ["exitCode", "exit_code", "code"]) {
        const value = source[key];
        if (typeof value === "number" && Number.isFinite(value)) {
          exitCode = Math.trunc(value);
          break;
        }
      }
    }
    if (signal === null) {
      for (const key of ["signal", "signalName", "signal_name"]) {
        const value = source[key];
        if (typeof value === "string" && value.length > 0) {
          signal = value;
          break;
        }
      }
    }
  }
  return { exitCode, signal };
}

function feedTestTracker(tracker, chunk, streamLabel) {
  if (!tracker) return;
  try {
    if (typeof tracker.push === "function") tracker.push(chunk, streamLabel);
    else if (typeof tracker.write === "function") tracker.write(chunk, streamLabel);
    else if (typeof tracker.feed === "function") tracker.feed(chunk, streamLabel);
    else if (typeof tracker.onData === "function") tracker.onData(chunk, streamLabel);
    else if (typeof tracker.consume === "function") tracker.consume(chunk, streamLabel);
  } catch {
    // Test outcome tracking is advisory and must not break the check.
  }
}

async function collectTestOutcome(tracker, exitCode = null, options = { completeOutput: true }) {
  const empty = {
    zero_tests: undefined,
    reason: null,
    tests_passed: null,
    tests_failed: null,
  };
  if (!tracker) return empty;
  let raw = null;
  try {
    for (const method of ["finish", "outcome", "result", "finalize", "summary", "done"]) {
      if (typeof tracker[method] === "function") {
        raw = tracker[method](exitCode, options);
        if (raw && typeof raw.then === "function") raw = await raw;
        break;
      }
    }
    if (raw === undefined || raw === null) raw = tracker;
  } catch {
    raw = tracker;
  }
  const source = raw && typeof raw === "object" ? raw : {};
  const pick = (...keys) => {
    for (const key of keys) {
      if (source[key] !== undefined) return source[key];
      if (tracker && typeof tracker === "object" && tracker[key] !== undefined) return tracker[key];
    }
    return undefined;
  };
  const toBool = value => (value === true ? true : (value === false ? false : undefined));
  const toCount = value => (
    typeof value === "number" && Number.isFinite(value)
      ? Math.max(0, Math.trunc(value))
      : null
  );
  const reason = pick("reason", "eligibility_reason", "eligibilityReason");
  return {
    zero_tests: toBool(pick("zero_tests", "zeroTests")),
    reason: reason == null ? null : String(reason),
    tests_passed: toCount(pick("tests_passed", "testsPassed", "passed")),
    tests_failed: toCount(pick("tests_failed", "testsFailed", "failed")),
  };
}

function normalizeTaggedTimeout(value, fallback) {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
    return Math.trunc(value);
  }
  return fallback;
}

export function createCheckRuntime(options = {}) {
  const {
    ctx,
    verifier,
    authorize,
    getRevision,
    onStart,
    onAbort,
    onResult,
    logRoot: logRootOption,
    limits: rawLimits,
  } = options;
  const verifierImpl = normalizeVerifier(verifier);
  const rawLimit = rawLimits && typeof rawLimits === "object" ? rawLimits : {};
  const limits = {
    maxLogBytes: normalizeLogLimit(
      rawLimit.maxLogBytes ?? rawLimit.max_log_bytes,
      DEFAULT_MAX_LOG_BYTES,
    ),
    maxRunBytes: normalizeLogLimit(
      rawLimit.maxRunBytes ?? rawLimit.max_run_bytes,
      DEFAULT_MAX_RUN_BYTES,
    ),
    maxTotalRuns: Math.max(
      1,
      normalizeLogLimit(
        rawLimit.maxTotalRuns ?? rawLimit.max_total_runs,
        DEFAULT_MAX_TOTAL_RUNS,
      ),
    ),
    maxChecksPerRun: normalizeLogLimit(
      rawLimit.maxChecksPerRun ?? rawLimit.max_checks_per_run,
      DEFAULT_MAX_CHECKS_PER_RUN,
    ),
    timeoutMs: rawLimit.timeoutMs ?? rawLimit.timeout_ms,
    maxTimeoutMs: rawLimit.maxTimeoutMs ?? rawLimit.max_timeout_ms,
    graceMs: rawLimit.graceMs ?? rawLimit.grace_ms,
    tailBytes: rawLimit.tailBytes ?? rawLimit.tail_bytes,
  };

  let logRoot = null;
  let logRootError = null;
  try {
    if (logRootOption === null) {
      logRootError = "log_root_unavailable";
    } else if (logRootOption !== undefined) {
      if (typeof logRootOption === "string") {
        logRoot = validatePrivateDir(logRootOption, { create: true });
      } else if (typeof logRootOption === "object" && logRootOption) {
        if (typeof logRootOption.root === "string" && logRootOption.root.length > 0) {
          logRoot = validatePrivateDir(logRootOption.root, { create: true });
        } else {
          logRootError = logRootOption.error ? String(logRootOption.error) : "log_root_unavailable";
        }
      } else {
        logRootError = "log_root_unavailable";
      }
    } else {
      const resolvedRoot = resolveCheckLogRoot(process.env);
      if (resolvedRoot.root) logRoot = resolvedRoot.root;
      else logRootError = resolvedRoot.error || "log_root_unavailable";
    }
  } catch (error) {
    logRoot = null;
    logRootError = String(error?.message || error);
  }

  const scopes = new Map();
  const runOwners = new Map();
  let idCounter = 0;

  function generateRunId() {
    idCounter += 1;
    const stamp = Date.now().toString(36);
    const pid = typeof process.pid === "number" ? process.pid.toString(36) : "0";
    return `${stamp}-${pid}-${idCounter.toString(36)}-${randomBytes(5).toString("hex")}`;
  }

  function getScopeState(exec, create = false) {
    const key = scopeKey(exec);
    let state = scopes.get(key);
    if (!state && create) {
      state = {
        key,
        runId: generateRunId(),
        runDir: null,
        runSetupAttempted: false,
        runPruned: false,
        checkSeq: 0,
        runTracker: createRunTracker(),
        checks: new Map(),
        evictedChecks: new Map(),
        activeChecks: 0,
      };
      scopes.set(key, state);
    }
    return state;
  }

  function removePrivateRunDir(dir) {
    const entries = readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const st = lstatSync(full);
      if (st.isFile() || st.isSymbolicLink()) {
        unlinkSync(full);
      } else if (st.isDirectory()) {
        const error = new Error("unexpected subdirectory in run log dir");
        error.code = "ENOTEMPTY";
        throw error;
      } else {
        unlinkSync(full);
      }
    }
    rmdirSync(dir);
  }

  function evictScopeRun(state) {
    for (const [checkId, record] of state.checks) {
      record.log_path = null;
      record.log_status = "evicted";
      record.log_complete = false;
      state.evictedChecks.set(checkId, record);
    }
    state.checks.clear();
    for (const record of state.evictedChecks.values()) {
      record.log_path = null;
      record.log_status = "evicted";
      record.log_complete = false;
    }
    const evictedCap = Math.min(512, Math.max(1, limits.maxChecksPerRun || 1));
    while (state.evictedChecks.size > evictedCap) {
      const oldest = state.evictedChecks.keys().next().value;
      state.evictedChecks.delete(oldest);
    }
    state.runDir = null;
    state.runId = null;
    state.runSetupAttempted = false;
    state.runPruned = true;
    state.runTracker = createRunTracker();
  }

  function pruneRunDirs(currentState) {
    if (!logRoot) return;
    let entries;
    try {
      entries = readdirSync(logRoot, { withFileTypes: true });
    } catch {
      return;
    }
    const candidates = [];
    for (const entry of entries) {
      if (!entry.name.startsWith("run-")) continue;
      const full = join(logRoot, entry.name);
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (!st.isDirectory()) continue;
      const mtime = typeof st.mtimeMs === "number"
        ? st.mtimeMs
        : (st.mtime && typeof st.mtime.getTime === "function" ? st.mtime.getTime() : 0);
      candidates.push({ path: full, mtimeMs: mtime, name: entry.name });
    }
    candidates.sort((left, right) => (
      left.mtimeMs - right.mtimeMs ||
      (left.name < right.name ? -1 : left.name > right.name ? 1 : 0)
    ));
    let total = candidates.length;
    const isActive = dir => {
      if (currentState && currentState.runDir === dir && currentState.activeChecks > 0) {
        return true;
      }
      const owner = runOwners.get(dir);
      return Boolean(owner && owner.activeChecks > 0);
    };
    for (const candidate of candidates) {
      if (total <= limits.maxTotalRuns) break;
      if (isActive(candidate.path)) continue;
      try {
        validatePrivateDir(candidate.path, { create: false });
        removePrivateRunDir(candidate.path);
        total -= 1;
        const owner = runOwners.get(candidate.path);
        if (owner) {
          runOwners.delete(candidate.path);
          evictScopeRun(owner);
        }
      } catch {
        // Never remove a directory that fails the private-dir validation.
      }
    }
  }

  function ensureRun(state) {
    if (state.runDir) return;
    if (!logRoot) return;
    if (state.runSetupAttempted && !state.runPruned) return;
    if (state.runPruned || !state.runId) {
      state.runId = generateRunId();
      state.runPruned = false;
      state.runTracker = createRunTracker();
    }
    state.runSetupAttempted = true;
    const dir = join(logRoot, `run-${state.runId}`);
    try {
      mkdirSync(dir, { mode: 0o700 });
      const validated = validatePrivateDir(dir, { create: false });
      state.runDir = validated;
      runOwners.set(validated, state);
      pruneRunDirs(state);
    } catch {
      state.runDir = null;
      try {
        if (lstatSync(dir).isDirectory()) rmdirSync(dir);
      } catch {
        // Best-effort cleanup of an aborted run-dir creation.
      }
    }
  }

  function pruneChecks(state) {
    while (state.checks.size > limits.maxChecksPerRun) {
      let victim = null;
      for (const record of state.checks.values()) {
        if (!record._active) {
          victim = record;
          break;
        }
      }
      if (!victim) break;
      state.checks.delete(victim.check_id);
      if (
        victim.log_path &&
        victim.run_dir &&
        strictlyInside(victim.run_dir, victim.log_path)
      ) {
        try {
          validatePrivateDir(victim.run_dir, { create: false });
          unlinkSync(victim.log_path);
        } catch {
          // The file may already be gone or the dir may have been pruned.
        }
      }
      victim.log_path = null;
      victim.log_status = "evicted";
      victim.log_complete = false;
      state.evictedChecks.set(victim.check_id, victim);
      const evictedCap = Math.min(512, Math.max(1, limits.maxChecksPerRun || 1));
      while (state.evictedChecks.size > evictedCap) {
        const oldest = state.evictedChecks.keys().next().value;
        state.evictedChecks.delete(oldest);
      }
    }
  }

  async function getRevisionSafe(agent) {
    try {
      if (typeof getRevision === "function") {
        let value = getRevision(agent);
        if (value && typeof value.then === "function") value = await value;
        return normalizeRevision(value);
      }
    } catch {
      return 0;
    }
    return 0;
  }

  const store = {
    scopes,
    runs: scopes,
    runOwners,
    limits,
    get logRoot() { return logRoot; },
    get logRootError() { return logRootError; },
    scopeKey,
    getScopeState(exec) { return getScopeState(exec, false); },
    recordFor(exec, checkId) {
      const state = getScopeState(exec, false);
      if (!state) return null;
      return state.checks.get(checkId) || state.evictedChecks.get(checkId) || null;
    },
    activeRunDirs() {
      const dirs = [];
      for (const state of scopes.values()) {
        if (state.runDir && state.activeChecks > 0) dirs.push(state.runDir);
      }
      return dirs;
    },
  };

  async function runCheck(rawArgs, exec = {}) {
    const startedAt = performance.now();
    const state = getScopeState(exec, true);
    state.activeChecks += 1;
    const checkSeq = state.checkSeq + 1;
    state.checkSeq = checkSeq;
    let ensured = false;
    try {
      ensureRun(state);
      ensured = true;
    } catch {
      ensured = true;
    }
    const runIdForCheck = state.runId || "norun";
    const checkId = `check-${runIdForCheck}-${checkSeq}`;
    const record = {
      check_id: checkId,
      check_seq: checkSeq,
      run_dir: state.runDir,
      log_path: null,
      log_bytes: 0,
      log_complete: false,
      log_truncated: false,
      log_status: "unavailable",
      log_error: null,
      status: "infrastructure_error",
      _active: true,
    };
    state.checks.set(checkId, record);
    pruneChecks(state);

    const startRevision = await getRevisionSafe(exec?.agent);
    let mode = "unavailable";
    let policy = null;
    let workdir = typeof rawArgs?.workdir === "string" ? rawArgs.workdir : "";
    let baseCwd = process.cwd();
    let program = typeof rawArgs?.program === "string" ? rawArgs.program : "";
    let requestedArgs = Array.isArray(rawArgs?.args)
      ? rawArgs.args.filter(item => typeof item === "string")
      : [];
    let params = null;
    let verifierResult = zeroClassification(program, requestedArgs);
    let invocation = null;
    let tailBytes = normalizeLogLimit(limits.tailBytes, DEFAULT_TAIL_BYTES);
    if (tailBytes < 1) tailBytes = DEFAULT_TAIL_BYTES;
    if (tailBytes > MAX_TAIL_BYTES) tailBytes = MAX_TAIL_BYTES;
    const tailBufferHolder = { buffer: createBoundedTailBuffer(tailBytes) };
    const stderrCapture = createBoundedStderrCapture();
    let writer = null;
    let testTracker = null;
    let testOutcome = {
      zero_tests: undefined,
      reason: null,
      tests_passed: null,
      tests_failed: null,
    };
    let firstCause = null;
    let processSettled = false;
    let runController = null;
    let abortPromise = null;
    let timeoutTimer = null;
    let externalSignal = exec?.signal;
    let externalAbortHandler = null;
    let cleanupIncomplete = false;
    let processSpawned = false;
    let startedCheck = false;
    let logIncomplete = false;
    let finished = false;
    let timeoutMs = Math.max(1, normalizeLogLimit(limits.timeoutMs, DEFAULT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS);
    let maxTimeoutMs = Math.max(1, normalizeLogLimit(limits.maxTimeoutMs, MAX_TIMEOUT_MS) || MAX_TIMEOUT_MS);
    let graceMs = normalizeTaggedTimeout(limits.graceMs, DEFAULT_GRACE_MS);
    if (graceMs < 0) graceMs = DEFAULT_GRACE_MS;

    function stopSignals() {
      if (timeoutTimer !== null) {
        clearTimeout(timeoutTimer);
        timeoutTimer = null;
      }
      if (
        externalSignal &&
        externalAbortHandler &&
        typeof externalSignal.removeEventListener === "function"
      ) {
        try {
          externalSignal.removeEventListener("abort", externalAbortHandler);
        } catch {
          // Ignore listener cleanup failures.
        }
        externalAbortHandler = null;
      }
    }

    function setFirstCause(cause) {
      if (!firstCause) firstCause = cause;
      if (runController && !runController.signal.aborted) {
        try {
          runController.abort(new Error(cause));
        } catch {
          try {
            runController.abort();
          } catch {
            // Ignore abort failures.
          }
        }
      }
    }

    function setupSignals() {
      if (runController) return;
      runController = new AbortController();
      if (externalSignal) {
        if (externalSignal.aborted) {
          setFirstCause("cancelled");
        } else if (typeof externalSignal.addEventListener === "function") {
          externalAbortHandler = () => {
            if (!finished && !processSettled && !firstCause) setFirstCause("cancelled");
          };
          externalSignal.addEventListener("abort", externalAbortHandler, { once: true });
        }
      }
      if (!firstCause) {
        timeoutTimer = setTimeout(() => {
          if (!finished && !processSettled && !firstCause) setFirstCause("timeout");
        }, timeoutMs);
      }
      abortPromise = new Promise(resolveAbort => {
        if (runController.signal.aborted) resolveAbort();
        else runController.signal.addEventListener("abort", () => resolveAbort(), { once: true });
      });
    }

    async function complete(partial = {}) {
      if (finished) return null;
      finished = true;
      stopSignals();
      try {
        if (writer) {
          writer.close({
            incomplete: logIncomplete || partial.incomplete_log === true,
          });
        }
      } catch {
        // Writer close never throws, but keep completion defensive.
      }
      let endRevision = startRevision;
      try {
        endRevision = await getRevisionSafe(exec?.agent);
      } catch {
        endRevision = startRevision;
      }
      const tailRead = tailBufferHolder.buffer.read();
      const outputTail = partial.output_tail !== undefined
        ? String(partial.output_tail)
        : tailRead.text;
      const outputBytes = partial.output_bytes !== undefined
        ? Math.max(0, Math.trunc(partial.output_bytes))
        : tailBufferHolder.buffer.totalBytes();
      const truncated = partial.truncated !== undefined
        ? Boolean(partial.truncated)
        : (partial.output_tail !== undefined ? false : tailRead.truncated);
      const status = CHECK_STATUSES.includes(partial.status)
        ? partial.status
        : "infrastructure_error";
      const exitCode = typeof partial.exit_code === "number" && Number.isFinite(partial.exit_code)
        ? Math.trunc(partial.exit_code)
        : null;
      const signal = typeof partial.signal === "string" && partial.signal.length > 0
        ? partial.signal
        : null;
      const revision = endRevision;
      const stale = revision !== startRevision;
      const freshness = partial.freshness !== undefined
        ? partial.freshness
        : (stale ? "stale" : "fresh");
      const invalidationReason = partial.invalidation_reason !== undefined
        ? partial.invalidation_reason
        : (stale ? "concurrent_mutation" : null);
      const log = writer
        ? {
            log_path: writer.log_path,
            log_bytes: writer.log_bytes,
            log_complete: writer.log_complete,
            log_truncated: writer.log_truncated,
            log_status: writer.log_status,
            log_error: writer.log_error,
          }
        : {
            log_path: null,
            log_bytes: 0,
            log_complete: false,
            log_truncated: false,
            log_status: "unavailable",
            log_error: partial.log_error ?? null,
          };
      const authorization = partial.authorization !== undefined
        ? partial.authorization
        : (firstCause ? "allowed" : "allowed");
      const authorizationReason = partial.authorization_reason !== undefined
        ? partial.authorization_reason
        : null;
      const eligibilityReason = partial.eligibility_reason !== undefined
        ? partial.eligibility_reason
        : (verifierResult.eligibility_reason ?? null);
      const zeroTests = partial.zero_tests !== undefined
        ? (partial.zero_tests === null ? null : Boolean(partial.zero_tests))
        : (testOutcome?.zero_tests === null ? null :
          (testOutcome?.zero_tests === true || status === "zero_tests"));
      const testsPassed = partial.tests_passed !== undefined
        ? partial.tests_passed
        : (testOutcome?.tests_passed ?? null);
      const testsFailed = partial.tests_failed !== undefined
        ? partial.tests_failed
        : (testOutcome?.tests_failed ?? null);
      const value = {
        check_id: checkId,
        check_seq: checkSeq,
        status,
        exit_code: exitCode,
        signal,
        duration_ms: Math.max(0, Math.round(performance.now() - startedAt)),
        output_tail: outputTail,
        output_bytes: outputBytes,
        truncated,
        log_path: log.log_path ?? null,
        log_bytes: log.log_bytes ?? 0,
        log_complete: log.log_complete === true,
        log_truncated: log.log_truncated === true,
        log_status: log.log_status || "unavailable",
        log_error: log.log_error ?? partial.log_error ?? null,
        workspace_revision: revision,
        start_revision: startRevision,
        end_revision: revision,
        verifier_kind: verifierResult.verifier_kind,
        verification_scope: verifierResult.verification_scope,
        proof_eligible: verifierResult.proof_eligible === true,
        eligibility_reason: eligibilityReason,
        freshness,
        invalidation_reason: invalidationReason,
        zero_tests: zeroTests,
        tests_passed: typeof testsPassed === "number" ? Math.trunc(testsPassed) : null,
        tests_failed: typeof testsFailed === "number" ? Math.trunc(testsFailed) : null,
        normalized_invocation: verifierResult.normalized_invocation,
        workdir: typeof workdir === "string" ? workdir : "",
        sandbox_mode: mode,
        authorization,
        authorization_reason: authorizationReason,
        cleanup_incomplete: partial.cleanup_incomplete !== undefined
          ? Boolean(partial.cleanup_incomplete)
          : cleanupIncomplete,
        process_spawned: status === "spawn_error"
          ? false
          : (partial.process_spawned !== undefined
            ? Boolean(partial.process_spawned)
            : processSpawned),
      };
      Object.assign(record, value);
      record.run_dir = state.runDir;
      record._active = false;
      state.activeChecks = Math.max(0, state.activeChecks - 1);
      pruneChecks(state);
      if (
        startedCheck &&
        typeof onAbort === "function" &&
        (!processSpawned ||
          status === "spawn_error" ||
          status === "infrastructure_error" ||
          status === "cancelled" ||
          status === "timeout")
      ) {
        try {
          await onAbort(checkId, value, exec);
        } catch {
          // An abort observer must not break check completion.
        }
      }
      if (typeof onResult === "function") {
        try {
          await onResult(value, exec);
        } catch {
          // A result observer must not break a completed check.
        }
      }
      return value;
    }

    try {
      if (exec?.host !== undefined) {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: "remote host execution is not supported by run_check",
          log_error: "remote_host_unsupported",
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      const sandboxPolicy = getService(ctx, "sandboxPolicy");
      if (!sandboxPolicy || typeof sandboxPolicy.resolve !== "function") {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: "sandboxPolicy service is unavailable",
          log_error: "sandbox_policy_unavailable",
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      const subprocess = getService(ctx, "subprocess");
      if (!subprocess || typeof subprocess.spawn !== "function") {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: "subprocess service is unavailable",
          log_error: "subprocess_unavailable",
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      try {
        const resolvedPolicy = await sandboxPolicy.resolve(
          exec?.agent ? { session: exec.agent.session } : {},
        );
        if (!resolvedPolicy || typeof resolvedPolicy !== "object") {
          throw new Error("sandbox policy resolution returned no policy");
        }
        policy = resolvedPolicy;
        const rawMode = policy.mode;
        mode = typeof rawMode === "string" && rawMode.length > 0 ? rawMode : "workspace-write";
      } catch (error) {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: `sandbox policy resolution failed: ${error?.message || error}`,
          log_error: errorCode(error, "sandbox_policy_error"),
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      const confinedMode = mode !== "danger-full-access";
      const sandbox = getService(ctx, "sandbox");
      if (confinedMode && (!sandbox || typeof sandbox.confine !== "function")) {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: "sandbox service is unavailable",
          log_error: "sandbox_unavailable",
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      const shellDefaults = await readShellDefaults(getService(ctx, "shell"));
      const rawMaxTimeout = limits.maxTimeoutMs ?? shellDefaults.maxTimeoutMs ?? MAX_TIMEOUT_MS;
      maxTimeoutMs = Math.max(
        1,
        normalizeTaggedTimeout(rawMaxTimeout, MAX_TIMEOUT_MS) || MAX_TIMEOUT_MS,
      );
      const rawDefaultTimeout = limits.timeoutMs ?? shellDefaults.timeoutMs ?? DEFAULT_TIMEOUT_MS;
      const defaultTimeout = Math.max(
        1,
        normalizeTaggedTimeout(rawDefaultTimeout, DEFAULT_TIMEOUT_MS) || DEFAULT_TIMEOUT_MS,
      );
      graceMs = normalizeTaggedTimeout(
        limits.graceMs ?? shellDefaults.graceMs,
        DEFAULT_GRACE_MS,
      );
      if (graceMs !== 0 && !Number.isFinite(graceMs)) graceMs = DEFAULT_GRACE_MS;
      params = validateRunArgs(rawArgs);
      if (params.error) {
        return await complete({
          status: "spawn_error",
          exit_code: null,
          signal: null,
          output_tail: params.error,
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      program = params.program;
      requestedArgs = params.args;
      timeoutMs = params.timeout_ms !== undefined
        ? clamp(params.timeout_ms, 1, maxTimeoutMs)
        : clamp(defaultTimeout, 1, maxTimeoutMs);
      if (params.tail_bytes !== undefined) {
        tailBytes = clamp(params.tail_bytes, 1, MAX_TAIL_BYTES);
      } else {
        tailBytes = clamp(
          normalizeLogLimit(limits.tailBytes, DEFAULT_TAIL_BYTES),
          1,
          MAX_TAIL_BYTES,
        );
      }
      tailBufferHolder.buffer = createBoundedTailBuffer(tailBytes);

      const workingDirectory = getService(ctx, "workingDirectory");
      let sessionCwd = null;
      if (
        workingDirectory &&
        typeof workingDirectory.ensure === "function" &&
        exec?.agent
      ) {
        try {
          const ensuredCwd = await workingDirectory.ensure(exec.agent, exec.signal);
          if (typeof ensuredCwd === "string" && ensuredCwd.length > 0) {
            sessionCwd = ensuredCwd;
          } else if (ensuredCwd && typeof ensuredCwd === "object") {
            sessionCwd = ensuredCwd.cwd ?? ensuredCwd.path ?? ensuredCwd.directory ?? null;
          }
        } catch (error) {
          if (exec?.signal?.aborted || isAbortError(error)) {
            return await complete({
              status: "cancelled",
              exit_code: null,
              signal: null,
              authorization: "allowed",
              authorization_reason: null,
            });
          }
          return await complete({
            status: "infrastructure_error",
            exit_code: null,
            signal: null,
            output_tail: `working directory resolution failed: ${error?.message || error}`,
            log_error: errorCode(error, "working_directory_error"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
      }
      baseCwd = typeof sessionCwd === "string" && sessionCwd.length > 0
        ? sessionCwd
        : (policy.workspaceRoot ?? policy.workspace_root ?? policy.cwd ?? process.cwd());
      if (typeof baseCwd !== "string" || baseCwd.length === 0) baseCwd = process.cwd();
      workdir = params.workdir !== undefined
        ? resolve(baseCwd, params.workdir)
        : resolve(baseCwd);

      const env = {
        NO_COLOR: "1",
        TERM: "dumb",
        PAGER: "cat",
        GIT_PAGER: "cat",
      };
      const shellEnv = getService(ctx, "shellEnv");
      if (shellEnv && typeof shellEnv.collect === "function") {
        try {
          let collected = shellEnv.collect(exec);
          if (collected && typeof collected.then === "function") collected = await collected;
          if (collected && typeof collected === "object") {
            for (const [key, value] of Object.entries(collected)) {
              if (value === undefined || value === null) continue;
              if (isSecretEnvName(key)) continue;
              env[key] = String(value);
            }
          }
        } catch {
          // Shell environment augmentation is optional.
        }
      }

      const workspaceRoot = policy?.workspaceRoot ?? policy?.workspace_root ?? baseCwd;
      const canonicalWorkdir = canonicalPathOr(workdir, workdir);
      const canonicalProgram = program.includes("/")
        ? canonicalPathOr(
          isAbsolute(program) ? program : resolve(workdir, program),
          program,
        )
        : program;
      const invocationInput = {
        program: canonicalProgram,
        args: [...requestedArgs],
        argv: [canonicalProgram, ...requestedArgs],
        workdir: canonicalWorkdir,
        cwd: canonicalWorkdir,
        sandbox_mode: mode,
        workspace: workspaceRoot,
      };
      let rawClassification = null;
      try {
        rawClassification = await verifierImpl.classifyCheckInvocation(invocationInput);
      } catch {
        rawClassification = null;
      }
      verifierResult = normalizeClassification(rawClassification, program, requestedArgs);
      invocation = {
        ...invocationInput,
        ...verifierResult,
        raw: rawClassification,
      };
      if (verifierResult.test_runner != null) {
        // Keep invocation's normalized fields intact for classifiers.
      }

      let authDecision = null;
      if (typeof authorize === "function") {
        try {
          const authorizeInvocation = {
            ...invocation,
            program: canonicalProgram,
            argv: [canonicalProgram, ...requestedArgs],
            workdir: canonicalWorkdir,
            cwd: canonicalWorkdir,
            workspace: workspaceRoot,
          };
          authDecision = await authorize(exec, authorizeInvocation);
        } catch (error) {
          authDecision = {
            rule: "authorization_error",
            message: `authorization failed: ${error?.message || error}`,
          };
        }
      }
      if (authDecision != null && authDecision !== false) {
        const rule = typeof authDecision === "object"
          ? (authDecision.rule != null ? String(authDecision.rule) : "policy_denied")
          : "policy_denied";
        const message = typeof authDecision === "object" && authDecision.message != null
          ? String(authDecision.message)
          : (typeof authDecision === "string" ? authDecision : "");
        return await complete({
          status: "denied",
          exit_code: null,
          signal: null,
          authorization: "denied",
          authorization_reason: rule,
          output_tail: message,
          log_error: null,
        });
      }

      setupSignals();
      if (firstCause) {
        return await complete({
          status: firstCause,
          exit_code: null,
          signal: null,
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      try {
        const workdirStat = statSync(workdir);
        if (!workdirStat.isDirectory()) {
          const error = new Error("workdir is not a directory");
          error.code = "ENOTDIR";
          throw error;
        }
        accessSync(workdir, constants.X_OK);
      } catch (error) {
        if (firstCause) {
          return await complete({
            status: firstCause,
            exit_code: null,
            signal: null,
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        return await complete({
          status: "spawn_error",
          exit_code: null,
          signal: null,
          output_tail: `workdir unavailable: ${workdir}`,
          log_error: errorCode(error, "ENOENT"),
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      if (firstCause) {
        return await complete({
          status: firstCause,
          exit_code: null,
          signal: null,
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      let execProgram = program;
      const fusedSignal = runController ? runController.signal : undefined;
      if (!program.includes("/")) {
        if (typeof subprocess.resolveExecutable === "function") {
          try {
            let resolvedProgram = subprocess.resolveExecutable(program, env, fusedSignal);
            if (resolvedProgram && typeof resolvedProgram.then === "function") {
              resolvedProgram = await resolvedProgram;
            }
            if (typeof resolvedProgram === "string" && resolvedProgram.length > 0) {
              execProgram = resolvedProgram;
            } else if (
              resolvedProgram &&
              typeof resolvedProgram === "object" &&
              typeof resolvedProgram.path === "string" &&
              resolvedProgram.path.length > 0
            ) {
              execProgram = resolvedProgram.path;
            } else if (resolvedProgram !== undefined) {
              const error = new Error("executable not found");
              error.code = "ENOENT";
              error.name = "SubprocessExecutableNotFoundError";
              throw error;
            }
          } catch (error) {
            if (firstCause || fusedSignal?.aborted) {
              if (!firstCause) setFirstCause(externalSignal?.aborted ? "cancelled" : "timeout");
              return await complete({
                status: firstCause,
                exit_code: null,
                signal: null,
                authorization: "allowed",
                authorization_reason: null,
              });
            }
            if (isSpawnNotFound(error)) {
              return await complete({
                status: "spawn_error",
                exit_code: null,
                signal: null,
                output_tail: `executable not found: ${program}`,
                log_error: errorCode(error, "ENOENT"),
                authorization: "allowed",
                authorization_reason: null,
              });
            }
            return await complete({
              status: "infrastructure_error",
              exit_code: null,
              signal: null,
              output_tail: `executable resolution failed: ${error?.message || error}`,
              log_error: errorCode(error, "exec_resolution_error"),
              authorization: "allowed",
              authorization_reason: null,
            });
          }
        }
      } else {
        const resolvedPath = resolve(workdir, program);
        try {
          const executableStat = statSync(resolvedPath);
          if (!executableStat.isFile()) {
            const error = new Error("program is not a regular file");
            error.code = "EACCES";
            throw error;
          }
          accessSync(resolvedPath, constants.X_OK);
        } catch (error) {
          if (firstCause) {
            return await complete({
              status: firstCause,
              exit_code: null,
              signal: null,
              authorization: "allowed",
              authorization_reason: null,
            });
          }
          return await complete({
            status: "spawn_error",
            exit_code: null,
            signal: null,
            output_tail: `executable unavailable: ${program}`,
            log_error: errorCode(error, "ENOENT"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        execProgram = resolvedPath;
      }

      if (firstCause) {
        return await complete({
          status: firstCause,
          exit_code: null,
          signal: null,
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      let spawnArgv = [execProgram, ...requestedArgs];
      let confined = null;
      if (confinedMode) {
        try {
          let confinedResult = sandbox.confine([execProgram, ...requestedArgs], policy, fusedSignal);
          if (confinedResult && typeof confinedResult.then === "function") {
            confinedResult = await confinedResult;
          }
          if (Array.isArray(confinedResult)) {
            spawnArgv = confinedResult.map(item => String(item));
            confined = mergeConfinedObject(policy, null);
          } else if (confinedResult && typeof confinedResult === "object") {
            if (Array.isArray(confinedResult.argv)) {
              spawnArgv = confinedResult.argv.map(item => String(item));
            } else if (Array.isArray(confinedResult.command)) {
              spawnArgv = confinedResult.command.map(item => String(item));
            } else {
              const error = new Error("sandbox confine returned no argv");
              error.code = "SANDBOX_PREPARATION_ERROR";
              throw error;
            }
            confined = mergeConfinedObject(policy, confinedResult);
          } else {
            const error = new Error("sandbox confine returned no argv");
            error.code = "SANDBOX_PREPARATION_ERROR";
            throw error;
          }
        } catch (error) {
          if (firstCause || fusedSignal?.aborted) {
            if (!firstCause) setFirstCause(externalSignal?.aborted ? "cancelled" : "timeout");
            return await complete({
              status: firstCause,
              exit_code: null,
              signal: null,
              authorization: "allowed",
              authorization_reason: null,
            });
          }
          if (isAbortError(error)) {
            const cause = externalSignal?.aborted ? "cancelled" : "timeout";
            return await complete({
              status: cause,
              exit_code: null,
              signal: null,
              authorization: "allowed",
              authorization_reason: null,
            });
          }
          return await complete({
            status: "infrastructure_error",
            exit_code: null,
            signal: null,
            output_tail: `sandbox confinement failed: ${error?.message || error}`,
            log_error: errorCode(error, "SANDBOX_UNAVAILABLE"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
      }

      if (firstCause) {
        return await complete({
          status: firstCause,
          exit_code: null,
          signal: null,
          authorization: "allowed",
          authorization_reason: null,
        });
      }

      writer = createCheckLogWriter({
        runDir: state.runDir,
        checkId,
        limits: {
          maxLogBytes: limits.maxLogBytes,
          maxRunBytes: limits.maxRunBytes,
        },
        runTracker: state.runTracker,
      });
      try {
        const tracker = verifierImpl.createTestOutcomeTracker(invocation.test_runner);
        testTracker = tracker && typeof tracker.then === "function" ? await tracker : tracker;
      } catch {
        testTracker = null;
      }

      if (typeof onStart === "function") {
        startedCheck = true;
        try {
          await onStart(checkId, rawArgs, exec, invocationInput);
        } catch {
          // A start observer must not break check execution.
        }
        if (firstCause) {
          return await complete({
            status: firstCause,
            exit_code: null,
            signal: null,
            authorization: "allowed",
            authorization_reason: null,
          });
        }
      }

      let handle;
      try {
        handle = await subprocess.spawn({
          argv: spawnArgv,
          cwd: workdir,
          stdio: { stdin: "ignore", stdout: "pipe", stderr: "pipe" },
          graceMs,
          signal: fusedSignal,
          env,
        });
      } catch (error) {
        if (firstCause) {
          return await complete({
            status: firstCause,
            exit_code: null,
            signal: null,
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        const message = String(error?.message || "");
        if (/\bbwrap:\s+execvp\b/i.test(message)) {
          return await complete({
            status: "spawn_error",
            exit_code: null,
            signal: null,
            output_tail: message,
            log_error: errorCode(error, "ENOENT"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        if (/\bbwrap:/i.test(message) || isSandboxUnavailable(error)) {
          return await complete({
            status: "infrastructure_error",
            exit_code: null,
            signal: null,
            output_tail: message,
            log_error: errorCode(error, "spawn_runner_error"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        if (isSpawnNotFound(error, message)) {
          return await complete({
            status: "spawn_error",
            exit_code: null,
            signal: null,
            output_tail: message,
            log_error: errorCode(error, "ENOENT"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: message,
          log_error: errorCode(error, "spawn_error"),
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      if (!handle || typeof handle !== "object") {
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: "subprocess spawn returned no handle",
          log_error: "spawn_handle_unavailable",
          authorization: "allowed",
          authorization_reason: null,
        });
      }
      processSpawned = true;

      const stdoutStream = handle.stdout ?? null;
      const stderrStream = handle.stderr ?? null;
      const streamEndPromises = [];

      function streamEndPromise(stream) {
        if (!stream || typeof stream.on !== "function") return Promise.resolve();
        return new Promise(resolveStream => {
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            resolveStream();
          };
          try {
            if (stream.readableEnded || stream.destroyed) {
              finish();
              return;
            }
            stream.once("end", finish);
            stream.once("close", finish);
            stream.once("error", finish);
          } catch {
            finish();
          }
        });
      }

      const stdoutDataHandler = chunk => {
        try {
          const bytes = toBuffer(chunk);
          if (bytes.length === 0) return;
          tailBufferHolder.buffer.push(bytes);
          if (writer) writer.write(STDOUT, bytes);
          if (testTracker) feedTestTracker(testTracker, bytes, STDOUT);
        } catch {
          // Stream processing never aborts the check.
        }
      };
      const stderrDataHandler = chunk => {
        try {
          const bytes = toBuffer(chunk);
          if (bytes.length === 0) return;
          tailBufferHolder.buffer.push(bytes);
          stderrCapture.push(bytes);
          if (writer) writer.write(STDERR, bytes);
          if (testTracker) feedTestTracker(testTracker, bytes, STDERR);
        } catch {
          // Stream processing never aborts the check.
        }
      };

      if (stdoutStream && typeof stdoutStream.on === "function") {
        try {
          stdoutStream.on("data", stdoutDataHandler);
        } catch {
          // Ignore streams that cannot emit data.
        }
      }
      if (stderrStream && typeof stderrStream.on === "function") {
        try {
          stderrStream.on("data", stderrDataHandler);
        } catch {
          // Ignore streams that cannot emit data.
        }
      }
      streamEndPromises.push({ stream: stdoutStream, promise: streamEndPromise(stdoutStream) });
      streamEndPromises.push({ stream: stderrStream, promise: streamEndPromise(stderrStream) });

      async function drainStreams() {
        const results = await Promise.all(
          streamEndPromises.map(async entry => ({
            entry,
            result: await settleWithTimeout(entry.promise, graceMs),
          })),
        );
        let complete = true;
        for (const { entry, result } of results) {
          if (result?.settled === true) continue;
          complete = false;
          const stream = entry.stream;
          if (stream && typeof stream.destroy === "function") {
            try {
              stream.destroy();
            } catch {
              // Destroying a stalled stream is best effort.
            }
          }
        }
        return complete;
      }

      let doneOutcome;
      let doneError = null;
      let streamsComplete = true;
      const donePromise = Promise.resolve(handle.done).then(
        value => {
          doneOutcome = value;
          return { kind: "done", value };
        },
        error => {
          doneError = error;
          return { kind: "error", error };
        },
      );
      const race = await Promise.race([
        donePromise,
        abortPromise.then(() => ({ kind: "abort" })),
      ]);

      if (race.kind === "abort") {
        logIncomplete = true;
        const bound = graceMs + 2000;
        const hasTerminate = typeof handle.terminate === "function";
        const hasWaitForExit = typeof handle.waitForExit === "function";
        const terminateWaitPromise = hasTerminate
          ? settleWithTimeout(
            Promise.resolve().then(() => handle.terminate()),
            bound,
          )
          : Promise.resolve({ settled: true });
        const exitWaitPromise = typeof handle.waitForExit === "function"
          ? Promise.resolve().then(() => handle.waitForExit())
          : Promise.resolve({ empty: true });
        const [terminateWait, doneWait, exitWait] = await Promise.all([
          terminateWaitPromise,
          settleWithTimeout(donePromise, bound),
          settleWithTimeout(exitWaitPromise, bound),
        ]);
        if (hasTerminate && !terminateWait.settled) cleanupIncomplete = true;
        if (!doneWait.settled) cleanupIncomplete = true;
        if (hasWaitForExit) {
          if (!exitWait.settled) {
            cleanupIncomplete = true;
          } else if (
            exitWait.value === false ||
            exitWait.value?.empty === false ||
            exitWait.value?.exited === false
          ) {
            cleanupIncomplete = true;
          }
        }
        if (doneWait.settled) {
          if (doneWait.error) {
            doneError = doneWait.error;
          } else if (doneWait.value?.kind === "done") {
            doneOutcome = doneWait.value.value;
          } else if (doneWait.value?.kind === "error") {
            doneError = doneWait.value.error;
          } else {
            doneOutcome = doneWait.value;
          }
        }
        streamsComplete = await drainStreams();
        if (!streamsComplete) {
          cleanupIncomplete = true;
          logIncomplete = true;
        }
      } else if (race.kind === "error") {
        processSettled = true;
        logIncomplete = true;
        stopSignals();
        if (firstCause) {
          return await complete({
            status: firstCause,
            exit_code: null,
            signal: null,
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        const message = String(doneError?.message || "");
        if (isSpawnNotFound(doneError, message)) {
          return await complete({
            status: "spawn_error",
            exit_code: null,
            signal: null,
            output_tail: message,
            log_error: errorCode(doneError, "ENOENT"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        if (/\bbwrap:/i.test(message) || isSandboxUnavailable(doneError)) {
          return await complete({
            status: "infrastructure_error",
            exit_code: null,
            signal: null,
            output_tail: message,
            log_error: errorCode(doneError, "spawn_runner_error"),
            authorization: "allowed",
            authorization_reason: null,
          });
        }
        return await complete({
          status: "infrastructure_error",
          exit_code: null,
          signal: null,
          output_tail: message,
          log_error: errorCode(doneError, "subprocess_error"),
          authorization: "allowed",
          authorization_reason: null,
        });
      } else {
        processSettled = true;
        stopSignals();
        streamsComplete = await drainStreams();
        if (!streamsComplete) {
          cleanupIncomplete = true;
          logIncomplete = true;
        }
      }

      processSettled = true;
      try {
        if (stdoutStream && typeof stdoutStream.removeListener === "function") {
          stdoutStream.removeListener("data", stdoutDataHandler);
        }
        if (stderrStream && typeof stderrStream.removeListener === "function") {
          stderrStream.removeListener("data", stderrDataHandler);
        }
      } catch {
        // Ignore listener cleanup failures.
      }

      const { exitCode, signal } = extractExitValue(doneOutcome, handle);
      testOutcome = await collectTestOutcome(testTracker, exitCode, { completeOutput: streamsComplete !== false });
      const outcome = classifyProcessOutcome({
        firstCause,
        exitCode,
        signal,
        stderrText: stderrCapture.text(),
        confined: confinedMode ? confined : null,
        program,
        testOutcome,
        invocation,
      });
      return await complete({
        status: outcome.status,
        exit_code: outcome.exit_code,
        signal: outcome.signal,
        authorization: outcome.authorization !== undefined ? outcome.authorization : "allowed",
        authorization_reason: outcome.authorization_reason !== undefined
          ? outcome.authorization_reason
          : null,
        eligibility_reason: outcome.eligibility_reason !== undefined
          ? outcome.eligibility_reason
          : (verifierResult.eligibility_reason ?? null),
        zero_tests: testOutcome.zero_tests === null
          ? null
          : (testOutcome.zero_tests === true || outcome.status === "zero_tests"),
        tests_passed: testOutcome.tests_passed,
        tests_failed: testOutcome.tests_failed,
        cleanup_incomplete: cleanupIncomplete,
      });
    } catch (error) {
      if (finished) throw error;
      if (writer) logIncomplete = true;
      return await complete({
        status: "infrastructure_error",
        exit_code: null,
        signal: null,
        output_tail: `check engine error: ${error?.message || error}`,
        log_error: errorCode(error, "internal_error"),
        authorization: "allowed",
        authorization_reason: null,
      });
    }
  }

  async function readCheckLog(rawArgs, exec = {}) {
    if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
      const error = new Error("read_check_log arguments must be an object");
      error.code = "INVALID_ARGS";
      throw error;
    }
    if (typeof rawArgs.check_id !== "string" || rawArgs.check_id.length === 0) {
      const error = new Error("check_id must be a non-empty string");
      error.code = "INVALID_CHECK_ID";
      throw error;
    }
    if (rawArgs.check_id.includes("\0")) {
      const error = new Error("check_id must not contain NUL bytes");
      error.code = "INVALID_CHECK_ID";
      throw error;
    }
    const state = getScopeState(exec, false);
    const record = state
      ? (state.checks.get(rawArgs.check_id) || state.evictedChecks.get(rawArgs.check_id))
      : null;
    if (!record) {
      const error = new Error("check_id was not found in this session scope");
      error.code = "CHECK_NOT_FOUND";
      throw error;
    }
    return readCheckLogSlice({
      record,
      offset_bytes: rawArgs.offset_bytes,
      max_bytes: rawArgs.max_bytes,
      from_end: rawArgs.from_end,
      search: rawArgs.search,
    });
  }

  const runCheckTool = {
    name: "run_check",
    description: RUN_CHECK_TOOL_DESCRIPTION,
    parameters: RUN_CHECK_INPUT_SCHEMA,
    output: {
      schema: RUN_CHECK_OUTPUT_SCHEMA,
      render(_args, value) {
        return [{ type: "text", text: renderCheckValue(value) }];
      },
    },
    async execute(args, run, ...rest) {
      return runCheck(args, run, ...rest);
    },
  };

  const readCheckLogTool = {
    name: "read_check_log",
    description: READ_CHECK_LOG_TOOL_DESCRIPTION,
    parameters: READ_CHECK_LOG_INPUT_SCHEMA,
    output: {
      schema: READ_CHECK_LOG_OUTPUT_SCHEMA,
      render(_args, value) {
        return [{ type: "text", text: renderReadLogValue(value) }];
      },
    },
    async execute(args, run, ...rest) {
      return readCheckLog(args, run, ...rest);
    },
  };

  return {
    runCheckTool,
    readCheckLogTool,
    runCheck,
    readCheckLog,
    renderCheckValue,
    store,
  };
}

function mergeConfinedObject(policy, confinedResult) {
  const base = {};
  const ruleKeys = [
    "runnerFailureRules",
    "runner_failure_rules",
    "fatalSignatures",
    "fatal_signatures",
    "informationalLines",
    "informational_lines",
    "allowedExitCodes",
    "allowed_exit_codes",
    "denialSignatures",
    "denial_signatures",
    "denialSignature",
  ];
  const copyRuleKeys = (source) => {
    if (!source || typeof source !== "object" || Array.isArray(source)) return;
    for (const key of ruleKeys) {
      if (source[key] !== undefined) base[key] = source[key];
    }
  };
  if (policy && typeof policy === "object") {
    copyRuleKeys(policy);
    if (policy.confined && typeof policy.confined === "object") {
      copyRuleKeys(policy.confined);
    }
  }
  if (confinedResult && typeof confinedResult === "object" && !Array.isArray(confinedResult)) {
    if (confinedResult.rules && typeof confinedResult.rules === "object") {
      copyRuleKeys(confinedResult.rules);
    }
    if (confinedResult.confined && typeof confinedResult.confined === "object") {
      copyRuleKeys(confinedResult.confined);
    }
    copyRuleKeys(confinedResult);
  }
  return base;
}
