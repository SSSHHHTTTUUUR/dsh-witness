import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs, {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  realpathSync, rmSync, statSync, symlinkSync, writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import {
  CHECK_STATUSES,
  DEFAULT_GRACE_MS,
  DEFAULT_MAX_CHECKS_PER_RUN,
  DEFAULT_MAX_LOG_BYTES,
  DEFAULT_MAX_RUN_BYTES,
  DEFAULT_MAX_TOTAL_RUNS,
  DEFAULT_TAIL_BYTES,
  DEFAULT_TIMEOUT_MS,
  MAX_TAIL_BYTES,
  MAX_TIMEOUT_MS,
  classifyProcessOutcome,
  createBoundedStderrCapture,
  createBoundedTailBuffer,
  createCheckLogWriter,
  createCheckRuntime,
  readCheckLogSlice,
  renderCheckValue,
  resolveCheckLogRoot,
  safeUtf8Slice,
  safeUtf8Tail,
  validatePrivateDir,
} from "../witness-check.mjs";

function makeTempDir(t, prefix = "witness-check-test-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => {
    try {
      chmodSync(dir, 0o700);
    } catch {
      // Directory may already be gone.
    }
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best effort cleanup.
    }
  });
  return dir;
}

function makePrivateSubdir(parent, name) {
  const path = join(parent, name);
  mkdirSync(path, { mode: 0o700 });
  chmodSync(path, 0o700);
  return path;
}

function makeRealSpawn(calls, onSpawn) {
  return function spawnHandle(options) {
    calls.spawn.push(options);
    if (typeof onSpawn === "function") {
      const custom = onSpawn(options, calls);
      if (custom) return custom;
    }
    const [command, ...args] = options.argv;
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let exited = false;
    let exitResult = null;
    const done = new Promise((resolveDone, rejectDone) => {
      child.once("error", rejectDone);
      child.once("exit", (code, signal) => {
        exited = true;
        exitResult = { exitCode: code, signal };
        resolveDone(exitResult);
      });
    });
    done.catch(() => {});
    return {
      stdout: child.stdout,
      stderr: child.stderr,
      done,
      terminate() {
        calls.terminate = (calls.terminate || 0) + 1;
        if (!exited) {
          try {
            child.kill("SIGTERM");
          } catch {
            // The child may already have exited.
          }
        }
      },
      waitForExit() {
        return done;
      },
    };
  };
}

function makeHarness(t, options = {}) {
  const root = makeTempDir(t, "witness-check-rt-");
  const workspace = makePrivateSubdir(root, "workspace");
  const logRoot = options.logRoot !== undefined ? options.logRoot : join(root, "logs");
  const policy = {
    mode: "workspace-write",
    workspaceRoot: workspace,
    ...(options.policy || {}),
  };
  const calls = {
    confine: [],
    resolvePolicy: [],
    resolveExecutable: [],
    spawn: [],
    terminate: 0,
    services: [],
  };
  const services = {
    sandboxPolicy: {
      resolve(scope) {
        calls.resolvePolicy.push(scope);
        return typeof options.resolvePolicy === "function"
          ? options.resolvePolicy(scope)
          : policy;
      },
    },
    sandbox: {
      confine(argv, policyArg, signal) {
        calls.confine.push({ argv: [...argv], policy: policyArg, signal });
        return typeof options.confine === "function"
          ? options.confine(argv, policyArg, signal)
          : argv;
      },
    },
    subprocess: {
      resolveExecutable:
        options.resolveExecutable === null
          ? undefined
          : async (program, env, signal) => {
              calls.resolveExecutable.push({ program, env, signal });
              if (typeof options.resolveExecutable === "function") {
                return options.resolveExecutable(program, env, signal);
              }
              return program;
            },
      spawn: options.spawn || makeRealSpawn(calls, options.onSpawn),
    },
  };
  if (services.subprocess.resolveExecutable === undefined) {
    delete services.subprocess.resolveExecutable;
  }
  if (options.workingDirectory !== undefined) {
    services.workingDirectory = options.workingDirectory;
  }
  if (options.shellEnv !== undefined) services.shellEnv = options.shellEnv;
  if (options.shell !== undefined) services.shell = options.shell;
  for (const [name, service] of Object.entries(options.services || {})) {
    services[name] = service;
  }
  for (const name of options.omit || []) delete services[name];
  const ctx = {
    get(name) {
      calls.services.push(name);
      return services[name];
    },
  };
  const runtime = createCheckRuntime({
    ctx,
    verifier: options.verifier,
    authorize: options.authorize,
    getRevision: options.getRevision,
    onStart: options.onStart,
    onAbort: options.onAbort,
    onResult: options.onResult,
    logRoot,
    limits: options.limits,
  });
  return {
    root,
    workspace,
    logRoot,
    policy,
    calls,
    runtime,
    services,
    exec: options.exec || { agent: { id: "agent-1", session: { id: "session-1" } } },
  };
}

function makeRecord(runDir, checkId = "slice-record") {
  const logPath = join(runDir, `${checkId}.log`);
  return {
    check_id: checkId,
    run_dir: runDir,
    log_path: logPath,
    log_status: "complete",
    log_complete: true,
  };
}

test("constants expose the documented defaults and status vocabulary", () => {
  assert.equal(DEFAULT_TIMEOUT_MS, 120_000);
  assert.equal(MAX_TIMEOUT_MS, 600_000);
  assert.equal(DEFAULT_GRACE_MS, 3_000);
  assert.equal(DEFAULT_TAIL_BYTES, 8192);
  assert.equal(MAX_TAIL_BYTES, 16384);
  assert.equal(DEFAULT_MAX_LOG_BYTES, 16 * 1024 * 1024);
  assert.equal(DEFAULT_MAX_RUN_BYTES, 128 * 1024 * 1024);
  assert.equal(DEFAULT_MAX_TOTAL_RUNS, 20);
  assert.equal(DEFAULT_MAX_CHECKS_PER_RUN, 200);
  assert.deepEqual(CHECK_STATUSES, [
    "passed", "failed", "signaled", "timeout", "cancelled",
    "spawn_error", "denied", "infrastructure_error", "zero_tests",
  ]);
});

test("safeUtf8Tail never splits valid UTF-8 and decodes invalid bytes safely", () => {
  const text = "alpha-é-€-🚀-omega";
  const raw = Buffer.from(text, "utf8");
  for (let max = 1; max <= raw.length + 2; max += 1) {
    const out = safeUtf8Tail(raw, max);
    assert.equal(out.text.includes("\uFFFD"), false, `unexpected replacement at max=${max}`);
    assert.equal(text.endsWith(out.text), true, `tail mismatch at max=${max}`);
    assert.equal(out.truncated, raw.length > max);
  }
  assert.equal(
    safeUtf8Tail(new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength), 10).text,
    safeUtf8Tail(raw, 10).text,
  );
  assert.deepEqual(safeUtf8Tail(Buffer.alloc(0), 10), { text: "", truncated: false });
  assert.deepEqual(safeUtf8Tail(Buffer.from("abc"), 0), { text: "", truncated: true });
  const invalid = Buffer.from([0x61, 0xff, 0xfe, 0x62, 0xe2, 0x82]);
  assert.equal(safeUtf8Tail(invalid, invalid.length).text, "a\uFFFD\uFFFDb\uFFFD");
  assert.doesNotThrow(() => safeUtf8Tail(invalid, 1));
  assert.doesNotThrow(() => safeUtf8Tail(invalid, 3));
  assert.equal(safeUtf8Tail(Buffer.from([0xe0, 0x61]), 2).text.includes("\uFFFD"), true);
});

test("safeUtf8Slice adjusts both boundaries without splitting UTF-8", () => {
  const text = "hé€llo🚀!";
  const raw = Buffer.from(text, "utf8");
  for (let start = 0; start <= raw.length; start += 1) {
    for (let end = start; end <= raw.length; end += 1) {
      const out = safeUtf8Slice(raw, start, end);
      assert.equal(out.text.includes("\uFFFD"), false, `start=${start} end=${end}`);
      assert.ok(out.startByte >= start && out.startByte <= end);
      assert.ok(out.endByte >= out.startByte && out.endByte <= end);
      assert.equal(out.text, raw.toString("utf8", out.startByte, out.endByte));
    }
  }
  const french = Buffer.from("aébc", "utf8");
  assert.deepEqual(safeUtf8Slice(french, 2, 4), { text: "b", startByte: 3, endByte: 4 });
  assert.deepEqual(safeUtf8Slice(french, 0, 2), { text: "a", startByte: 0, endByte: 1 });
  assert.deepEqual(safeUtf8Slice(french, 1, 3), { text: "é", startByte: 1, endByte: 3 });
  assert.deepEqual(safeUtf8Slice(french, 10, 20), { text: "", startByte: 5, endByte: 5 });
  const invalid = Buffer.from([0x61, 0xff, 0x62]);
  assert.equal(safeUtf8Slice(invalid, 0, 3).text, "a\uFFFDb");
});

test("createBoundedTailBuffer retains only the bounded raw tail and counts all bytes", () => {
  const buffer = createBoundedTailBuffer(8);
  assert.deepEqual(buffer.read(), { text: "", truncated: false, bytes: 0 });
  assert.equal(buffer.totalBytes(), 0);
  buffer.push(Buffer.from("abc"));
  buffer.push(new Uint8Array([100, 101]));
  assert.equal(buffer.totalBytes(), 5);
  let out = buffer.read();
  assert.deepEqual(out, { text: "abcde", truncated: false, bytes: 5 });
  assert.equal(buffer.readRaw().toString("utf8"), "abcde");
  const huge = Buffer.alloc(1024 * 1024, 0x61);
  huge[huge.length - 4] = 0x7a;
  buffer.push(huge);
  assert.equal(buffer.totalBytes(), 5 + huge.length);
  out = buffer.read();
  assert.equal(out.bytes, 8);
  assert.equal(out.truncated, true);
  assert.equal(out.text, "aaaazaaa");
  assert.equal(buffer.readRaw().length, 8);
  buffer.push(Buffer.from("é".repeat(10)));
  const utf = buffer.read();
  assert.equal(utf.truncated, true);
  assert.equal(utf.text.includes("\uFFFD"), false);
  assert.ok(Buffer.byteLength(utf.text) <= 8);
});

test("createBoundedStderrCapture keeps head and tail signatures across huge stderr", () => {
  const capture = createBoundedStderrCapture(64, 64);
  capture.push(Buffer.from("bwrap: fatal head line\n"));
  capture.push(Buffer.alloc(1024 * 1024, 0x78));
  capture.push(Buffer.from("\nPermission denied tail\n"));
  const text = capture.text();
  assert.match(text, /bwrap: fatal head line/);
  assert.match(text, /Permission denied tail/);
  assert.equal(text.includes("x".repeat(100)), false);
  assert.equal(capture.totalBytes(), 1024 * 1024 + "bwrap: fatal head line\n\nPermission denied tail\n".length);
  const short = createBoundedStderrCapture(8, 8);
  short.push(Buffer.from("abcdefgh"));
  assert.equal(short.text(), "abcdefgh");
  const overlap = createBoundedStderrCapture(4, 4);
  overlap.push(Buffer.from("ab"));
  overlap.push(Buffer.from("cdef"));
  overlap.push(Buffer.from("gh"));
  assert.equal(overlap.text(), "abcdefgh");
  const empty = createBoundedStderrCapture();
  assert.equal(empty.text(), "");
});

test("validatePrivateDir enforces absolute, NUL-free, symlink-free private directories", (t) => {
  const base = makeTempDir(t);
  assert.equal(validatePrivateDir(base), base);
  assert.throws(() => validatePrivateDir("relative/path", { create: true }), /absolute/);
  assert.throws(() => validatePrivateDir(`${base}\0bad`), /NUL/);
  assert.throws(() => validatePrivateDir(`${base}/../${base.split("/").pop()}`), /parent/);
  const fresh = join(base, "nested", "private");
  assert.equal(validatePrivateDir(fresh, { create: true }), fresh);
  assert.equal(statSync(fresh).mode & 0o777, 0o700);
  chmodSync(fresh, 0o755);
  assert.throws(() => validatePrivateDir(fresh), /permissions/);
  chmodSync(fresh, 0o700);
  const link = join(base, "link");
  symlinkSync(fresh, link);
  assert.throws(() => validatePrivateDir(link), /symlink/);
  const file = join(base, "plain-file");
  writeFileSync(file, "x", { mode: 0o600 });
  assert.throws(() => validatePrivateDir(file), /not a directory/);
});

test("resolveCheckLogRoot validates explicit env strictly and falls back only when unset", (t) => {
  const base = makeTempDir(t);
  const configured = join(base, "explicit");
  const good = resolveCheckLogRoot({ DSH_WITNESS_CHECK_LOG_DIR: configured });
  assert.equal(good.root, configured);
  assert.equal(good.error, null);
  assert.equal(statSync(configured).mode & 0o777, 0o700);
  const relative = resolveCheckLogRoot({ DSH_WITNESS_CHECK_LOG_DIR: "relative/logs" });
  assert.equal(relative.root, null);
  assert.equal(typeof relative.error, "string");
  assert.ok(relative.error.length > 0);
  const nul = resolveCheckLogRoot({ DSH_WITNESS_CHECK_LOG_DIR: `${configured}\0bad` });
  assert.equal(nul.root, null);
  assert.equal(typeof nul.error, "string");
  const badMode = join(base, "bad-mode");
  mkdirSync(badMode, { mode: 0o755 });
  chmodSync(badMode, 0o755);
  const bad = resolveCheckLogRoot({ DSH_WITNESS_CHECK_LOG_DIR: badMode });
  assert.equal(bad.root, null);
  assert.equal(typeof bad.error, "string");
  const link = join(base, "root-link");
  symlinkSync(configured, link);
  const linked = resolveCheckLogRoot({ DSH_WITNESS_CHECK_LOG_DIR: link });
  assert.equal(linked.root, null);
});

test("createCheckLogWriter frames streams with 0600 mode and separate raw/log byte counts", (t) => {
  const runDir = makeTempDir(t);
  const writer = createCheckLogWriter({
    runDir,
    checkId: "check-1",
    limits: { maxLogBytes: 8192, maxRunBytes: 8192 },
  });
  assert.equal(writer.log_path, join(runDir, "check-1.log"));
  writer.write("stdout", Buffer.from("hello\n"));
  writer.write("stderr", Buffer.from("warn\n"));
  writer.write("stderr", Buffer.from("again\n"));
  writer.write("stdout", Buffer.from("tail\n"));
  assert.equal(statSync(writer.log_path).mode & 0o777, 0o600);
  assert.equal(writer.log_status, "complete");
  assert.equal(writer.log_complete, false);
  writer.close();
  const content = readFileSync(writer.log_path, "utf8");
  assert.equal(content, "hello\n[stderr] warn\n[stderr] again\ntail\n");
  assert.equal(writer.output_bytes, Buffer.byteLength("hello\nwarn\nagain\ntail\n"));
  assert.equal(writer.log_bytes, Buffer.byteLength(content));
  assert.equal(writer.log_status, "complete");
  assert.equal(writer.log_complete, true);
  assert.equal(writer.log_truncated, false);
  assert.equal(writer.log_error, null);
  writer.close();
  writer.write("stdout", Buffer.from("ignored after close"));
  assert.equal(writer.output_bytes, Buffer.byteLength("hello\nwarn\nagain\ntail\n"));
  assert.equal(writer.log_bytes, Buffer.byteLength(content));
});

test("createCheckLogWriter stops cleanly at maxLogBytes and shared maxRunBytes caps", (t) => {
  const runDir = makeTempDir(t);
  const perCheck = createCheckLogWriter({
    runDir,
    checkId: "cap-check",
    limits: { maxLogBytes: 7, maxRunBytes: 1000 },
  });
  perCheck.write("stdout", Buffer.from("0123456789"));
  perCheck.close();
  assert.equal(perCheck.log_bytes, 7);
  assert.equal(perCheck.output_bytes, 10);
  assert.equal(perCheck.log_status, "truncated");
  assert.equal(perCheck.log_truncated, true);
  assert.equal(perCheck.log_complete, false);
  assert.equal(perCheck.log_error, null);
  assert.equal(readFileSync(perCheck.log_path, "utf8"), "0123456");
  assert.equal(statSync(perCheck.log_path).size, 7);

  const tracker = {
    used: 0,
    remainingBytes(max) {
      return Math.max(0, max - this.used);
    },
    addBytes(count) {
      this.used += count;
    },
  };
  const first = createCheckLogWriter({
    runDir,
    checkId: "run-first",
    limits: { maxLogBytes: 100, maxRunBytes: 10 },
    runTracker: tracker,
  });
  first.write("stdout", Buffer.from("123456"));
  first.close();
  assert.equal(first.log_bytes, 6);
  assert.equal(first.log_status, "complete");
  assert.equal(first.log_complete, true);
  const second = createCheckLogWriter({
    runDir,
    checkId: "run-second",
    limits: { maxLogBytes: 100, maxRunBytes: 10 },
    runTracker: tracker,
  });
  second.write("stdout", Buffer.from("abcdefghij"));
  second.close();
  assert.equal(second.log_bytes, 4);
  assert.equal(second.output_bytes, 10);
  assert.equal(second.log_status, "truncated");
  assert.equal(second.log_truncated, true);
  assert.equal(second.log_complete, false);
  assert.equal(readFileSync(second.log_path, "utf8"), "abcd");
});

test("createCheckLogWriter degrades on open failures, symlinks, and unwritable dirs", (t) => {
  const runDir = makeTempDir(t);
  const targetDir = makeTempDir(t);
  const targetFile = join(targetDir, "secret.log");
  writeFileSync(targetFile, "secret", { mode: 0o600 });
  symlinkSync(targetFile, join(runDir, "linked.log"));
  const symlinkWriter = createCheckLogWriter({ runDir, checkId: "linked" });
  assert.equal(symlinkWriter.log_path, null);
  assert.equal(symlinkWriter.log_status, "unavailable");
  assert.equal(symlinkWriter.log_complete, false);
  assert.equal(symlinkWriter.log_truncated, false);
  assert.ok(symlinkWriter.log_error);
  assert.doesNotThrow(() => symlinkWriter.write("stdout", Buffer.from("x")));
  assert.equal(symlinkWriter.output_bytes, 1);
  assert.doesNotThrow(() => symlinkWriter.close());
  assert.equal(readFileSync(targetFile, "utf8"), "secret");

  writeFileSync(join(runDir, "exists.log"), "old", { mode: 0o600 });
  const existsWriter = createCheckLogWriter({ runDir, checkId: "exists" });
  assert.equal(existsWriter.log_path, null);
  assert.equal(existsWriter.log_status, "unavailable");
  assert.equal(existsWriter.log_error, "EEXIST");

  const symlinkDir = join(runDir, "symdir");
  symlinkSync(targetDir, symlinkDir);
  const symDirWriter = createCheckLogWriter({ runDir: symlinkDir, checkId: "x" });
  assert.equal(symDirWriter.log_path, null);
  assert.equal(symDirWriter.log_status, "unavailable");
  assert.equal(symDirWriter.log_error, "ELOOP");

  const missingWriter = createCheckLogWriter({ runDir: join(runDir, "missing"), checkId: "x" });
  assert.equal(missingWriter.log_path, null);
  assert.equal(missingWriter.log_status, "unavailable");
  assert.equal(missingWriter.log_error, "ENOENT");

  const lockedDir = makePrivateSubdir(runDir, "locked");
  chmodSync(lockedDir, 0o500);
  t.after(() => {
    try {
      chmodSync(lockedDir, 0o700);
    } catch {
      // Ignore cleanup failure.
    }
  });
  if (typeof process.geteuid !== "function" || process.geteuid() !== 0) {
    const lockedWriter = createCheckLogWriter({ runDir: lockedDir, checkId: "x" });
    assert.equal(lockedWriter.log_path, null);
    assert.equal(lockedWriter.log_status, "unavailable");
    assert.equal(lockedWriter.log_error, "EACCES");
  }
});

test("createCheckLogWriter preserves a partial file and reports write_error on write failure", (t) => {
  const runDir = makeTempDir(t);
  const originalWriteSync = fs.writeSync;
  let calls = 0;
  const restore = () => {
    fs.writeSync = originalWriteSync;
    syncBuiltinESMExports();
  };
  t.after(restore);
  fs.writeSync = (fd, buffer, offset, length) => {
    calls += 1;
    if (calls === 1) return originalWriteSync(fd, buffer, offset, Math.min(3, length));
    const error = new Error("no space left on device");
    error.code = "ENOSPC";
    throw error;
  };
  syncBuiltinESMExports();
  let writer;
  try {
    writer = createCheckLogWriter({ runDir, checkId: "write-error" });
    assert.doesNotThrow(() => writer.write("stdout", Buffer.from("hello world")));
    assert.doesNotThrow(() => writer.close());
  } finally {
    restore();
  }
  assert.equal(writer.log_status, "write_error");
  assert.equal(writer.log_error, "ENOSPC");
  assert.equal(writer.log_complete, false);
  assert.equal(writer.log_truncated, true);
  assert.equal(writer.log_bytes, 3);
  assert.equal(writer.output_bytes, 11);
  assert.ok(writer.log_path);
  assert.equal(readFileSync(writer.log_path, "utf8"), "hel");
});

test("readCheckLogSlice supports forward, from_end, offset, and bounded search", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "slice");
  const text = "line-0\nline-1 needle\nline-2\nline-3 needle\nline-4\n";
  writeFileSync(record.log_path, text, { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  const total = Buffer.byteLength(text);
  const first = readCheckLogSlice({ record, offset_bytes: 0, max_bytes: 10 });
  assert.equal(first.content, text.slice(0, 10));
  assert.equal(first.offset_bytes, 0);
  assert.equal(first.next_offset_bytes, 10);
  assert.equal(first.total_log_bytes, total);
  assert.equal(first.eof, false);
  assert.equal(first.truncated, true);
  assert.equal(first.log_complete, true);
  assert.equal(first.log_status, "complete");
  const second = readCheckLogSlice({
    record,
    offset_bytes: first.next_offset_bytes,
    max_bytes: 100000,
  });
  assert.equal(first.content + second.content, text);
  assert.equal(second.eof, true);
  assert.equal(second.truncated, false);
  assert.equal(second.next_offset_bytes, total);
  const end = readCheckLogSlice({ record, from_end: true, max_bytes: 9 });
  assert.equal(end.content, text.slice(-9));
  assert.equal(end.eof, true);
  assert.equal(end.truncated, true);
  assert.equal(end.next_offset_bytes, total);
  const allEnd = readCheckLogSlice({ record, from_end: true, max_bytes: 1000 });
  assert.equal(allEnd.content, text);
  assert.equal(allEnd.truncated, false);
  const pastEnd = readCheckLogSlice({ record, offset_bytes: total + 10, max_bytes: 10 });
  assert.equal(pastEnd.content, "");
  assert.equal(pastEnd.eof, true);
  assert.equal(pastEnd.truncated, false);

  const search = readCheckLogSlice({ record, search: "needle" });
  assert.equal(search.content, `${Buffer.byteLength("line-0\n")}: line-1 needle\n28: line-3 needle\n`);
  assert.equal(search.eof, true);
  assert.equal(search.truncated, false);
  const bounded = readCheckLogSlice({ record, search: "needle", max_bytes: 20 });
  assert.ok(Buffer.byteLength(bounded.content) <= 20);
  assert.equal(bounded.truncated, true);
  assert.equal(bounded.eof, false);
  const none = readCheckLogSlice({ record, search: "absent" });
  assert.equal(none.content, "");
  assert.equal(none.eof, true);
  assert.equal(none.truncated, false);
  assert.equal(MAX_TAIL_BYTES, 16384);
});

test("readCheckLogSlice is bounded on large files and searches across chunk boundaries", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "large");
  const lineCount = 8000;
  const lines = [];
  for (let i = 0; i < lineCount; i += 1) {
    lines.push(`row ${i}${i === 4200 ? " NEEDLE" : ""}`);
  }
  const text = `${lines.join("\n")}\n`;
  writeFileSync(record.log_path, text, { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  assert.ok(Buffer.byteLength(text) > 64 * 1024);
  const found = readCheckLogSlice({ record, search: "NEEDLE", max_bytes: 128 });
  assert.equal(found.eof, true);
  assert.match(found.content, /row 4200 NEEDLE/);
  assert.ok(Buffer.byteLength(found.content) <= 128);

  const hugeLine = `${"x".repeat(150000)}NEEDLE${"y".repeat(50000)}\n`;
  const hugePath = join(runDir, "huge.log");
  writeFileSync(hugePath, hugeLine, { mode: 0o600 });
  chmodSync(hugePath, 0o600);
  const huge = readCheckLogSlice({
    record: { ...record, check_id: "huge", log_path: hugePath },
    search: "NEEDLE",
    max_bytes: 100,
  });
  assert.equal(Buffer.byteLength(huge.content), 100);
  assert.equal(huge.truncated, true);
  assert.equal(huge.eof, true);
  assert.match(huge.content, /^0: /);

  const boundaryLine = `${"a".repeat(65534)}NEEDLE-token${"b".repeat(200)}\n`;
  const boundaryPath = join(runDir, "boundary.log");
  writeFileSync(boundaryPath, boundaryLine, { mode: 0o600 });
  chmodSync(boundaryPath, 0o600);
  const boundary = readCheckLogSlice({
    record: { ...record, check_id: "boundary", log_path: boundaryPath },
    search: "NEEDLE-token",
    max_bytes: 64,
  });
  assert.equal(boundary.eof, true);
  assert.equal(boundary.truncated, true);
  assert.match(boundary.content, /^0: /);
});

test("readCheckLogSlice rejects symlinks, escaped paths, public files, and hardlinks", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "valid");
  writeFileSync(record.log_path, "valid content", { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  assert.equal(readCheckLogSlice({ record }).content, "valid content");

  const otherDir = makeTempDir(t);
  const otherFile = join(otherDir, "secret.log");
  writeFileSync(otherFile, "secret", { mode: 0o600 });
  chmodSync(otherFile, 0o600);
  const linkPath = join(runDir, "link.log");
  symlinkSync(otherFile, linkPath);
  assert.throws(
    () => readCheckLogSlice({ record: { ...record, log_path: linkPath } }),
    error => error.code === "UNSAFE_LOG_PATH",
  );
  assert.throws(
    () => readCheckLogSlice({ record: { ...record, log_path: otherFile } }),
    error => error.code === "UNSAFE_LOG_PATH",
  );
  assert.throws(
    () => readCheckLogSlice({
      record: { ...record, run_dir: runDir, log_path: join(runDir, "..", "escape.log") },
    }),
    error => error.code === "UNSAFE_LOG_PATH",
  );
  chmodSync(record.log_path, 0o644);
  assert.throws(
    () => readCheckLogSlice({ record }),
    error => error.code === "UNSAFE_LOG_FILE",
  );
  chmodSync(record.log_path, 0o600);
  const hardlinkPath = join(runDir, "hard.log");
  try {
    fs.linkSync(record.log_path, hardlinkPath);
    assert.throws(
      () => readCheckLogSlice({ record: { ...record, log_path: hardlinkPath } }),
      error => error.code === "UNSAFE_LOG_FILE",
    );
  } catch (error) {
    if (error?.code !== "EPERM" && error?.code !== "EXDEV" && error?.code !== "ENOTSUP") {
      throw error;
    }
  }

  const missing = readCheckLogSlice({
    record: { ...record, log_path: join(runDir, "missing.log") },
  });
  assert.equal(missing.content, "");
  assert.equal(missing.eof, true);
  assert.equal(missing.log_status, "evicted");
  const evicted = readCheckLogSlice({
    record: { ...record, log_status: "evicted", log_path: null },
  });
  assert.equal(evicted.log_status, "evicted");
  assert.equal(evicted.content, "");
  const unavailable = readCheckLogSlice({
    record: { ...record, log_status: "unavailable", log_path: null },
  });
  assert.equal(unavailable.log_status, "unavailable");
});

test("readCheckLogSlice preserves UTF-8 boundaries across forward and tail reads", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "utf8");
  const text = "é🚀abcé".repeat(30);
  const raw = Buffer.from(text, "utf8");
  writeFileSync(record.log_path, raw, { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  const end = readCheckLogSlice({ record, from_end: true, max_bytes: 17 });
  assert.equal(end.content.includes("\uFFFD"), false);
  assert.equal(text.endsWith(end.content), true);
  assert.ok(Buffer.byteLength(end.content) <= 17);
  assert.equal(end.truncated, true);
  let cursor = 0;
  let rebuilt = "";
  for (let i = 0; i < 200; i += 1) {
    const slice = readCheckLogSlice({ record, offset_bytes: cursor, max_bytes: 17 });
    assert.equal(slice.content.includes("\uFFFD"), false);
    rebuilt += slice.content;
    if (slice.eof) break;
    assert.ok(slice.next_offset_bytes > cursor);
    cursor = slice.next_offset_bytes;
  }
  assert.equal(rebuilt, text);
  const invalid = Buffer.from([0x61, 0xff, 0xfe, 0x62]);
  const invalidPath = join(runDir, "invalid.log");
  writeFileSync(invalidPath, invalid, { mode: 0o600 });
  chmodSync(invalidPath, 0o600);
  const invalidRead = readCheckLogSlice({
    record: { ...record, check_id: "invalid", log_path: invalidPath },
    from_end: true,
    max_bytes: 4,
  });
  assert.equal(invalidRead.content, "a\uFFFD\uFFFDb");
});

test("classifyProcessOutcome honors timeout, cancel, runner, signal, denial, and test precedence", () => {
  assert.deepEqual(
    classifyProcessOutcome({ firstCause: "timeout", exitCode: 0, signal: "SIGTERM" }),
    { status: "timeout", exit_code: null, signal: "SIGTERM" },
  );
  assert.deepEqual(
    classifyProcessOutcome({ firstCause: "timeout", exitCode: 0, signal: null }),
    { status: "timeout", exit_code: null, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({ firstCause: "cancelled", exitCode: 0, signal: null }),
    { status: "cancelled", exit_code: null, signal: null },
  );
  const confined = {
    runnerFailureRules: [
      {
        fatalSignatures: [/^bwrap:/i],
        informationalLines: ["bwrap: information"],
        allowedExitCodes: [1],
      },
    ],
    denialSignatures: [/Permission denied/i],
  };
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 1,
      stderrText: "bwrap: information\nbwrap: Creating namespace failed\n",
      confined,
    }),
    {
      status: "infrastructure_error",
      exit_code: 1,
      signal: null,
      detail: "bwrap: Creating namespace failed",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 1,
      stderrText: "BWRAP: EXECVP missing: No such file or directory\n",
      confined,
    }),
    {
      status: "spawn_error",
      exit_code: 1,
      signal: null,
      detail: "BWRAP: EXECVP missing: No such file or directory",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 1,
      stderrText: "bwrap: information\n",
      confined,
    }),
    { status: "failed", exit_code: 1, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 2,
      stderrText: "bwrap: Creating namespace failed\n",
      confined,
    }),
    {
      status: "infrastructure_error",
      exit_code: 2,
      signal: null,
      detail: "bwrap: Creating namespace failed",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 1,
      stderrText: "bwrap: Creating namespace failed\n",
      confined: null,
    }),
    { status: "failed", exit_code: 1, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: null,
      signal: "SIGKILL",
      stderrText: "Permission denied",
      confined,
    }),
    { status: "signaled", exit_code: null, signal: "SIGKILL" },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 1,
      stderrText: "Permission denied\n",
      confined,
    }),
    {
      status: "denied",
      exit_code: 1,
      signal: null,
      authorization: "denied",
      authorization_reason: "sandbox_denied",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 3,
      testOutcome: { zero_tests: true, reason: "no tests ran" },
      invocation: { test_runner: "node-test" },
    }),
    {
      status: "zero_tests",
      exit_code: 3,
      signal: null,
      eligibility_reason: "no tests ran",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 0,
      invocation: { test_runner: "node-test" },
    }),
    {
      status: "zero_tests",
      exit_code: 0,
      signal: null,
      eligibility_reason: "zero_tests",
    },
  );
  assert.deepEqual(
    classifyProcessOutcome({
      exitCode: 0,
      testOutcome: { zero_tests: false },
      invocation: { test_runner: "node-test" },
    }),
    { status: "passed", exit_code: 0, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({ exitCode: 0 }),
    { status: "passed", exit_code: 0, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({ exitCode: 4 }),
    { status: "failed", exit_code: 4, signal: null },
  );
  assert.deepEqual(
    classifyProcessOutcome({ exitCode: null, signal: null }),
    { status: "failed", exit_code: null, signal: null },
  );
});

test("run_check runs real subprocesses with native codes, signals, env, and logs", async (t) => {
  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    shellEnv: {
      collect(exec) {
        assert.equal(exec, h.exec);
        return { CUSTOM_CHECK_FLAG: "yes" };
      },
    },
  });
  const script = "console.log(process.env.NO_COLOR, process.env.TERM, process.env.PAGER, process.env.GIT_PAGER, process.env.CUSTOM_CHECK_FLAG)";
  const result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", script] },
    h.exec,
  );
  assert.equal(result.check_seq, 1);
  assert.equal(result.status, "passed");
  assert.equal(result.exit_code, 0);
  assert.equal(result.signal, null);
  assert.equal(result.output_tail, "1 dumb cat cat yes\n");
  assert.equal(result.output_bytes, Buffer.byteLength("1 dumb cat cat yes\n"));
  assert.equal(result.truncated, false);
  assert.equal(result.log_status, "complete");
  assert.equal(result.log_complete, true);
  assert.equal(result.log_truncated, false);
  assert.equal(result.log_error, null);
  assert.ok(result.log_path.startsWith(h.logRoot));
  assert.equal(statSync(result.log_path).mode & 0o777, 0o600);
  assert.equal(statSync(dirname(result.log_path)).mode & 0o777, 0o700);
  assert.equal(readFileSync(result.log_path, "utf8"), "1 dumb cat cat yes\n");
  assert.equal(result.log_bytes, result.output_bytes);
  assert.equal(result.verifier_kind, "unknown");
  assert.equal(result.verification_scope, "non_proof");
  assert.equal(result.proof_eligible, false);
  assert.equal(result.eligibility_reason, null);
  assert.equal(result.freshness, "fresh");
  assert.equal(result.invalidation_reason, null);
  assert.equal(result.start_revision, 0);
  assert.equal(result.end_revision, 0);
  assert.equal(result.workspace_revision, 0);
  assert.deepEqual(result.normalized_invocation, {
    program: process.execPath,
    args: ["-e", script],
  });
  assert.equal(result.workdir, h.workspace);
  assert.equal(result.sandbox_mode, "workspace-write");
  assert.equal(result.authorization, "allowed");
  assert.equal(result.authorization_reason, null);
  assert.equal(result.zero_tests, false);
  assert.equal(result.tests_passed, null);
  assert.equal(result.tests_failed, null);
  assert.equal(result.cleanup_incomplete, false);
  assert.equal(h.calls.resolvePolicy.length, 1);
  assert.deepEqual(h.calls.resolvePolicy[0], { session: h.exec.agent.session });
  assert.equal(h.calls.confine.length, 1);
  assert.deepEqual(h.calls.confine[0].argv, [process.execPath, "-e", script]);
  assert.equal(h.calls.spawn.length, 1);
  const spawnCall = h.calls.spawn[0];
  assert.equal(spawnCall.cwd, h.workspace);
  assert.equal(spawnCall.env.NO_COLOR, "1");
  assert.equal(spawnCall.env.TERM, "dumb");
  assert.equal(spawnCall.env.PAGER, "cat");
  assert.equal(spawnCall.env.GIT_PAGER, "cat");
  assert.equal(spawnCall.env.CUSTOM_CHECK_FLAG, "yes");
  assert.deepEqual(spawnCall.stdio, { stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  assert.equal(typeof spawnCall.graceMs, "number");
  assert.ok(spawnCall.signal instanceof AbortSignal);

  const failed = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.error('bad');process.exit(7)"] },
    h.exec,
  );
  assert.equal(failed.check_seq, 2);
  assert.notEqual(failed.check_id, result.check_id);
  assert.equal(failed.status, "failed");
  assert.equal(failed.exit_code, 7);
  assert.equal(failed.signal, null);
  assert.match(failed.output_tail, /bad/);
  assert.equal(failed.log_status, "complete");

  const signaled = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.kill(process.pid, 'SIGKILL')"] },
    h.exec,
  );
  assert.equal(signaled.status, "signaled");
  assert.equal(signaled.exit_code, null);
  assert.equal(signaled.signal, "SIGKILL");

  const empty = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", ""] },
    h.exec,
  );
  assert.equal(empty.status, "passed");
  assert.equal(empty.exit_code, 0);
  assert.equal(empty.output_tail, "");
  assert.equal(empty.output_bytes, 0);
  assert.equal(empty.truncated, false);
  assert.equal(empty.log_bytes, 0);
  assert.equal(empty.log_complete, true);
  assert.equal(empty.log_status, "complete");
  assert.equal(statSync(empty.log_path).size, 0);
});

test("run_check timeout wins even when a SIGTERM-trapping process exits zero", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 50 } });
  const script = 'process.on("SIGTERM", () => process.exit(0)); process.stdout.write("ready\\n"); setInterval(() => {}, 1000);';
  const result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", script], timeout_ms: 150 },
    h.exec,
  );
  assert.equal(result.status, "timeout");
  assert.equal(result.exit_code, null);
  assert.equal(result.signal, null);
  assert.match(result.output_tail, /ready/);
  assert.ok(result.duration_ms >= 100);
  assert.equal(result.cleanup_incomplete, false);
  assert.equal(result.log_status, "incomplete");
  assert.equal(result.log_complete, false);
});

test("run_check supports cancellation before spawn and mid-run", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 50 } });
  const beforeController = new AbortController();
  beforeController.abort();
  const before = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('never')"] },
    { ...h.exec, signal: beforeController.signal },
  );
  assert.equal(before.status, "cancelled");
  assert.equal(before.exit_code, null);
  assert.equal(before.signal, null);
  assert.equal(before.log_status, "unavailable");
  assert.equal(before.log_path, null);
  assert.equal(h.calls.confine.length, 0);
  assert.equal(h.calls.spawn.length, 0);

  const midController = new AbortController();
  setTimeout(() => midController.abort(), 60);
  const running = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "setInterval(() => {}, 1000)"], timeout_ms: 5000 },
    { ...h.exec, signal: midController.signal },
  );
  assert.equal(running.status, "cancelled");
  assert.equal(running.exit_code, null);
  assert.equal(running.cleanup_incomplete, false);
  assert.ok(running.duration_ms >= 50);
  assert.equal(h.calls.spawn.length, 1);
});

test("run_check bounds cleanup when waitForExit stalls and when pipes never end", async (t) => {
  const stalled = makeHarness(t, {
    limits: { graceMs: 25 },
    spawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      let resolveDone;
      const done = new Promise(resolvePromise => {
        resolveDone = resolvePromise;
      });
      return {
        stdout,
        stderr,
        done,
        terminate() {
          resolveDone({ exitCode: null, signal: "SIGKILL" });
        },
        waitForExit() {
          return new Promise(() => {});
        },
      };
    },
  });
  const started = Date.now();
  const timedOut = await stalled.runtime.runCheck(
    { program: process.execPath, args: ["-e", "x"], timeout_ms: 30 },
    stalled.exec,
  );
  const elapsed = Date.now() - started;
  assert.equal(timedOut.status, "timeout");
  assert.equal(timedOut.exit_code, null);
  assert.equal(timedOut.signal, "SIGKILL");
  assert.equal(timedOut.cleanup_incomplete, true);
  assert.ok(elapsed >= 2000, `expected cleanup bound wait, got ${elapsed}ms`);
  assert.ok(elapsed < 5000, `cleanup wait hung for ${elapsed}ms`);

  const lingering = makeHarness(t, {
    limits: { graceMs: 30 },
    spawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      return {
        stdout,
        stderr,
        done: Promise.resolve({ exitCode: 0, signal: null }),
        terminate() {},
        waitForExit() {
          return Promise.resolve();
        },
      };
    },
  });
  const startedLingering = Date.now();
  const passed = await lingering.runtime.runCheck(
    { program: process.execPath, args: ["-e", "x"], timeout_ms: 5000 },
    lingering.exec,
  );
  const lingeringElapsed = Date.now() - startedLingering;
  assert.equal(passed.status, "passed");
  assert.equal(passed.exit_code, 0);
  assert.ok(lingeringElapsed < 1000);
  assert.ok(lingeringElapsed >= 20);
});

test("run_check denies policy-rejected invocations before spawn and calls onResult once", async (t) => {
  const observed = [];
  const results = [];
  const h = makeHarness(t, {
    authorize(exec, invocation) {
      observed.push({ exec, invocation });
      return { rule: "mutating_check", message: "mutation is not allowed" };
    },
    onResult(value) {
      results.push(value);
    },
  });
  const result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('no')"] },
    h.exec,
  );
  assert.equal(result.status, "denied");
  assert.equal(result.exit_code, null);
  assert.equal(result.signal, null);
  assert.equal(result.authorization, "denied");
  assert.equal(result.authorization_reason, "mutating_check");
  assert.match(result.output_tail, /mutation is not allowed/);
  assert.equal(result.output_bytes, 0);
  assert.equal(result.log_path, null);
  assert.equal(result.log_status, "unavailable");
  assert.equal(h.calls.spawn.length, 0);
  assert.equal(h.calls.confine.length, 0);
  assert.equal(observed.length, 1);
  assert.equal(observed[0].exec, h.exec);
  assert.equal(observed[0].invocation.program, process.execPath);
  assert.deepEqual(observed[0].invocation.args, ["-e", "console.log('no')"]);
  assert.equal(observed[0].invocation.verifier_kind, "unknown");
  assert.equal(results.length, 1);
  assert.equal(results[0].check_id, result.check_id);
});

test("run_check fails closed on missing services, sandbox errors, and remote hosts", async (t) => {
  for (const omitted of ["sandboxPolicy", "subprocess"]) {
    const h = makeHarness(t, { omit: [omitted] });
    const result = await h.runtime.runCheck(
      { program: process.execPath, args: ["-e", "console.log('no')"] },
      h.exec,
    );
    assert.equal(result.status, "infrastructure_error", omitted);
    assert.equal(result.exit_code, null);
    assert.equal(result.signal, null);
    assert.equal(result.log_path, null);
    assert.equal(result.log_status, "unavailable");
    assert.equal(h.calls.spawn.length, 0);
  }
  const noSandbox = makeHarness(t, { omit: ["sandbox"] });
  const sandboxResult = await noSandbox.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('no')"] },
    noSandbox.exec,
  );
  assert.equal(sandboxResult.status, "infrastructure_error");
  assert.equal(noSandbox.calls.spawn.length, 0);

  const danger = makeHarness(t, {
    omit: ["sandbox"],
    policy: { mode: "danger-full-access" },
  });
  const direct = await danger.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('direct')"] },
    danger.exec,
  );
  assert.equal(direct.status, "passed");
  assert.equal(direct.exit_code, 0);
  assert.equal(direct.sandbox_mode, "danger-full-access");
  assert.match(direct.output_tail, /direct/);
  assert.equal(danger.calls.confine.length, 0);

  const remote = makeHarness(t);
  const remoteResult = await remote.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('never')"] },
    { ...remote.exec, host: null },
  );
  assert.equal(remoteResult.status, "infrastructure_error");
  assert.equal(remoteResult.exit_code, null);
  assert.equal(remote.calls.spawn.length, 0);
  assert.equal(remote.calls.confine.length, 0);

  const unavailable = makeHarness(t, {
    confine() {
      const error = new Error("namespace unavailable");
      error.name = "SandboxUnavailableError";
      error.code = "SANDBOX_UNAVAILABLE";
      throw error;
    },
  });
  const unavailableResult = await unavailable.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('never')"] },
    unavailable.exec,
  );
  assert.equal(unavailableResult.status, "infrastructure_error");
  assert.equal(unavailableResult.exit_code, null);
  assert.equal(unavailableResult.log_path, null);
  assert.equal(unavailable.calls.spawn.length, 0);

  const preparation = makeHarness(t, {
    confine() {
      const error = new Error("sandbox preparation failed");
      error.name = "SandboxPreparationError";
      throw error;
    },
  });
  const preparationResult = await preparation.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('never')"] },
    preparation.exec,
  );
  assert.equal(preparationResult.status, "infrastructure_error");
  assert.equal(preparation.calls.spawn.length, 0);
});

test("run_check classifies sandbox runner failures and denial from huge stderr", async (t) => {
  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    policy: {
      runnerFailureRules: [
        {
          fatalSignatures: [/^bwrap:/i],
          informationalLines: ["bwrap: information"],
          allowedExitCodes: [1],
        },
      ],
      denialSignatures: [/Permission denied/i],
    },
  });
  const makeScript = code => ["-e", code];
  const infra = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("bwrap: information\\nbwrap: Creating namespace failed\\n");process.exit(1)'),
    },
    h.exec,
  );
  assert.equal(infra.status, "infrastructure_error");
  assert.equal(infra.exit_code, 1);
  assert.equal(infra.signal, null);
  assert.match(infra.output_tail, /bwrap: Creating namespace failed/);
  assert.equal(infra.log_status, "complete");

  const execvp = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("bwrap: execvp missing: No such file or directory\\n");process.exit(1)'),
    },
    h.exec,
  );
  assert.equal(execvp.status, "spawn_error");
  assert.equal(execvp.exit_code, 1);
  assert.equal(execvp.signal, null);

  const informationalOnly = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("bwrap: information\\n");process.exit(1)'),
    },
    h.exec,
  );
  assert.equal(informationalOnly.status, "failed");
  assert.equal(informationalOnly.exit_code, 1);

  const notAllowedCode = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("bwrap: Creating namespace failed\\n");process.exit(2)'),
    },
    h.exec,
  );
  assert.equal(notAllowedCode.status, "infrastructure_error");
  assert.equal(notAllowedCode.exit_code, 2);

  const denied = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("ls: Permission denied\\n");process.exit(1)'),
    },
    h.exec,
  );
  assert.equal(denied.status, "denied");
  assert.equal(denied.exit_code, 1);
  assert.equal(denied.signal, null);
  assert.equal(denied.authorization, "denied");
  assert.equal(denied.authorization_reason, "sandbox_denied");

  const hugeTail = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: makeScript('process.stderr.write("x".repeat(200000));process.stderr.write("\\nbwrap: tail runner failure\\n");process.exitCode = 1;'),
    },
    h.exec,
  );
  assert.equal(hugeTail.status, "infrastructure_error");
  assert.equal(hugeTail.exit_code, 1);
  assert.equal(hugeTail.output_bytes, 200000 + Buffer.byteLength("\nbwrap: tail runner failure\n"));
});

test("run_check validates arguments and pre-checks executables and workdir", async (t) => {
  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    resolveExecutable(program) {
      if (program === "missing-tool") {
        const error = new Error("executable not found");
        error.name = "SubprocessExecutableNotFoundError";
        error.code = "ENOENT";
        throw error;
      }
      return process.execPath;
    },
  });
  const spawnCount = () => h.calls.spawn.length;
  let result = await h.runtime.runCheck(
    { program: join(h.workspace, "no-such-bin"), args: [] },
    h.exec,
  );
  assert.equal(result.status, "spawn_error");
  assert.equal(result.exit_code, null);
  assert.equal(result.signal, null);
  assert.equal(spawnCount(), 0);

  result = await h.runtime.runCheck({ program: "missing-tool", args: [] }, h.exec);
  assert.equal(result.status, "spawn_error");
  assert.equal(result.exit_code, null);
  assert.equal(spawnCount(), 0);

  result = await h.runtime.runCheck(
    { program: "node", args: ["-e", "console.log('resolved')"] },
    h.exec,
  );
  assert.equal(result.status, "passed");
  assert.equal(h.calls.spawn.at(-1).argv[0], process.execPath);
  assert.match(result.output_tail, /resolved/);

  const scriptPath = join(h.workspace, "tool.sh");
  writeFileSync(scriptPath, "#!/bin/sh\necho script-ok\n", { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  result = await h.runtime.runCheck({ program: "./tool.sh", args: [] }, h.exec);
  assert.equal(result.status, "passed");
  assert.equal(h.calls.spawn.at(-1).argv[0], scriptPath);
  assert.equal(result.output_tail, "script-ok\n");

  const beforeBadExec = spawnCount();
  const noExec = join(h.workspace, "noexec.sh");
  writeFileSync(noExec, "#!/bin/sh\necho nope\n", { mode: 0o600 });
  chmodSync(noExec, 0o600);
  result = await h.runtime.runCheck({ program: "./noexec.sh", args: [] }, h.exec);
  assert.equal(result.status, "spawn_error");
  const dirBin = makePrivateSubdir(h.workspace, "dirbin");
  result = await h.runtime.runCheck({ program: "./dirbin", args: [] }, h.exec);
  assert.equal(result.status, "spawn_error");
  assert.equal(spawnCount(), beforeBadExec);
  assert.equal(dirBin.includes("dirbin"), true);

  result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log(1)"], workdir: "missing-dir" },
    h.exec,
  );
  assert.equal(result.status, "spawn_error");
  assert.equal(spawnCount(), beforeBadExec);

  const invalidCases = [
    {},
    { program: "" },
    { program: "a\0b" },
    { program: "x".repeat(4097) },
    { program: "true", args: "not-an-array" },
    { program: "true", args: Array.from({ length: 257 }, () => "a") },
    { program: "true", args: ["a".repeat(65537)] },
    { program: "true", args: ["a\0b"] },
    { program: "true", workdir: "a\0b" },
    { program: "true", timeout_ms: 0 },
    { program: "true", timeout_ms: 1.5 },
    { program: "true", timeout_ms: "10" },
    { program: "true", tail_bytes: 0 },
    { program: "true", tail_bytes: 1.5 },
  ];
  for (const bad of invalidCases) {
    result = await h.runtime.runCheck(bad, h.exec);
    assert.equal(result.status, "spawn_error", JSON.stringify(bad));
    assert.equal(result.exit_code, null);
    assert.equal(result.signal, null);
    assert.equal(spawnCount(), beforeBadExec);
  }
});

test("run_check resolves workdir against workingDirectory and policy workspaceRoot", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const sub = makePrivateSubdir(h.workspace, "sub");
  const relative = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log(process.cwd())"], workdir: "sub" },
    h.exec,
  );
  assert.equal(relative.status, "passed");
  assert.equal(relative.workdir, sub);
  assert.equal(h.calls.spawn.at(-1).cwd, sub);
  assert.equal(relative.output_tail.trim(), sub);

  const wdRoot = makeTempDir(t, "witness-check-wd-");
  const ensureCalls = [];
  const h2 = makeHarness(t, {
    limits: { graceMs: 100 },
    workingDirectory: {
      async ensure(agent, signal) {
        ensureCalls.push({ agent, signal });
        return wdRoot;
      },
    },
  });
  const controller = new AbortController();
  const withService = await h2.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log(process.cwd())"] },
    { ...h2.exec, signal: controller.signal },
  );
  assert.equal(withService.status, "passed");
  assert.equal(withService.workdir, wdRoot);
  assert.equal(withService.output_tail.trim(), wdRoot);
  assert.equal(ensureCalls.length, 1);
  assert.equal(ensureCalls[0].agent, h2.exec.agent);
  assert.equal(ensureCalls[0].signal, controller.signal);
});

test("run_check reads shell timeout defaults and clamps explicit timeouts", async (t) => {
  const h = makeHarness(t, {
    shell: {
      resolve() {
        return { timeoutMs: 80, maxTimeoutMs: 140, graceMs: 25 };
      },
    },
    limits: {},
  });
  const defaulted = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "setInterval(() => {}, 1000)"] },
    h.exec,
  );
  assert.equal(defaulted.status, "timeout");
  assert.equal(defaulted.exit_code, null);
  assert.ok(defaulted.duration_ms < 1500);
  const clamped = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", "setInterval(() => {}, 1000)"],
      timeout_ms: 999999,
    },
    h.exec,
  );
  assert.equal(clamped.status, "timeout");
  assert.ok(clamped.duration_ms < 2000);
});

test("run_check bounds multi-MB output and keeps UTF-8 safe at tail and slice boundaries", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const bigBytes = 2 * 1024 * 1024;
  const big = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", `process.stdout.write("x".repeat(${bigBytes}))`],
      tail_bytes: 128,
    },
    h.exec,
  );
  assert.equal(big.status, "passed");
  assert.equal(big.output_bytes, bigBytes);
  assert.equal(big.truncated, true);
  assert.equal(big.output_tail, "x".repeat(128));
  assert.equal(big.log_complete, true);
  assert.equal(big.log_truncated, false);
  assert.equal(big.log_status, "complete");
  assert.equal(big.log_bytes, bigBytes);
  assert.equal(statSync(big.log_path).size, bigBytes);

  const multibyte = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", "process.stdout.write('é'.repeat(200))"],
      tail_bytes: 101,
    },
    h.exec,
  );
  assert.equal(multibyte.status, "passed");
  assert.equal(multibyte.output_bytes, 400);
  assert.equal(multibyte.truncated, true);
  assert.equal(multibyte.output_tail.includes("\uFFFD"), false);
  assert.ok(Buffer.byteLength(multibyte.output_tail) <= 101);
  assert.equal(multibyte.output_tail, "é".repeat(50));
  const tailRead = await h.runtime.readCheckLog(
    { check_id: multibyte.check_id, from_end: true, max_bytes: 101 },
    h.exec,
  );
  assert.equal(tailRead.content.includes("\uFFFD"), false);
  assert.equal(tailRead.content, "é".repeat(50));
  assert.equal(tailRead.truncated, true);
  let cursor = 0;
  let rebuilt = "";
  for (let i = 0; i < 100; i += 1) {
    const slice = await h.runtime.readCheckLog(
      { check_id: multibyte.check_id, offset_bytes: cursor, max_bytes: 33 },
      h.exec,
    );
    assert.equal(slice.content.includes("\uFFFD"), false);
    rebuilt += slice.content;
    if (slice.eof) break;
    assert.ok(slice.next_offset_bytes > cursor);
    cursor = slice.next_offset_bytes;
  }
  assert.equal(rebuilt, "é".repeat(200));

  const invalidScript = "process.stdout.write(Buffer.from([0x61,0xff,0xfe,0x62]))";
  const invalid = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", invalidScript] },
    h.exec,
  );
  assert.equal(invalid.status, "passed");
  assert.equal(invalid.output_bytes, 4);
  assert.equal(invalid.output_tail.includes("a"), true);
  assert.equal(invalid.output_tail.includes("b"), true);
  assert.equal(invalid.output_tail.includes("\uFFFD"), true);
  assert.deepEqual(readFileSync(invalid.log_path), Buffer.from([0x61, 0xff, 0xfe, 0x62]));
  const invalidRead = await h.runtime.readCheckLog(
    { check_id: invalid.check_id, from_end: true, max_bytes: 4 },
    h.exec,
  );
  assert.equal(invalidRead.content.includes("\uFFFD"), true);
});

test("run_check frames mixed stdout and stderr without changing raw output_bytes", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const script = 'process.stdout.write("out1\\n");process.stderr.write("err1\\n");process.stdout.write("out2\\n");';
  const result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", script] },
    h.exec,
  );
  assert.equal(result.status, "passed");
  const rawBytes = Buffer.byteLength("out1\nerr1\nout2\n");
  assert.equal(result.output_bytes, rawBytes);
  const log = readFileSync(result.log_path, "utf8");
  assert.match(log, /out1/);
  assert.match(log, /out2/);
  assert.match(log, /\[stderr\] err1/);
  assert.equal(result.log_bytes, Buffer.byteLength(log));
  assert.equal(result.log_complete, true);
  assert.equal(result.log_truncated, false);
  assert.ok(result.log_bytes > result.output_bytes);
  assert.match(result.output_tail, /out1/);
  assert.match(result.output_tail, /out2/);
  assert.match(result.output_tail, /err1/);
});

test("run_check degrades to unavailable logs when logRoot is unsafe", async (t) => {
  const base = makeTempDir(t);
  const badRoot = join(base, "bad-root");
  mkdirSync(badRoot, { mode: 0o755 });
  chmodSync(badRoot, 0o755);
  const bad = makeHarness(t, { logRoot: badRoot });
  const result = await bad.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.error('still works');process.exit(2)"] },
    bad.exec,
  );
  assert.equal(result.status, "failed");
  assert.equal(result.exit_code, 2);
  assert.match(result.output_tail, /still works/);
  assert.equal(result.log_path, null);
  assert.equal(result.log_bytes, 0);
  assert.equal(result.log_complete, false);
  assert.equal(result.log_truncated, false);
  assert.equal(result.log_status, "unavailable");
  assert.ok(result.log_error);

  const target = makeTempDir(t);
  const linkRoot = join(base, "link-root");
  symlinkSync(target, linkRoot);
  const linked = makeHarness(t, { logRoot: linkRoot });
  const second = await linked.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('ok')"] },
    linked.exec,
  );
  assert.equal(second.status, "passed");
  assert.equal(second.log_path, null);
  assert.equal(second.log_status, "unavailable");
});

test("run_check log caps and write errors never alter the process outcome", async (t) => {
  const perCheck = makeHarness(t, {
    limits: { maxLogBytes: 10, maxRunBytes: 1024 * 1024, graceMs: 100 },
  });
  const capped = await perCheck.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('a'.repeat(100))"] },
    perCheck.exec,
  );
  assert.equal(capped.status, "passed");
  assert.equal(capped.exit_code, 0);
  assert.equal(capped.output_bytes, 100);
  assert.equal(capped.truncated, false);
  assert.equal(capped.log_bytes, 10);
  assert.equal(capped.log_truncated, true);
  assert.equal(capped.log_complete, false);
  assert.equal(capped.log_status, "truncated");
  assert.equal(capped.log_error, null);
  assert.equal(statSync(capped.log_path).size, 10);
  assert.equal(readFileSync(capped.log_path, "utf8"), "a".repeat(10));

  const perRun = makeHarness(t, {
    limits: { maxLogBytes: 1000, maxRunBytes: 12, graceMs: 100 },
  });
  const first = await perRun.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('12345678')"] },
    perRun.exec,
  );
  assert.equal(first.log_status, "complete");
  assert.equal(first.log_complete, true);
  assert.equal(first.log_bytes, 8);
  const second = await perRun.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('abcdefghijklmno')"] },
    perRun.exec,
  );
  assert.equal(second.status, "passed");
  assert.equal(second.exit_code, 0);
  assert.equal(second.output_bytes, 15);
  assert.equal(second.log_bytes, 4);
  assert.equal(second.log_status, "truncated");
  assert.equal(second.log_truncated, true);
  assert.equal(second.log_complete, false);
  assert.equal(readFileSync(second.log_path, "utf8"), "abcd");

  const writeError = makeHarness(t, { limits: { graceMs: 100 } });
  const originalWriteSync = fs.writeSync;
  let patched = false;
  let writerTouched = false;
  const restore = () => {
    if (!patched) return;
    patched = false;
    fs.writeSync = originalWriteSync;
    syncBuiltinESMExports();
  };
  t.after(restore);
  fs.writeSync = (fd, buffer, offset, length) => {
    const chunk = Buffer.isBuffer(buffer)
      ? buffer.subarray(offset, offset + length).toString("utf8")
      : "";
    if (!writerTouched && chunk.includes("hello world")) {
      writerTouched = true;
      patched = true;
      return originalWriteSync(fd, buffer, offset, Math.min(5, length));
    }
    if (writerTouched) {
      const error = new Error("no space left on device");
      error.code = "ENOSPC";
      throw error;
    }
    return originalWriteSync(fd, buffer, offset, length);
  };
  patched = true;
  syncBuiltinESMExports();
  let errResult;
  try {
    errResult = await writeError.runtime.runCheck(
      { program: process.execPath, args: ["-e", "process.stdout.write('hello world')"] },
      writeError.exec,
    );
  } finally {
    restore();
  }
  assert.equal(errResult.status, "passed");
  assert.equal(errResult.exit_code, 0);
  assert.equal(errResult.output_tail, "hello world");
  assert.equal(errResult.output_bytes, 11);
  assert.equal(errResult.log_status, "write_error");
  assert.equal(errResult.log_error, "ENOSPC");
  assert.equal(errResult.log_truncated, true);
  assert.equal(errResult.log_complete, false);
  assert.equal(errResult.log_bytes, 5);
  assert.ok(errResult.log_path);
  assert.equal(readFileSync(errResult.log_path, "utf8"), "hello");
});

test("run_check prunes checks at maxChecksPerRun and marks old ones evicted", async (t) => {
  const h = makeHarness(t, { limits: { maxChecksPerRun: 2, graceMs: 100 } });
  const first = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('one')"] },
    h.exec,
  );
  const firstPath = first.log_path;
  assert.ok(existsSync(firstPath));
  const second = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('two')"] },
    h.exec,
  );
  assert.equal(existsSync(firstPath), true);
  const third = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('three')"] },
    h.exec,
  );
  assert.equal(existsSync(firstPath), false);
  assert.equal(existsSync(second.log_path), true);
  assert.equal(existsSync(third.log_path), true);
  const oldRead = await h.runtime.readCheckLog({ check_id: first.check_id }, h.exec);
  assert.equal(oldRead.log_status, "evicted");
  assert.equal(oldRead.content, "");
  assert.equal(oldRead.eof, true);
  const state = h.runtime.store.getScopeState(h.exec);
  assert.equal(state.checks.size, 2);
  assert.equal(state.checks.has(first.check_id), false);
  assert.equal(state.evictedChecks.has(first.check_id), true);
});

test("run_check prunes oldest inactive run directories at maxTotalRuns but keeps active runs", async (t) => {
  const root = makeTempDir(t);
  const logRoot = join(root, "logs");
  mkdirSync(logRoot, { mode: 0o700 });
  chmodSync(logRoot, 0o700);
  const h = makeHarness(t, { logRoot, limits: { maxTotalRuns: 2, graceMs: 100 } });
  const scopeA = { agent: { id: "a", session: { id: "s1" } } };
  const scopeB = { agent: { id: "b", session: { id: "s2" } } };
  const scopeC = { agent: { id: "c", session: { id: "s3" } } };
  const a = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('a')"] },
    scopeA,
  );
  const aDir = dirname(a.log_path);
  const b = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('b')"] },
    scopeB,
  );
  const bDir = dirname(b.log_path);
  const c = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('c')"] },
    scopeC,
  );
  const cDir = dirname(c.log_path);
  const runDirs = readdirSync(logRoot).filter(name => name.startsWith("run-"));
  assert.equal(runDirs.length, 2);
  assert.equal(existsSync(aDir), false);
  assert.equal(existsSync(bDir), true);
  assert.equal(existsSync(cDir), true);
  const readOld = await h.runtime.readCheckLog({ check_id: a.check_id }, scopeA);
  assert.equal(readOld.log_status, "evicted");
  assert.equal(readOld.content, "");
  await assert.rejects(
    () => h.runtime.readCheckLog({ check_id: a.check_id }, scopeC),
    error => error.code === "CHECK_NOT_FOUND",
  );

  // A second runtime sharing the logRoot also prunes stale on-disk runs.
  const h2 = makeHarness(t, { logRoot, limits: { maxTotalRuns: 2, graceMs: 100 } });
  const scopeD = { agent: { id: "d", session: { id: "s4" } } };
  const d = await h2.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('d')"] },
    scopeD,
  );
  assert.equal(readdirSync(logRoot).filter(name => name.startsWith("run-")).length, 2);
  assert.equal(existsSync(bDir), false);
  assert.equal(existsSync(cDir), true);
  assert.equal(existsSync(dirname(d.log_path)), true);
  const readMissing = await h.runtime.readCheckLog({ check_id: b.check_id }, scopeB);
  assert.equal(readMissing.log_status, "evicted");
  assert.equal(readMissing.content, "");
});

test("read_check_log isolates session and agent scopes and rejects cross-scope ids", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const execA = { agent: { id: "agent-1", session: { id: "session-A" } } };
  const execOtherSession = { agent: { id: "agent-1", session: { id: "session-B" } } };
  const execOtherAgent = { agent: { id: "agent-2", session: { id: "session-A" } } };
  const runA = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('secret-A')"] },
    execA,
  );
  const ownRead = await h.runtime.readCheckLog({ check_id: runA.check_id }, execA);
  assert.match(ownRead.content, /secret-A/);
  await assert.rejects(
    () => h.runtime.readCheckLog({ check_id: runA.check_id }, execOtherSession),
    error => error.code === "CHECK_NOT_FOUND",
  );
  await assert.rejects(
    () => h.runtime.readCheckLog({ check_id: runA.check_id }, execOtherAgent),
    error => error.code === "CHECK_NOT_FOUND",
  );
  const runB = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "console.log('secret-B')"] },
    execOtherSession,
  );
  assert.notEqual(runA.check_id, runB.check_id);
  await assert.rejects(
    () => h.runtime.readCheckLog({ check_id: runA.check_id }, execOtherSession),
    error => error.code === "CHECK_NOT_FOUND",
  );
  await assert.rejects(
    () => h.runtime.readCheckLog({ check_id: "does-not-exist" }, execA),
    error => error.code === "CHECK_NOT_FOUND",
  );
});

test("read_check_log supports offset, from_end, search, and clamps max_bytes", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const text = "line-0\nline-1 needle\nline-2\nline-3 needle\nline-4\n";
  const script = `process.stdout.write(${JSON.stringify(text)})`;
  const run = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", script] },
    h.exec,
  );
  assert.equal(run.log_complete, true);
  const forward = await h.runtime.readCheckLog(
    { check_id: run.check_id, offset_bytes: 0, max_bytes: 10 },
    h.exec,
  );
  assert.equal(forward.content, text.slice(0, 10));
  assert.equal(forward.offset_bytes, 0);
  assert.equal(forward.next_offset_bytes, 10);
  assert.equal(forward.total_log_bytes, Buffer.byteLength(text));
  assert.equal(forward.eof, false);
  assert.equal(forward.truncated, true);
  const rest = await h.runtime.readCheckLog(
    { check_id: run.check_id, offset_bytes: forward.next_offset_bytes, max_bytes: 20000 },
    h.exec,
  );
  assert.equal(forward.content + rest.content, text);
  assert.equal(rest.eof, true);
  assert.equal(rest.truncated, false);
  const end = await h.runtime.readCheckLog(
    { check_id: run.check_id, from_end: true, max_bytes: 9 },
    h.exec,
  );
  assert.equal(end.content, text.slice(-9));
  assert.equal(end.eof, true);
  assert.equal(end.truncated, true);
  const search = await h.runtime.readCheckLog(
    { check_id: run.check_id, search: "needle" },
    h.exec,
  );
  assert.match(search.content, /line-1 needle/);
  assert.match(search.content, /line-3 needle/);
  assert.match(search.content, /^7: line-1 needle/);
  assert.equal(search.eof, true);
  assert.equal(search.truncated, false);
  const bounded = await h.runtime.readCheckLog(
    { check_id: run.check_id, search: "needle", max_bytes: 20 },
    h.exec,
  );
  assert.ok(Buffer.byteLength(bounded.content) <= 20);
  assert.equal(bounded.truncated, true);

  const big = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('z'.repeat(20000))"] },
    h.exec,
  );
  const clamped = await h.runtime.readCheckLog(
    { check_id: big.check_id, from_end: true, max_bytes: 999999 },
    h.exec,
  );
  assert.equal(Buffer.byteLength(clamped.content), MAX_TAIL_BYTES);
  assert.equal(clamped.content, "z".repeat(MAX_TAIL_BYTES));
  assert.equal(clamped.truncated, true);
});

test("run_check reports zero_tests with native exit codes from injected verifier trackers", async (t) => {
  const trackerChunks = [];
  const verifier = {
    classifyCheckInvocation() {
      return {
        verifier_kind: "test",
        verification_scope: "proof",
        proof_eligible: true,
        may_mutate: false,
        test_runner: "node-test",
      };
    },
    createTestOutcomeTracker() {
      return {
        push(chunk) {
          trackerChunks.push(String(chunk));
        },
        finish() {
          return {
            zero_tests: true,
            reason: "no tests ran",
            tests_passed: 0,
            tests_failed: 0,
          };
        },
      };
    },
  };
  const h = makeHarness(t, { verifier, limits: { graceMs: 100 } });
  const passedZero = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('framework banner')"] },
    h.exec,
  );
  assert.equal(passedZero.status, "zero_tests");
  assert.equal(passedZero.exit_code, 0);
  assert.equal(passedZero.signal, null);
  assert.equal(passedZero.zero_tests, true);
  assert.equal(passedZero.tests_passed, 0);
  assert.equal(passedZero.tests_failed, 0);
  assert.equal(passedZero.eligibility_reason, "no tests ran");
  assert.equal(passedZero.verifier_kind, "test");
  assert.equal(passedZero.verification_scope, "proof");
  assert.equal(passedZero.proof_eligible, true);
  assert.equal(passedZero.authorization, "allowed");
  assert.equal(trackerChunks.join(""), "framework banner");

  const failedZero = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(4)"] },
    h.exec,
  );
  assert.equal(failedZero.status, "zero_tests");
  assert.equal(failedZero.exit_code, 4);
  assert.equal(failedZero.zero_tests, true);
  assert.equal(failedZero.eligibility_reason, "no tests ran");
});

test("run_check keeps authorization, verifier eligibility, and freshness separate", async (t) => {
  const verifier = {
    classifyCheckInvocation() {
      return {
        verifier_kind: "test",
        verification_scope: "proof",
        proof_eligible: true,
        may_mutate: false,
        test_runner: null,
      };
    },
    createTestOutcomeTracker() {
      return {
        push() {},
        finish() {
          return { zero_tests: false };
        },
      };
    },
  };
  const h = makeHarness(t, {
    verifier,
    getRevision: () => 5,
    limits: { graceMs: 100 },
  });
  const failed = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(2)"] },
    h.exec,
  );
  assert.equal(failed.status, "failed");
  assert.equal(failed.exit_code, 2);
  assert.equal(failed.proof_eligible, true);
  assert.equal(failed.authorization, "allowed");
  assert.equal(failed.authorization_reason, null);
  assert.equal(failed.freshness, "fresh");
  assert.equal(failed.invalidation_reason, null);
  assert.equal(failed.verifier_kind, "test");
  assert.equal(failed.verification_scope, "proof");
  assert.equal(failed.workspace_revision, 5);
  assert.equal(failed.start_revision, 5);
  assert.equal(failed.end_revision, 5);

  const denied = makeHarness(t, {
    verifier,
    authorize() {
      return { rule: "deny_rule", message: "not allowed" };
    },
  });
  const deniedResult = await denied.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    denied.exec,
  );
  assert.equal(deniedResult.status, "denied");
  assert.equal(deniedResult.proof_eligible, true);
  assert.equal(deniedResult.authorization, "denied");
  assert.equal(deniedResult.authorization_reason, "deny_rule");
  assert.equal(deniedResult.freshness, "fresh");
  assert.equal(deniedResult.invalidation_reason, null);
});

test("run_check marks concurrent workspace mutation stale while preserving passed status", async (t) => {
  let revision = 10;
  const h = makeHarness(t, {
    getRevision: () => revision,
    limits: { graceMs: 100 },
  });
  const pending = h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "setTimeout(() => {}, 120)"] },
    h.exec,
  );
  setTimeout(() => {
    revision = 11;
  }, 30);
  const stale = await pending;
  assert.equal(stale.status, "passed");
  assert.equal(stale.exit_code, 0);
  assert.equal(stale.start_revision, 10);
  assert.equal(stale.end_revision, 11);
  assert.equal(stale.workspace_revision, 11);
  assert.equal(stale.freshness, "stale");
  assert.equal(stale.invalidation_reason, "concurrent_mutation");
  const fresh = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    h.exec,
  );
  assert.equal(fresh.freshness, "fresh");
  assert.equal(fresh.invalidation_reason, null);
  assert.equal(fresh.start_revision, 11);
  assert.equal(fresh.end_revision, 11);
});

test("run_check and read_check_log schemas stay inside the DSH-enforced schema subset", (t) => {
  const h = makeHarness(t);
  const allowedKeys = new Set([
    "type",
    "oneOf",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "description",
  ]);
  const allowedTypes = new Set([
    "object",
    "array",
    "string",
    "integer",
    "number",
    "boolean",
    "null",
  ]);
  function walk(schema, path) {
    assert.ok(schema && typeof schema === "object", `${path}: schema must be an object`);
    for (const [key, value] of Object.entries(schema)) {
      assert.ok(allowedKeys.has(key), `${path}: forbidden keyword ${key}`);
      if (key === "type") {
        assert.equal(typeof value, "string", `${path}.type`);
        assert.ok(allowedTypes.has(value), `${path}: unsupported type ${value}`);
      } else if (key === "oneOf") {
        assert.ok(Array.isArray(value) && value.length > 0, `${path}.oneOf`);
        value.forEach((item, index) => walk(item, `${path}.oneOf[${index}]`));
      } else if (key === "properties") {
        assert.ok(value && typeof value === "object" && !Array.isArray(value), `${path}.properties`);
        for (const [name, child] of Object.entries(value)) {
          walk(child, `${path}.properties.${name}`);
        }
      } else if (key === "items") {
        walk(value, `${path}.items`);
      } else if (key === "required") {
        assert.ok(Array.isArray(value), `${path}.required`);
        for (const name of value) assert.equal(typeof name, "string");
      } else if (key === "additionalProperties") {
        assert.equal(value, false, `${path}.additionalProperties must be false`);
      } else if (key === "enum") {
        assert.ok(Array.isArray(value) && value.length > 0, `${path}.enum`);
        for (const item of value) assert.equal(typeof item, "string");
      } else if (key === "description") {
        assert.equal(typeof value, "string", `${path}.description`);
      }
    }
  }
  walk(h.runtime.runCheckTool.parameters, "run_check.parameters");
  walk(h.runtime.runCheckTool.output.schema, "run_check.output");
  walk(h.runtime.readCheckLogTool.parameters, "read_check_log.parameters");
  walk(h.runtime.readCheckLogTool.output.schema, "read_check_log.output");
  assert.equal(h.runtime.runCheckTool.name, "run_check");
  assert.equal(h.runtime.readCheckLogTool.name, "read_check_log");
  assert.match(h.runtime.runCheckTool.description, /structured argv \(no shell\)/);
  assert.match(h.runtime.runCheckTool.description, /read_check_log/);
  assert.match(h.runtime.readCheckLogTool.description, /from_end/);
  const runSchema = h.runtime.runCheckTool.output.schema;
  assert.deepEqual(
    [...runSchema.required].sort(),
    Object.keys(runSchema.properties).sort(),
  );
  const readSchema = h.runtime.readCheckLogTool.output.schema;
  assert.deepEqual(
    [...readSchema.required].sort(),
    Object.keys(readSchema.properties).sort(),
  );
});

test("renderCheckValue and tool renderers produce a concise single text block", async (t) => {
  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const value = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.stdout.write('rendered')"] },
    h.exec,
  );
  const rendered = renderCheckValue(value);
  assert.equal(typeof rendered, "string");
  for (const expected of [
    `check_id=${value.check_id}`,
    "status=passed",
    "exit_code=0",
    "signal=null",
    `duration_ms=${value.duration_ms}`,
    "verifier_kind=unknown",
    "verification_scope=non_proof",
    "freshness=fresh",
    `log_path=${value.log_path}`,
    "log_status=complete",
    `output_bytes=${value.output_bytes}`,
    "truncated=false",
    "rendered",
  ]) {
    assert.ok(rendered.includes(expected), `missing ${expected}`);
  }
  const blocks = h.runtime.runCheckTool.output.render({}, value);
  assert.equal(Array.isArray(blocks), true);
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].type, "text");
  assert.equal(blocks[0].text, rendered);
  const readValue = await h.runtime.readCheckLog({ check_id: value.check_id }, h.exec);
  const readBlocks = h.runtime.readCheckLogTool.output.render({}, readValue);
  assert.equal(readBlocks[0].type, "text");
  assert.match(readBlocks[0].text, /log_status=complete/);
  assert.match(readBlocks[0].text, /rendered/);
});

test("run_check passes completeOutput=false when stdout drain times out", async (t) => {
  const seen = [];
  const verifier = {
    classifyCheckInvocation() {
      return {
        verifier_kind: "test",
        verification_scope: "full",
        proof_eligible: true,
        may_mutate: false,
        test_runner: "cargo_test",
      };
    },
    createTestOutcomeTracker() {
      return {
        push() {},
        finish(exitCode, options) {
          seen.push({ exitCode, options });
          const completeOutput = options?.completeOutput !== false;
          return completeOutput
            ? { zero_tests: true, reason: "missing_test_summary" }
            : { zero_tests: true, reason: "incomplete_output" };
        },
      };
    },
  };
  const h = makeHarness(t, {
    verifier,
    limits: { graceMs: 40 },
    onSpawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      stderr.end();
      // Leave stdout open after process exit so drain hits graceMs.
      const done = Promise.resolve({ exitCode: 0, signal: null });
      return {
        stdout,
        stderr,
        done,
        terminate() {},
        waitForExit() {
          return done;
        },
      };
    },
  });
  const result = await h.runtime.runCheck(
    { program: "cargo", args: ["test"] },
    h.exec,
  );
  assert.equal(seen.length, 1);
  assert.equal(seen[0].exitCode, 0);
  assert.deepEqual(seen[0].options, { completeOutput: false });
  assert.equal(result.status, "zero_tests");
  assert.equal(result.zero_tests, true);
  assert.equal(result.eligibility_reason, "incomplete_output");
  assert.equal(result.log_complete, false);
  assert.equal(result.log_status, "incomplete");
});

test("run_check passes workspace and canonical paths to classifier and authorize", async (t) => {
  const classified = [];
  const authorized = [];
  const h2 = makeHarness(t, {
    limits: { graceMs: 100 },
    verifier: {
      classifyCheckInvocation(input) {
        classified.push(input);
        return {
          verifier_kind: "unknown",
          verification_scope: "non_proof",
          proof_eligible: false,
          may_mutate: true,
          test_runner: null,
          eligibility_reason: null,
          normalized_invocation: { program: input.program, args: input.args },
        };
      },
    },
    authorize(exec, invocation) {
      authorized.push(invocation);
      return null;
    },
  });
  const sub = makePrivateSubdir(h2.workspace, "real-sub");
  const link = join(h2.workspace, "sub-link");
  symlinkSync(sub, link);
  const binLink = join(h2.workspace, "node-link");
  symlinkSync(process.execPath, binLink);
  const result = await h2.runtime.runCheck(
    { program: binLink, args: ["-e", "process.exit(0)"], workdir: "sub-link" },
    h2.exec,
  );
  assert.equal(result.status, "passed");
  assert.equal(classified.length, 1);
  assert.equal(classified[0].workspace, h2.workspace);
  assert.equal(classified[0].workdir, realpathSync(sub));
  assert.equal(classified[0].cwd, realpathSync(sub));
  assert.equal(classified[0].program, realpathSync(binLink));
  assert.deepEqual(classified[0].argv, [realpathSync(binLink), "-e", "process.exit(0)"]);
  assert.equal(authorized.length, 1);
  assert.equal(authorized[0].workspace, h2.workspace);
  assert.equal(authorized[0].workdir, realpathSync(sub));
  assert.equal(authorized[0].cwd, realpathSync(sub));
  assert.equal(authorized[0].program, realpathSync(binLink));
  assert.deepEqual(authorized[0].args, ["-e", "process.exit(0)"]);
});

test("run_check falls back to policy.workspace_root and canonicalizes symlink escapes", async (t) => {
  const root = makeTempDir(t, "witness-check-ws-root-");
  const workspace = makePrivateSubdir(root, "workspace");
  const outside = makePrivateSubdir(root, "outside");
  const classified = [];
  const verifier = {
    classifyCheckInvocation(input) {
      classified.push(input);
      return {
        verifier_kind: "unknown",
        verification_scope: "non_proof",
        proof_eligible: false,
        may_mutate: true,
        test_runner: null,
        eligibility_reason: null,
        normalized_invocation: { program: input.program, args: input.args },
      };
    },
  };
  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    verifier,
    resolvePolicy() {
      return { mode: "workspace-write", workspace_root: workspace };
    },
  });
  const ext = join(workspace, "ext");
  symlinkSync(outside, ext);
  const evil = join(outside, "cargo");
  symlinkSync(process.execPath, evil);
  const result = await h.runtime.runCheck(
    { program: "./cargo", args: ["--version"], workdir: "ext" },
    h.exec,
  );
  assert.equal(result.status, "passed");
  assert.equal(classified.length, 1);
  assert.equal(classified[0].workspace, workspace);
  assert.equal(classified[0].workdir, realpathSync(outside));
  assert.equal(classified[0].cwd, realpathSync(outside));
  assert.equal(classified[0].program, realpathSync(process.execPath));
  assert.equal(result.workdir, ext);
});

test("run_check scrubs secret and DSH_WITNESS env vars from shellEnv", async (t) => {
  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    shellEnv: {
      collect() {
        return {
          PATH: "/usr/bin:/bin",
          HOME: "/home/tester",
          LANG: "C.UTF-8",
          TEST_FLAG: "keep",
          DSH_WITNESS_CHECK_LOG_DIR: "/secret/log/dir",
          DSH_WITNESS_SESSION_TOKEN: "internal",
          OPENCODE_GO_API_KEY: "k",
          OPENROUTER_API_KEY: "k",
          OPENCODE_API_KEY: "k",
          ANTHROPIC_API_KEY: "k",
          OPENAI_API_KEY: "k",
          DEEPSEEK_API_KEY: "k",
          GITHUB_TOKEN: "t",
          GH_TOKEN: "t",
          AWS_ACCESS_KEY_ID: "a",
          AWS_SECRET_ACCESS_KEY: "a",
          AWS_SESSION_TOKEN: "s",
          CUSTOM_API_KEY: "k",
          CUSTOM_APIKEY_VALUE: "k",
          MY_SECRET_VALUE: "s",
          SOME_TOKEN_THING: "t",
          MY_TOKEN: "t",
          APP_SECRET: "s",
          DB_PASSWORD: "p",
          DB_PASSWORD_HASH: "p",
          CLOUD_CREDENTIALS: "c",
          CLIENT_CREDENTIAL: "c",
          TLS_PRIVATE_KEY: "p",
        };
      },
    },
  });
  const result = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", "process.stdout.write(JSON.stringify(process.env))"],
    },
    h.exec,
  );
  assert.equal(result.status, "passed");
  const childEnv = JSON.parse(result.output_tail);
  assert.equal(childEnv.PATH, "/usr/bin:/bin");
  assert.equal(childEnv.HOME, "/home/tester");
  assert.equal(childEnv.LANG, "C.UTF-8");
  assert.equal(childEnv.TEST_FLAG, "keep");
  for (const key of [
    "DSH_WITNESS_CHECK_LOG_DIR", "DSH_WITNESS_SESSION_TOKEN", "OPENCODE_GO_API_KEY",
    "OPENROUTER_API_KEY", "OPENCODE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "CUSTOM_API_KEY",
    "CUSTOM_APIKEY_VALUE", "MY_SECRET_VALUE", "SOME_TOKEN_THING", "MY_TOKEN",
    "APP_SECRET", "DB_PASSWORD", "DB_PASSWORD_HASH",
    "CLOUD_CREDENTIALS", "CLIENT_CREDENTIAL", "TLS_PRIVATE_KEY",
  ]) {
    assert.equal(Object.hasOwn(childEnv, key), false, key);
    assert.equal(Object.hasOwn(h.calls.spawn[0].env, key), false, key);
  }
});

test("run_check reports process_spawned for pre- and post-spawn outcomes", async (t) => {
  const deniedHarness = makeHarness(t, {
    authorize() {
      return { rule: "deny_rule", message: "not allowed" };
    },
  });
  const denied = await deniedHarness.runtime.runCheck(
    { program: process.execPath, args: ["-e", "0"] },
    deniedHarness.exec,
  );
  assert.equal(denied.status, "denied");
  assert.equal(denied.process_spawned, false);

  const h = makeHarness(t, { limits: { graceMs: 100 } });
  const invalid = await h.runtime.runCheck({ program: "   " }, h.exec);
  assert.equal(invalid.status, "spawn_error");
  assert.equal(invalid.process_spawned, false);
  const beforeController = new AbortController();
  beforeController.abort();
  const preAbort = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "1"] },
    { ...h.exec, signal: beforeController.signal },
  );
  assert.equal(preAbort.status, "cancelled");
  assert.equal(preAbort.process_spawned, false);
  const ok = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    h.exec,
  );
  assert.equal(ok.process_spawned, true);

  const errorHarness = makeHarness(t, {
    limits: { graceMs: 30 },
    spawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      stdout.end();
      stderr.end();
      return {
        stdout,
        stderr,
        done: Promise.reject(new Error("runner failed after spawn")),
        terminate() {},
        waitForExit() {
          return Promise.resolve();
        },
      };
    },
  });
  const postError = await errorHarness.runtime.runCheck(
    { program: "cargo", args: ["test"] },
    errorHarness.exec,
  );
  assert.equal(postError.status, "infrastructure_error");
  assert.equal(postError.process_spawned, true);
  assert.equal(postError.log_status, "incomplete");
  assert.equal(postError.log_complete, false);

  const missingHarness = makeHarness(t, {
    limits: { graceMs: 30 },
    spawn() {
      const error = new Error("spawn missing ENOENT");
      error.code = "ENOENT";
      throw error;
    },
  });
  const missing = await missingHarness.runtime.runCheck(
    { program: "cargo", args: ["test"] },
    missingHarness.exec,
  );
  assert.equal(missing.status, "spawn_error");
  assert.equal(missing.process_spawned, false);

  const bwrapExecvpHarness = makeHarness(t, {
    limits: { graceMs: 30 },
    spawn() {
      throw new Error("bwrap: execvp missing: No such file or directory");
    },
  });
  const bwrapExecvp = await bwrapExecvpHarness.runtime.runCheck(
    { program: "cargo", args: ["test"] },
    bwrapExecvpHarness.exec,
  );
  assert.equal(bwrapExecvp.status, "spawn_error");
  assert.equal(bwrapExecvp.process_spawned, false);

  const doneMissingHarness = makeHarness(t, {
    limits: { graceMs: 30 },
    spawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      stdout.end();
      stderr.end();
      const error = new Error("runner exited missing ENOENT");
      error.code = "ENOENT";
      return {
        stdout,
        stderr,
        done: Promise.reject(error),
        terminate() {},
        waitForExit() {
          return Promise.resolve({ empty: true });
        },
      };
    },
  });
  const doneMissing = await doneMissingHarness.runtime.runCheck(
    { program: "cargo", args: ["test"] },
    doneMissingHarness.exec,
  );
  assert.equal(doneMissing.status, "spawn_error");
  assert.equal(doneMissing.process_spawned, false);
});

test("run_check uses built-in bwrap defaults without runner rules and honors snake_case rules", async (t) => {
  const hArray = makeHarness(t, { limits: { graceMs: 100 } });
  const infra = await hArray.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("bwrap: Creating namespace failed\\n");process.exit(1)'],
    },
    hArray.exec,
  );
  assert.equal(infra.status, "infrastructure_error");
  assert.equal(infra.exit_code, 1);
  const execvp = await hArray.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("bwrap: execvp missing: No such file or directory\\n");process.exit(1)'],
    },
    hArray.exec,
  );
  assert.equal(execvp.status, "spawn_error");

  const hObject = makeHarness(t, {
    limits: { graceMs: 100 },
    confine(argv) {
      return { argv };
    },
  });
  const objectInfra = await hObject.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("bwrap: Creating namespace failed\\n");process.exit(1)'],
    },
    hObject.exec,
  );
  assert.equal(objectInfra.status, "infrastructure_error");

  const snake = makeHarness(t, {
    limits: { graceMs: 100 },
    policy: {
      runner_failure_rules: [{
        fatal_signatures: ["snake-boom"],
        informational_lines: ["snake-noise"],
        allowed_exit_codes: [3],
      }],
    },
  });
  const snakeInfra = await snake.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("snake-boom\\n");process.exit(3)'],
    },
    snake.exec,
  );
  assert.equal(snakeInfra.status, "infrastructure_error");
  const snakeMismatch = await snake.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("snake-boom\\n");process.exit(1)'],
    },
    snake.exec,
  );
  assert.equal(snakeMismatch.status, "failed");
  const snakeInfo = await snake.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("snake-noise\\n");process.exit(3)'],
    },
    snake.exec,
  );
  assert.equal(snakeInfo.status, "failed");
});

test("custom runner rules still keep built-in bwrap spawn and infrastructure classification", async (t) => {
  const confined = {
    runnerFailureRules: [
      { fatalSignatures: ["custom-boom"], informationalLines: ["bwrap: custom-noise"] },
    ],
    informationalLines: ["bwrap: top-noise"],
  };
  assert.equal(
    classifyProcessOutcome({
      exitCode: 1,
      confined,
      stderrText: "bwrap: execvp missing: No such file or directory\n",
    }).status,
    "spawn_error",
  );
  assert.equal(
    classifyProcessOutcome({
      exitCode: 1,
      confined,
      stderrText: "bwrap: Creating namespace failed\n",
    }).status,
    "infrastructure_error",
  );
  assert.equal(
    classifyProcessOutcome({ exitCode: 1, confined, stderrText: "custom-boom\n" }).status,
    "infrastructure_error",
  );
  assert.equal(
    classifyProcessOutcome({ exitCode: 1, confined, stderrText: "bwrap: top-noise\n" }).status,
    "failed",
  );
  assert.equal(
    classifyProcessOutcome({ exitCode: 1, confined, stderrText: "bwrap: custom-noise\n" }).status,
    "failed",
  );

  const h = makeHarness(t, {
    limits: { graceMs: 100 },
    policy: {
      runnerFailureRules: [{ fatalSignatures: ["custom-boom"] }],
    },
  });
  const execvp = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("bwrap: execvp missing\\n");process.exit(1)'],
    },
    h.exec,
  );
  assert.equal(execvp.status, "spawn_error");
  const infra = await h.runtime.runCheck(
    {
      program: process.execPath,
      args: ["-e", 'process.stderr.write("bwrap: Creating namespace failed\\n");process.exit(1)'],
    },
    h.exec,
  );
  assert.equal(infra.status, "infrastructure_error");
});

test("classifyProcessOutcome scopes runner rules and ignores arbitrary rule keys", () => {
  const arbitrary = classifyProcessOutcome({
    exitCode: 1,
    confined: { runnerFailureRules: [{ label: "error" }] },
    stderrText: "error\n",
  });
  assert.equal(arbitrary.status, "failed");

  const scoped = {
    runnerFailureRules: [
      { fatalSignatures: ["noise"], informationalLines: ["noise"], allowedExitCodes: [1] },
      { fatalSignatures: ["boom"], allowedExitCodes: [2] },
    ],
  };
  assert.equal(
    classifyProcessOutcome({ exitCode: 1, confined: scoped, stderrText: "boom\n" }).status,
    "failed",
  );
  assert.equal(
    classifyProcessOutcome({ exitCode: 2, confined: scoped, stderrText: "boom\n" }).status,
    "infrastructure_error",
  );
  const informationalScoped = {
    runnerFailureRules: [
      { fatalSignatures: ["shared"], informationalLines: ["shared"], allowedExitCodes: [1] },
      { fatalSignatures: ["shared"], allowedExitCodes: [1] },
    ],
  };
  assert.equal(
    classifyProcessOutcome({
      exitCode: 1,
      confined: informationalScoped,
      stderrText: "shared\n",
    }).status,
    "infrastructure_error",
  );
});

test("createBoundedStderrCapture separates non-overlapping head and tail with a newline", () => {
  const capture = createBoundedStderrCapture(8, 19);
  capture.push(Buffer.from("HEADxxxx"));
  capture.push(Buffer.alloc(100, 0x79));
  capture.push(Buffer.from("bwrap: execvp tail\n"));
  const text = capture.text();
  assert.equal(text, "HEADxxxx\nbwrap: execvp tail\n");
  assert.equal(text.includes("xxxxbwrap"), false);
});

test("createCheckLogWriter marks incomplete logs and rejects non-private run directories", (t) => {
  const runDir = makeTempDir(t);
  const writer = createCheckLogWriter({ runDir, checkId: "incomplete-log" });
  writer.write("stdout", Buffer.from("partial"));
  writer.close({ incomplete: true });
  assert.equal(writer.log_status, "incomplete");
  assert.equal(writer.log_complete, false);
  assert.equal(writer.log_truncated, true);

  const openDir = makePrivateSubdir(runDir, "open-mode");
  chmodSync(openDir, 0o755);
  const rejected = createCheckLogWriter({ runDir: openDir, checkId: "x" });
  assert.equal(rejected.log_path, null);
  assert.equal(rejected.log_status, "unavailable");
  assert.equal(rejected.log_complete, false);
  assert.equal(rejected.log_error, "EPERM");
});

test("readCheckLogSlice revalidates run_dir and never stalls on max_bytes below 4", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "small-slices");
  const text = "é🚀abc";
  writeFileSync(record.log_path, text, { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  let cursor = 0;
  let rebuilt = "";
  for (let i = 0; i < 20; i += 1) {
    const slice = readCheckLogSlice({ record, offset_bytes: cursor, max_bytes: 1 });
    if (!slice.eof) {
      assert.ok(slice.next_offset_bytes > cursor, JSON.stringify(slice));
    }
    rebuilt += slice.content;
    if (slice.eof) break;
    cursor = slice.next_offset_bytes;
  }
  assert.equal(rebuilt, text);
  chmodSync(runDir, 0o755);
  t.after(() => {
    try {
      chmodSync(runDir, 0o700);
    } catch {
      // Ignore cleanup failure.
    }
  });
  assert.throws(
    () => readCheckLogSlice({ record }),
    error => error.code === "UNSAFE_RUN_DIR",
  );
});

test("readCheckLogSlice paginates a 4-byte UTF-8 boundary without skipping to EOF", (t) => {
  const runDir = makeTempDir(t);
  const record = makeRecord(runDir, "utf8-4-byte-skip");
  const suffix = "z".repeat(100);
  writeFileSync(record.log_path, "a" + "😀" + "😀" + suffix, { mode: 0o600 });
  chmodSync(record.log_path, 0o600);
  const first = readCheckLogSlice({ record, offset_bytes: 2, max_bytes: 4 });
  assert.equal(first.content, "😀");
  assert.equal(first.next_offset_bytes, 9);
  assert.equal(first.eof, false);
  assert.equal(first.truncated, true);
  let cursor = first.next_offset_bytes;
  let rest = "";
  for (let i = 0; i < 100; i += 1) {
    const slice = readCheckLogSlice({ record, offset_bytes: cursor, max_bytes: 4 });
    rest += slice.content;
    if (slice.eof) break;
    assert.ok(slice.next_offset_bytes > cursor, JSON.stringify(slice));
    cursor = slice.next_offset_bytes;
  }
  assert.equal(rest, suffix);
  assert.equal(first.content + rest, "😀" + suffix);
});

test("scopeKey uses JSON pairs and isolates empty scopes", (t) => {
  const h = makeHarness(t);
  const store = h.runtime.store;
  const exec = { agent: { id: "agent-1", session: { id: "session-A" } } };
  assert.equal(store.scopeKey(exec), JSON.stringify(["session-A", "agent-1"]));
  const first = {};
  const second = {};
  assert.notEqual(store.scopeKey(first), store.scopeKey(second));
  assert.notEqual(store.scopeKey(first), "\0");
  assert.equal(store.scopeKey(first), store.scopeKey(first));
});

test("run_check bounds a stalled terminate and destroys stalled streams", async (t) => {
  let destroyCalls = 0;
  const h = makeHarness(t, {
    limits: { graceMs: 20 },
    spawn() {
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      const originalDestroy = stdout.destroy.bind(stdout);
      stdout.destroy = (...args) => {
        destroyCalls += 1;
        return originalDestroy(...args);
      };
      return {
        stdout,
        stderr,
        done: new Promise(resolveDone => {
          setTimeout(() => resolveDone({ exitCode: null, signal: "SIGKILL" }), 30);
        }),
        terminate() {
          return new Promise(() => {});
        },
        waitForExit() {
          return Promise.resolve();
        },
      };
    },
  });
  const started = Date.now();
  const result = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "x"], timeout_ms: 10 },
    h.exec,
  );
  const elapsed = Date.now() - started;
  assert.equal(result.status, "timeout");
  assert.equal(result.process_spawned, true);
  assert.equal(result.cleanup_incomplete, true);
  assert.equal(result.log_status, "incomplete");
  assert.equal(result.log_complete, false);
  assert.ok(destroyCalls > 0);
  assert.ok(elapsed >= 2000, `expected bounded terminate wait, got ${elapsed}ms`);
  assert.ok(elapsed < 6000, `terminate wait hung for ${elapsed}ms`);
});

test("evictScopeRun enforces maxChecksPerRun on retained evicted records", async (t) => {
  const h = makeHarness(t, {
    limits: { maxTotalRuns: 1, maxChecksPerRun: 2, graceMs: 100 },
  });
  const scopeA = { agent: { id: "agent-a", session: { id: "session-a" } } };
  const scopeB = { agent: { id: "agent-b", session: { id: "session-b" } } };
  for (let i = 1; i <= 4; i += 1) {
    const result = await h.runtime.runCheck(
      { program: process.execPath, args: ["-e", `process.exit(0)`] },
      scopeA,
    );
    assert.equal(result.status, "passed");
  }
  const stateA = h.runtime.store.getScopeState(scopeA);
  assert.equal(stateA.checks.size, 2);
  assert.equal(stateA.evictedChecks.size, 2);
  const resultB = await h.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    scopeB,
  );
  assert.equal(resultB.status, "passed");
  assert.equal(stateA.runDir, null);
  assert.equal(stateA.checks.size, 0);
  assert.equal(stateA.evictedChecks.size, 2);
});

test("onStart runs only after policy allow and onAbort closes spawn failures", async (t) => {
  const events = [];
  const denied = makeHarness(t, {
    authorize: () => ({ rule: "blocked-command", message: "denied by policy" }),
    onStart: (id) => events.push(["start", id]),
    onAbort: (id, val) => events.push(["abort", id, val.status]),
  });
  const deniedRes = await denied.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    denied.exec,
  );
  assert.equal(deniedRes.status, "denied");
  assert.deepEqual(events, []);

  const spawnFailEvents = [];
  const spawnFail = makeHarness(t, {
    onStart: (id) => spawnFailEvents.push(["start", id]),
    onAbort: (id, val) => spawnFailEvents.push(["abort", id, val.status, val.process_spawned]),
    services: {
      subprocess: {
        spawn: async () => {
          const err = new Error("ENOENT: missing");
          err.code = "ENOENT";
          throw err;
        },
      },
    },
  });
  const failRes = await spawnFail.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    spawnFail.exec,
  );
  assert.equal(failRes.status, "spawn_error");
  assert.deepEqual(spawnFailEvents, [
    ["start", failRes.check_id],
    ["abort", failRes.check_id, "spawn_error", false],
  ]);

  const okEvents = [];
  const ok = makeHarness(t, {
    onStart: (id) => okEvents.push(["start", id]),
    onAbort: (id) => okEvents.push(["abort", id]),
  });
  const okRes = await ok.runtime.runCheck(
    { program: process.execPath, args: ["-e", "process.exit(0)"] },
    ok.exec,
  );
  assert.equal(okRes.status, "passed");
  assert.deepEqual(okEvents, [["start", okRes.check_id]]);
});
