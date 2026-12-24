import { test } from "node:test";
import assert from "node:assert/strict";
import {
  hasBundledShortFlag,
  classifyCheckInvocation,
  createTestOutcomeTracker,
} from "../jev-verifier.mjs";

function classify(program, args = [], extra = {}) {
  return classifyCheckInvocation({ program, args, ...extra });
}

function assertClassification(actual, expected) {
  for (const [key, value] of Object.entries(expected)) {
    assert.deepEqual(actual[key], value, `${key} mismatch`);
  }
}

test("hasBundledShortFlag", () => {
  assert.equal(hasBundledShortFlag("-h", "hV"), true);
  assert.equal(hasBundledShortFlag("-qV", "hV"), true);
  assert.equal(hasBundledShortFlag("-qv", "hV"), false);
  assert.equal(hasBundledShortFlag("--help", "hV"), false);
  assert.equal(hasBundledShortFlag("-", "hV"), false);
  assert.equal(hasBundledShortFlag("-1h", "hV"), false);
  assert.equal(hasBundledShortFlag("-h", ["h", "V"]), true);
});

test("classifyCheckInvocation returns base metadata and empty invocation", () => {
  const empty = classify("   ", ["test"]);
  assertClassification(empty, {
    program: "   ",
    args: ["test"],
    base_program: "",
    normalized_invocation: "",
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "empty_invocation",
    may_mutate: true,
    test_runner: null,
  });

  const pathProgram = classify("/usr/bin/cargo", ["test"]);
  assert.equal(pathProgram.program, "/usr/bin/cargo");
  assert.equal(pathProgram.base_program, "cargo");
  assert.equal(pathProgram.normalized_invocation, "cargo test");
});

test("cargo test scopes, filters, values, and special flags", () => {
  assertClassification(classify("cargo", ["test"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: "cargo_test",
  });

  assertClassification(classify("cargo", ["+nightly", "--color", "auto", "test"]), {
    verification_scope: "full",
    eligibility_reason: "eligible_test",
  });
  assertClassification(classify("cargo", ["test", "--features", "foo"]), {
    verification_scope: "full",
  });
  assertClassification(classify("cargo", ["test", "--", "--test-threads", "4"]), {
    verification_scope: "full",
  });
  assertClassification(classify("cargo", ["test", "--lib"]), {
    verification_scope: "filtered",
  });
  assertClassification(classify("cargo", ["test", "my_filter"]), {
    verification_scope: "filtered",
  });
  assertClassification(classify("cargo", ["test", "--", "my_filter"]), {
    verification_scope: "filtered",
  });
  assertClassification(classify("cargo", ["test", "--exact"]), {
    verification_scope: "filtered",
  });
  assertClassification(classify("cargo", ["test", "--no-run"]), {
    verifier_kind: "compile",
    verification_scope: "compile_only",
    proof_eligible: false,
    eligibility_reason: "compile_only",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["test", "--list"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "list_only",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["test", "--", "--list"]), {
    eligibility_reason: "list_only",
  });
  assertClassification(classify("cargo", ["test", "--help"]), {
    eligibility_reason: "help_or_version",
    may_mutate: false,
  });
  assertClassification(classify("cargo", ["test", "--", "--version"]), {
    eligibility_reason: "help_or_version",
  });
});

test("cargo external scope and manifest paths", () => {
  const options = { workdir: "/repo/pkg", workspace: "/repo" };
  assertClassification(
    classify("cargo", ["test", "--manifest-path", "Cargo.toml"], options),
    { verification_scope: "full", eligibility_reason: "eligible_test" },
  );
  assertClassification(
    classify("cargo", ["test", "--manifest-path", "../../Cargo.toml"], options),
    {
      verifier_kind: "unknown",
      verification_scope: "non_proof",
      proof_eligible: false,
      eligibility_reason: "external_scope",
      may_mutate: true,
      test_runner: null,
    },
  );
  assertClassification(
    classify("cargo", ["--manifest-path", "/outside/Cargo.toml", "test"], options),
    { eligibility_reason: "external_scope", may_mutate: true },
  );
  assertClassification(
    classify("cargo", ["--config", "foo=bar", "test"], options),
    { eligibility_reason: "external_scope", may_mutate: true },
  );
  assertClassification(
    classify("cargo", ["-C", "/outside", "test"], options),
    { eligibility_reason: "external_scope", may_mutate: true },
  );
  assertClassification(
    classify("cargo", ["-C", "subdir", "test"], options),
    { eligibility_reason: "eligible_test" },
  );
});

test("cargo nextest", () => {
  assertClassification(classify("cargo", ["nextest", "list"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "list_only",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["nextest", "run"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: "cargo_nextest",
  });
  assertClassification(classify("cargo", ["nextest", "run", "-E", "test(foo)"]), {
    verification_scope: "filtered",
    test_runner: "cargo_nextest",
  });
  assertClassification(classify("cargo", ["nextest", "run", "--no-run"]), {
    verifier_kind: "compile",
    verification_scope: "compile_only",
    eligibility_reason: "compile_only",
    test_runner: null,
  });
  assertClassification(classify("cargo", ["nextest", "run", "--list"]), {
    eligibility_reason: "list_only",
  });
  assertClassification(
    classify("cargo", ["nextest", "run", "--junit-path", "out.xml"]),
    {
      eligibility_reason: "mutating_flag",
      may_mutate: true,
      test_runner: null,
    },
  );
  assertClassification(classify("cargo", ["nextest", "archive"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
    test_runner: null,
  });
});

test("cargo check, clippy, fmt, build and unsupported", () => {
  assertClassification(classify("cargo", ["check"]), {
    verifier_kind: "compile",
    verification_scope: "compile_only",
    proof_eligible: true,
    eligibility_reason: "eligible_compile",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["check", "--help"]), {
    eligibility_reason: "help_or_version",
  });
  assertClassification(classify("cargo", ["clippy"]), {
    verifier_kind: "lint",
    verification_scope: "lint",
    proof_eligible: true,
    eligibility_reason: "eligible_lint",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["clippy", "--fix"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "mutating_flag",
    may_mutate: true,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["fmt", "--check"]), {
    verifier_kind: "format",
    verification_scope: "format",
    proof_eligible: true,
    eligibility_reason: "eligible_format",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["fmt", "--", "--check"]), {
    eligibility_reason: "eligible_format",
  });
  assertClassification(classify("cargo", ["fmt", "--", "--", "--check"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("cargo", ["fmt"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("cargo", ["build"]), {
    verifier_kind: "compile",
    verification_scope: "compile_only",
    proof_eligible: false,
    eligibility_reason: "compile_only",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("cargo", ["publish"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
    test_runner: null,
  });
});

test("rustfmt", () => {
  assertClassification(classify("rustfmt", ["--check", "src/lib.rs"]), {
    verifier_kind: "format",
    verification_scope: "format",
    proof_eligible: true,
    eligibility_reason: "eligible_format",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("rustfmt", ["--", "--check"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("rustfmt", ["--help"]), {
    eligibility_reason: "help_or_version",
    may_mutate: false,
  });
});

test("git scopes and diff", () => {
  assertClassification(classify("git", ["--no-pager", "diff", "--check"]), {
    verifier_kind: "diff",
    verification_scope: "diff",
    proof_eligible: true,
    eligibility_reason: "eligible_diff",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("git", ["diff", "--", "--check"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "unsupported_invocation",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("git", ["diff", "--output", "patch.diff"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("git", ["diff", "--help"]), {
    eligibility_reason: "help_or_version",
  });
  assertClassification(classify("git", ["-C", "/other", "diff", "--check"]), {
    eligibility_reason: "external_scope",
    may_mutate: false,
  });
  assertClassification(
    classify("git", ["-C", "/other", "diff", "--check", "--output=x"]),
    { eligibility_reason: "external_scope", may_mutate: true },
  );
  assertClassification(classify("git", ["-c", "core.pager=cat", "status"]), {
    eligibility_reason: "external_scope",
    may_mutate: false,
  });
  assertClassification(classify("git", ["status"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "unsupported_invocation",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("git", ["commit", "-m", "x"]), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
  });
});

test("node test, verify.mjs and option handling", () => {
  assertClassification(classify("node", ["--test"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: "node_test",
  });
  assertClassification(classify("node", ["--test", "tests/a.test.mjs"]), {
    verification_scope: "filtered",
    test_runner: "node_test",
  });
  assertClassification(classify("node", ["--test", "--test-name-pattern", "foo"]), {
    verification_scope: "filtered",
    test_runner: "node_test",
  });
  assertClassification(classify("node", ["--test", "--test-only"]), {
    verification_scope: "filtered",
    test_runner: "node_test",
  });
  assertClassification(classify("node", ["--test", "--require", "./setup.mjs"]), {
    verification_scope: "full",
    test_runner: "node_test",
  });
  assertClassification(classify("node", ["--test=foo"]), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
  });
  assertClassification(classify("node", ["-e", "console.log(1)"]), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
  });
  assertClassification(classify("node", ["-c", "file.js"]), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: false,
  });
  assertClassification(classify("node", ["--test", "--watch"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("node", ["--test-update-snapshots", "--test"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("node", ["verify.mjs"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("node", ["scripts/verify.mjs", "--watch"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("node", ["--help"]), {
    eligibility_reason: "help_or_version",
    may_mutate: false,
  });
  assertClassification(classify("node", ["script.js"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
    test_runner: null,
  });
});

test("pytest scopes, list/dry-run/mutating, and python -m", () => {
  assertClassification(classify("pytest"), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["tests/test_a.py"]), {
    verification_scope: "filtered",
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["-k", "foo"]), {
    verification_scope: "filtered",
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["--maxfail=1"]), {
    verification_scope: "filtered",
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["--tb", "short"]), {
    verification_scope: "full",
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["--", "--help"]), {
    verification_scope: "filtered",
    test_runner: "pytest",
  });
  assertClassification(classify("python3", ["-m", "pytest", "-q"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    test_runner: "pytest",
  });
  assertClassification(classify("pytest", ["--collect-only"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "list_only",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("pytest", ["--setup-plan"]), {
    eligibility_reason: "dry_run",
    may_mutate: false,
  });
  assertClassification(classify("pytest", ["--junitxml=out.xml"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
    test_runner: null,
  });
  assertClassification(classify("pytest", ["--cov-report=term"]), {
    eligibility_reason: "eligible_test",
  });
  assertClassification(classify("pytest", ["--cov-report", "term"]), {
    verification_scope: "full",
    eligibility_reason: "eligible_test",
  });
  assertClassification(classify("pytest", ["--cov-report=html"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("pytest", ["--help"]), {
    eligibility_reason: "help_or_version",
    may_mutate: false,
  });
  assertClassification(classify("pytest", ["-qV"]), {
    eligibility_reason: "help_or_version",
  });
});

test("preserved verification commands", () => {
  assertClassification(classify("python", ["-m", "unittest"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("ruff", ["check"]), {
    verifier_kind: "lint",
    verification_scope: "lint",
    proof_eligible: true,
    eligibility_reason: "eligible_lint",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("python", ["-m", "ruff", "format", "--check"]), {
    verifier_kind: "format",
    verification_scope: "format",
    eligibility_reason: "eligible_format",
  });
  assertClassification(classify("ruff", ["check", "--fix"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("ruff", ["format"]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("black", ["--check", "."]), {
    verifier_kind: "format",
    verification_scope: "format",
    proof_eligible: true,
    eligibility_reason: "eligible_format",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("python", ["-m", "black", "--diff"]), {
    eligibility_reason: "eligible_format",
  });
  assertClassification(classify("black", ["."]), {
    eligibility_reason: "mutating_flag",
    may_mutate: true,
  });
  assertClassification(classify("mypy", ["src"]), {
    verifier_kind: "lint",
    verification_scope: "lint",
    proof_eligible: true,
    eligibility_reason: "eligible_lint",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("go", ["test", "./..."]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("go", ["test", "-list", "."]), {
    eligibility_reason: "list_only",
    may_mutate: false,
  });
  assertClassification(classify("npm", ["test"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("pnpm", ["run", "check"]), {
    eligibility_reason: "eligible_test",
  });
  assertClassification(classify("yarn", ["test", "--", "--listTests"]), {
    eligibility_reason: "list_only",
    may_mutate: false,
  });
  assertClassification(classify("make", ["test"]), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
  assertClassification(classify("make", ["-n", "test"]), {
    eligibility_reason: "dry_run",
    may_mutate: false,
  });
  assertClassification(classify("check-local.sh", []), {
    verifier_kind: "test",
    verification_scope: "full",
    proof_eligible: true,
    eligibility_reason: "eligible_test",
    may_mutate: false,
    test_runner: null,
  });
});

test("unknown commands and shells", () => {
  assertClassification(classify("bash", ["-c", "echo hi"]), {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
    test_runner: null,
  });
  assertClassification(classify("python3", ["-c", "print(1)"]), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
  });
  assertClassification(classify("something", []), {
    eligibility_reason: "unsupported_invocation",
    may_mutate: true,
  });
});

test("tracker: cargo_test streaming, ANSI, and zero/missing summaries", () => {
  const tracker = createTestOutcomeTracker("cargo_test");
  const text =
    "\x1b[32mtest result: ok. 2 passed; 1 failed; 1 ignored; 0 measured; 3 filtered out; finished in 0.01s\x1b[0m\r\n" +
    "test result: FAILED. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n";
  const bytes = Buffer.from(text, "utf8");
  tracker.push(bytes.subarray(0, 7));
  tracker.push(bytes.subarray(7, 41));
  tracker.push(bytes.subarray(41));
  tracker.push("partial line without newline");
  assert.deepEqual(tracker.finish(0), {
    runner: "cargo_test",
    summary_seen: true,
    zero_tests: false,
    tests_passed: 6,
    tests_failed: 1,
    tests_skipped: 1,
    tests_filtered: 3,
    reason: null,
  });

  const zero = createTestOutcomeTracker("cargo_test");
  zero.push("test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out\n");
  assert.deepEqual(zero.finish(0), {
    runner: "cargo_test",
    summary_seen: true,
    zero_tests: true,
    tests_passed: 0,
    tests_failed: 0,
    tests_skipped: 2,
    tests_filtered: 0,
    reason: "zero_tests",
  });

  const missing = createTestOutcomeTracker("cargo_test");
  missing.push("compiling...\n");
  assertClassification(missing.finish(0), {
    summary_seen: false,
    zero_tests: true,
    tests_passed: 0,
    tests_failed: 0,
    reason: "missing_test_summary",
  });

  const incomplete = createTestOutcomeTracker("cargo_test");
  incomplete.push("compiling...\n");
  assertClassification(incomplete.finish(0, { completeOutput: false }), {
    summary_seen: false,
    zero_tests: false,
    tests_passed: 0,
    tests_failed: 0,
  });
});

test("tracker: cargo_nextest summaries and no tests", () => {
  const tracker = createTestOutcomeTracker("cargo_nextest");
  tracker.push("Summary [   0.004s] 5 tests run: 4 passed, 1 failed, 2 skipped\n");
  assertClassification(tracker.finish(1), {
    runner: "cargo_nextest",
    summary_seen: true,
    zero_tests: false,
    tests_passed: 4,
    tests_failed: 1,
    tests_skipped: 2,
  });

  const noTests = createTestOutcomeTracker("cargo_nextest");
  noTests.push("info: no tests to run\n");
  assertClassification(noTests.finish(0), {
    summary_seen: true,
    zero_tests: true,
  });

  const zeroSummary = createTestOutcomeTracker("cargo_nextest");
  zeroSummary.push("Summary [   0.001s] 0 tests run: 0 passed, 0 failed, 0 skipped\n");
  assertClassification(zeroSummary.finish(0), {
    summary_seen: true,
    zero_tests: true,
  });
});

test("tracker: node_test TAP and spec output", () => {
  const tap = createTestOutcomeTracker("node_test");
  tap.push("# tests 7\n# pass 3\n# fail 1\n# cancelled 1\n# skipped 1\n# todo 1\n");
  assert.deepEqual(tap.finish(0), {
    runner: "node_test",
    summary_seen: true,
    zero_tests: false,
    tests_passed: 3,
    tests_failed: 2,
    tests_skipped: 2,
    tests_filtered: 0,
    reason: null,
  });

  const spec = createTestOutcomeTracker("node_test");
  const out = "\x1b[36mℹ tests 4\x1b[0m\nℹ pass 2\nℹ fail 1\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0\n";
  for (const ch of out) spec.push(ch);
  assert.deepEqual(spec.finish(0), {
    runner: "node_test",
    summary_seen: true,
    zero_tests: false,
    tests_passed: 2,
    tests_failed: 1,
    tests_skipped: 1,
    tests_filtered: 0,
    reason: null,
  });

  const zero = createTestOutcomeTracker("node_test");
  zero.push("ℹ tests 0\nℹ pass 0\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\n");
  assertClassification(zero.finish(0), {
    summary_seen: true,
    zero_tests: true,
    tests_passed: 0,
    tests_failed: 0,
  });
});

test("tracker: pytest exit 5, no tests, collected zero, summary counts", () => {
  const exit5 = createTestOutcomeTracker("pytest");
  assert.deepEqual(exit5.finish(5), {
    runner: "pytest",
    summary_seen: false,
    zero_tests: true,
    tests_passed: 0,
    tests_failed: 0,
    tests_skipped: 0,
    tests_filtered: 0,
    reason: "pytest_exit_5",
  });

  const noTests = createTestOutcomeTracker("pytest");
  noTests.push("collected 0 items\n\nno tests ran in 0.02s\n");
  assertClassification(noTests.finish(5), {
    summary_seen: true,
    zero_tests: true,
    reason: "pytest_exit_5",
  });

  const collectedZero = createTestOutcomeTracker("pytest");
  collectedZero.push("collected 0 items\n");
  assertClassification(collectedZero.finish(0), {
    zero_tests: true,
  });

  const summary = createTestOutcomeTracker("pytest");
  const text =
    "collected 8 items\n" +
    "tests/test_a.py .F\n" +
    "======= 3 passed, 2 failed, 1 error, 1 skipped, 1 deselected in 0.12s =======\n";
  for (const ch of text) summary.push(ch);
  assert.deepEqual(summary.finish(1), {
    runner: "pytest",
    summary_seen: true,
    zero_tests: false,
    tests_passed: 3,
    tests_failed: 3,
    tests_skipped: 1,
    tests_filtered: 1,
    reason: null,
  });
});

test("tracker: line buffer capping and decoders", () => {
  const tracker = createTestOutcomeTracker("pytest");
  tracker.push("a".repeat(70000) + "\n");
  tracker.push("1 passed in 0.01s\n");
  assertClassification(tracker.finish(0), {
    summary_seen: true,
    tests_passed: 1,
    zero_tests: false,
  });

  const splitDecoder = createTestOutcomeTracker("node_test");
  const bytes = Buffer.from("ℹ tests 1\nℹ pass 1\n", "utf8");
  for (let i = 0; i < bytes.length; i++) {
    splitDecoder.push(bytes.subarray(i, i + 1));
  }
  assertClassification(splitDecoder.finish(0), {
    summary_seen: true,
    tests_passed: 1,
    tests_failed: 0,
    zero_tests: false,
  });
});
