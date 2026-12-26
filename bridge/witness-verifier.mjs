import path from "node:path";

const HELP_VERSION_SHORT_FLAGS = "hV";

export function hasBundledShortFlag(token, flags) {
  if (typeof token !== "string" || !/^-[A-Za-z]+$/.test(token)) {
    return false;
  }
  const flagChars = new Set();
  if (typeof flags === "string") {
    for (const ch of flags) flagChars.add(ch);
  } else if (flags && typeof flags[Symbol.iterator] === "function") {
    for (const item of flags) {
      if (typeof item === "string") {
        for (const ch of item) flagChars.add(ch);
      }
    }
  }
  for (const ch of token.slice(1)) {
    if (flagChars.has(ch)) return true;
  }
  return false;
}

function isHelpVersionToken(token) {
  return (
    token === "-h" ||
    token === "--help" ||
    token === "-V" ||
    token === "--version" ||
    hasBundledShortFlag(token, HELP_VERSION_SHORT_FLAGS)
  );
}

function hasStandardHelp(args, { includeLowerV = false } = {}) {
  for (const token of args) {
    if (token === "--") break;
    if (isHelpVersionToken(token)) return true;
    if (includeLowerV && token === "-v") return true;
  }
  return false;
}

function matchLongOpt(token, names) {
  for (const name of names) {
    if (token === name) return { matched: true, exact: true };
    if (token.startsWith(name + "=")) return { matched: true, exact: false };
  }
  return { matched: false, exact: false };
}

function matchShortOpt(token, names) {
  for (const name of names) {
    if (token === name) return { matched: true, exact: true };
    if (token.startsWith(name) && token.length > name.length) {
      return { matched: true, exact: false };
    }
  }
  return { matched: false, exact: false };
}

function matchValueOpt(token, longNames, shortNames) {
  const longMatch = matchLongOpt(token, longNames);
  if (longMatch.matched) return longMatch;
  return matchShortOpt(token, shortNames);
}

function pathOutsideWorkspace(value, workdir, workspace) {
  const wsRaw = typeof workspace === "string" ? workspace.trim() : "";
  const wdRaw = typeof workdir === "string" ? workdir.trim() : "";
  const configuredWs = wsRaw ? path.resolve(wsRaw) : null;
  const resolvedWd = wdRaw
    ? path.isAbsolute(wdRaw)
      ? path.resolve(wdRaw)
      : path.resolve(configuredWs ?? process.cwd(), wdRaw)
    : null;
  const ws = configuredWs ?? resolvedWd ?? process.cwd();
  const wd = resolvedWd ?? ws;
  if (value === undefined || value === null || value === "") return false;
  const val = String(value);
  const resolved = path.isAbsolute(val) ? path.resolve(val) : path.resolve(wd, val);
  const rel = path.relative(ws, resolved);
  return rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel);
}

function workdirOutsideWorkspace(workdir, workspace) {
  const wsRaw = typeof workspace === "string" ? workspace.trim() : "";
  const wdRaw = typeof workdir === "string" ? workdir.trim() : "";
  if (!wsRaw || !wdRaw) return false;
  if (
    wdRaw === "~" ||
    wdRaw.startsWith("~/") ||
    wdRaw.startsWith("$HOME") ||
    wdRaw.startsWith("${HOME}")
  ) {
    return true;
  }
  const ws = path.resolve(wsRaw);
  const wd = path.isAbsolute(wdRaw) ? path.resolve(wdRaw) : path.resolve(ws, wdRaw);
  const rel = path.relative(ws, wd);
  return rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel);
}

const CARGO_TEST_VALUE_LONG = [
  "--features",
  "--target",
  "--target-dir",
  "--color",
  "--message-format",
  "--jobs",
  "--test-threads",
  "--format",
  "--profile",
  "--manifest-path",
  "--config",
];
const CARGO_TEST_VALUE_SHORT = ["-F", "-j", "-C"];
const CARGO_SELECTOR_VALUE_LONG = [
  "--package",
  "--bin",
  "--test",
  "--bench",
  "--example",
  "--skip",
  "--exclude",
];
const CARGO_SELECTOR_VALUE_SHORT = ["-p"];
const CARGO_SELECTOR_BOOL = new Set([
  "--lib",
  "--bins",
  "--tests",
  "--benches",
  "--examples",
  "--doc",
  "--exact",
  "--ignored",
  "--include-ignored",
]);

const CARGO_SCOPE_VALUE_LONG = [
  "--color",
  "--features",
  "--target",
  "--target-dir",
  "--message-format",
  "--jobs",
  "--test-threads",
  "--format",
  "--profile",
  "--package",
  "--bin",
  "--test",
  "--bench",
  "--example",
  "--skip",
  "--explain",
  "--filter-expr",
  "--partition",
  "--run-ignored",
  "--config-file",
  "--tool-config-file",
];
const CARGO_SCOPE_VALUE_SHORT = ["-F", "-j", "-p", "-E", "-Z"];

function cargoScopeIsExternal(args, workdir, workspace) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;

    if (token === "--config" || token.startsWith("--config=")) {
      return true;
    }

    if (token === "-C" || (token.startsWith("-C") && token.length > 2)) {
      let value;
      if (token === "-C") {
        value = args[i + 1];
        i++;
      } else {
        value = token.slice(2);
        if (value.startsWith("=")) value = value.slice(1);
      }
      if (pathOutsideWorkspace(value, workdir, workspace)) return true;
      continue;
    }

    if (
      token === "--manifest-path" ||
      token.startsWith("--manifest-path=")
    ) {
      let value;
      if (token === "--manifest-path") {
        value = args[i + 1];
        i++;
      } else {
        value = token.slice("--manifest-path=".length);
      }
      if (pathOutsideWorkspace(value, workdir, workspace)) return true;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      CARGO_SCOPE_VALUE_LONG,
      CARGO_SCOPE_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }
  }
  return false;
}

function findCargoSubcommand(args) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;
    if (isHelpVersionToken(token)) {
      return { help: true, subcommand: null, subArgs: [] };
    }
    if (token.startsWith("+")) continue;

    if (
      token === "-C" ||
      token === "--manifest-path" ||
      token === "--config"
    ) {
      i++;
      continue;
    }
    if (
      token.startsWith("-C") ||
      token.startsWith("--manifest-path=") ||
      token.startsWith("--config=")
    ) {
      continue;
    }

    if (token === "--color" || token === "-Z" || token === "--explain") {
      i++;
      continue;
    }
    if (
      token.startsWith("--color=") ||
      (token.startsWith("-Z") && token.length > 2) ||
      token.startsWith("--explain=")
    ) {
      continue;
    }

    if (
      token === "--quiet" ||
      token === "-q" ||
      token === "--verbose" ||
      token === "-v" ||
      token === "--offline" ||
      token === "--frozen" ||
      token === "--locked"
    ) {
      continue;
    }
    if (/^-[qv]+$/.test(token)) continue;

    if (token.startsWith("-")) continue;

    return {
      help: false,
      subcommand: token,
      subArgs: args.slice(i + 1),
    };
  }
  return { help: false, subcommand: null, subArgs: [] };
}

function baseResult(ctx, overrides) {
  return {
    program: ctx.rawProgram,
    args: ctx.args,
    base_program: ctx.baseProgram,
    normalized_invocation: ctx.normalizedInvocation,
    verifier_kind: overrides.verifier_kind ?? "unknown",
    verification_scope: overrides.verification_scope ?? "non_proof",
    proof_eligible: overrides.proof_eligible ?? false,
    eligibility_reason: overrides.eligibility_reason,
    may_mutate: overrides.may_mutate ?? false,
    test_runner: overrides.test_runner ?? null,
  };
}

function reject(ctx, reason, mayMutate = false) {
  return baseResult(ctx, {
    verifier_kind: "unknown",
    verification_scope: "non_proof",
    proof_eligible: false,
    eligibility_reason: reason,
    may_mutate: mayMutate,
    test_runner: null,
  });
}

function eligible(ctx, kind, scope, reason, runner = null) {
  return baseResult(ctx, {
    verifier_kind: kind,
    verification_scope: scope,
    proof_eligible: true,
    eligibility_reason: reason,
    may_mutate: false,
    test_runner: runner,
  });
}

function compileOnly(ctx, proofEligible = false) {
  return baseResult(ctx, {
    verifier_kind: "compile",
    verification_scope: "compile_only",
    proof_eligible: proofEligible,
    eligibility_reason: proofEligible ? "eligible_compile" : "compile_only",
    may_mutate: false,
    test_runner: null,
  });
}

function classifyCargoTest(ctx, args) {
  let afterDoubleDash = false;
  let noRun = false;
  let list = false;
  let help = false;
  let filtered = false;
  let mutating = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--" && !afterDoubleDash) {
      afterDoubleDash = true;
      continue;
    }

    if (isHelpVersionToken(token)) {
      help = true;
      continue;
    }
    if (token === "--list") {
      list = true;
      continue;
    }
    if (!afterDoubleDash && token === "--no-run") {
      noRun = true;
      continue;
    }
    if (token === "--logfile" || token.startsWith("--logfile=")) {
      mutating = true;
      if (token === "--logfile" && i + 1 < args.length) i++;
      continue;
    }

    const selectorValue = matchValueOpt(
      token,
      CARGO_SELECTOR_VALUE_LONG,
      CARGO_SELECTOR_VALUE_SHORT,
    );
    if (selectorValue.matched) {
      filtered = true;
      if (selectorValue.exact && i + 1 < args.length) i++;
      continue;
    }

    if (CARGO_SELECTOR_BOOL.has(token)) {
      filtered = true;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      CARGO_TEST_VALUE_LONG,
      CARGO_TEST_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }

    if (token.startsWith("-")) continue;
    filtered = true;
  }

  if (noRun) return compileOnly(ctx, false);
  if (list) return reject(ctx, "list_only", false);
  if (help) return reject(ctx, "help_or_version", false);
  if (mutating) return reject(ctx, "mutating_flag", true);

  return eligible(
    ctx,
    "test",
    filtered ? "filtered" : "full",
    "eligible_test",
    "cargo_test",
  );
}

const NEXTEST_MUTATING_FLAGS = [
  "--extract-to",
  "--archive-file",
  "--junit-path",
];

function isNextestMutatingToken(token) {
  for (const flag of NEXTEST_MUTATING_FLAGS) {
    if (token === flag || token.startsWith(flag + "=")) return true;
  }
  return false;
}

const NEXTEST_SELECTOR_BOOL = new Set([
  "--lib",
  "--bins",
  "--tests",
  "--benches",
  "--examples",
  "--doc",
]);
const NEXTEST_SELECTOR_VALUE_LONG = [
  "--filter-expr",
  "--package",
  "--bin",
  "--test",
  "--bench",
  "--example",
  "--partition",
  "--run-ignored",
  "--exclude",
];
const NEXTEST_SELECTOR_VALUE_SHORT = ["-E", "-p"];
const NEXTEST_VALUE_LONG = [
  ...CARGO_TEST_VALUE_LONG,
  "--config-file",
  "--tool-config-file",
  "--retries",
  "--failure-output",
  "--success-output",
  "--status-level",
  "--final-status-level",
  "--capture",
];
const NEXTEST_VALUE_SHORT = [...CARGO_TEST_VALUE_SHORT];

function classifyCargoNextestRun(ctx, args) {
  let afterDoubleDash = false;
  let noRun = false;
  let list = false;
  let help = false;
  let mutating = false;
  let filtered = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--" && !afterDoubleDash) {
      afterDoubleDash = true;
      continue;
    }

    if (isHelpVersionToken(token)) {
      help = true;
      continue;
    }
    if (token === "--list") {
      list = true;
      continue;
    }
    if (!afterDoubleDash && token === "--no-run") {
      noRun = true;
      continue;
    }
    if (!afterDoubleDash && isNextestMutatingToken(token)) {
      mutating = true;
      continue;
    }

    const selectorValue = matchValueOpt(
      token,
      NEXTEST_SELECTOR_VALUE_LONG,
      NEXTEST_SELECTOR_VALUE_SHORT,
    );
    if (selectorValue.matched) {
      filtered = true;
      if (selectorValue.exact && i + 1 < args.length) i++;
      continue;
    }
    if (NEXTEST_SELECTOR_BOOL.has(token)) {
      filtered = true;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      NEXTEST_VALUE_LONG,
      NEXTEST_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }

    if (token.startsWith("-")) continue;
    filtered = true;
  }

  if (noRun) return compileOnly(ctx, false);
  if (list) return reject(ctx, "list_only", false);
  if (help) return reject(ctx, "help_or_version", false);
  if (mutating) return reject(ctx, "mutating_flag", true);

  return eligible(
    ctx,
    "test",
    filtered ? "filtered" : "full",
    "eligible_test",
    "cargo_nextest",
  );
}

function classifyCargoNextest(ctx, args) {
  let action = null;
  let actionArgs = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;
    if (isHelpVersionToken(token)) {
      return reject(ctx, "help_or_version", false);
    }
    if (token.startsWith("-")) return reject(ctx, "unsupported_invocation", false);
    action = token;
    actionArgs = args.slice(i + 1);
    break;
  }

  if (!action) return reject(ctx, "unsupported_invocation", true);

  if (action === "list") {
    if (actionArgs.some((token) => isHelpVersionToken(token))) {
      return reject(ctx, "help_or_version", false);
    }
    return reject(ctx, "list_only", false);
  }

  if (action === "run") {
    return classifyCargoNextestRun(ctx, actionArgs);
  }

  return reject(ctx, "unsupported_invocation", true);
}

function classifyCargoCheck(ctx, args) {
  if (args.some((token) => isHelpVersionToken(token))) {
    return reject(ctx, "help_or_version", false);
  }
  return compileOnly(ctx, true);
}

function classifyCargoBuild(ctx, args) {
  if (args.some((token) => isHelpVersionToken(token))) {
    return reject(ctx, "help_or_version", false);
  }
  return compileOnly(ctx, false);
}

function classifyCargoClippy(ctx, args) {
  if (args.some((token) => isHelpVersionToken(token))) {
    return reject(ctx, "help_or_version", false);
  }
  let afterDoubleDash = false;
  for (const token of args) {
    if (token === "--" && !afterDoubleDash) {
      afterDoubleDash = true;
      continue;
    }
    if (
      !afterDoubleDash &&
      (token === "--fix" ||
        token.startsWith("--fix=") ||
        token === "--fix-only" ||
        token.startsWith("--fix-only="))
    ) {
      return reject(ctx, "mutating_flag", true);
    }
  }
  return eligible(ctx, "lint", "lint", "eligible_lint", null);
}

const CARGO_FMT_VALUE_LONG = [
  "--package",
  "--manifest-path",
  "--message-format",
  "--color",
  "--config",
  "--config-path",
  "--edition",
  "--style-edition",
  "--emit",
  "--file-lines",
  "--print-config",
  "--log-file",
  "--target-dir",
  "--profile",
  "--features",
  "--target",
];
const CARGO_FMT_VALUE_SHORT = ["-p", "-F", "-j", "-C"];

function classifyCargoFmt(ctx, args) {
  let afterFirstDoubleDash = false;
  let hasCheck = false;
  let hasHelp = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") {
      if (!afterFirstDoubleDash) {
        afterFirstDoubleDash = true;
        continue;
      }
      break;
    }
    if (isHelpVersionToken(token)) {
      hasHelp = true;
      break;
    }
    const valueMatch = matchValueOpt(
      token,
      CARGO_FMT_VALUE_LONG,
      CARGO_FMT_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }
    if (token === "--check") {
      hasCheck = true;
    }
  }

  if (hasHelp) return reject(ctx, "help_or_version", false);
  if (hasCheck) {
    return eligible(ctx, "format", "format", "eligible_format", null);
  }
  return reject(ctx, "mutating_flag", true);
}

function classifyCargo(ctx, args) {
  if (cargoScopeIsExternal(args, ctx.workdir, ctx.workspace)) {
    return reject(ctx, "external_scope", true);
  }

  const found = findCargoSubcommand(args);
  if (found.help) return reject(ctx, "help_or_version", false);
  const { subcommand, subArgs } = found;

  if (subcommand === "test") return classifyCargoTest(ctx, subArgs);
  if (subcommand === "nextest") return classifyCargoNextest(ctx, subArgs);
  if (subcommand === "check") return classifyCargoCheck(ctx, subArgs);
  if (subcommand === "clippy") return classifyCargoClippy(ctx, subArgs);
  if (subcommand === "fmt") return classifyCargoFmt(ctx, subArgs);
  if (subcommand === "build") return classifyCargoBuild(ctx, subArgs);
  return reject(ctx, "unsupported_invocation", true);
}

const RUSTFMT_VALUE_LONG = [
  "--edition",
  "--style-edition",
  "--config",
  "--config-path",
  "--file-lines",
  "--emit",
  "--print-config",
  "--color",
  "--log-file",
];

function classifyRustfmt(ctx, args) {
  let hasCheck = false;
  let hasHelp = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;
    if (isHelpVersionToken(token)) {
      hasHelp = true;
      break;
    }
    const valueMatch = matchValueOpt(token, RUSTFMT_VALUE_LONG, []);
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }
    if (token === "--check") {
      hasCheck = true;
    }
  }

  if (hasHelp) return reject(ctx, "help_or_version", false);
  if (hasCheck) {
    return eligible(ctx, "format", "format", "eligible_format", null);
  }
  return reject(ctx, "mutating_flag", true);
}

function isGitExternalToken(token) {
  if (token === "-C" || (token.startsWith("-C") && token.length > 2)) {
    return true;
  }
  if (token === "-c" || (token.startsWith("-c") && token.length > 2)) {
    return true;
  }
  for (const flag of [
    "--git-dir",
    "--work-tree",
    "--exec-path",
    "--namespace",
  ]) {
    if (token === flag || token.startsWith(flag + "=")) return true;
  }
  return false;
}

function gitHasOutput(args) {
  for (const token of args) {
    if (token === "--") break;
    if (token === "--output" || token.startsWith("--output=")) return true;
  }
  return false;
}

const GIT_DIFF_VALUE_LONG = [
  "--unified",
  "--inter-hunk-context",
  "--src-prefix",
  "--dst-prefix",
  "--line-prefix",
  "--diff-filter",
  "--submodule",
  "--word-diff-regex",
  "--color",
  "--color-moved",
  "--ws-error-highlight",
  "--abbrev",
  "--stat-width",
  "--stat-name-width",
  "--stat-count",
  "--dirstat",
  "--ignore-submodules",
  "--diff-algorithm",
  "--find-renames",
  "--find-copies",
];
const GIT_DIFF_VALUE_SHORT = ["-U", "-S", "-G", "-M", "-C"];

function classifyGitDiff(ctx, args) {
  let hasOutput = false;
  let hasHelp = false;
  let hasCheck = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;

    if (token === "--output" || token.startsWith("--output=")) {
      hasOutput = true;
      if (token === "--output" && i + 1 < args.length) i++;
      continue;
    }
    if (isHelpVersionToken(token)) {
      hasHelp = true;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      GIT_DIFF_VALUE_LONG,
      GIT_DIFF_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }
    if (token === "--check") {
      hasCheck = true;
    }
  }

  if (hasOutput) return reject(ctx, "mutating_flag", true);
  if (hasHelp) return reject(ctx, "help_or_version", false);
  if (hasCheck) {
    return eligible(ctx, "diff", "diff", "eligible_diff", null);
  }
  return reject(ctx, "unsupported_invocation", false);
}

const GIT_READ_ONLY_SUBCOMMANDS = new Set([
  "status",
  "log",
  "show",
  "rev-parse",
  "rev-list",
  "ls-files",
  "blame",
  "merge-base",
]);

function classifyGit(ctx, args) {
  let external = false;
  let topHelp = false;
  let index = 0;
  let subcommand = null;

  while (index < args.length) {
    const token = args[index];
    if (token === "--no-pager") {
      index++;
      continue;
    }
    if (isHelpVersionToken(token)) {
      topHelp = true;
      index++;
      continue;
    }
    if (isGitExternalToken(token)) {
      external = true;
      index++;
      continue;
    }
    if (token.startsWith("-")) {
      index++;
      continue;
    }
    subcommand = token;
    index++;
    break;
  }

  if (external) {
    const mayMutate = args.some((token) =>
      token === "-c" || token.startsWith("-c") ||
      token === "--exec-path" || token.startsWith("--exec-path="));
    return reject(ctx, "external_scope", mayMutate || gitHasOutput(args));
  }
  if (topHelp) return reject(ctx, "help_or_version", false);

  const subArgs = args.slice(index);
  if (subcommand === "diff") {
    return classifyGitDiff(ctx, subArgs);
  }

  if (subcommand && GIT_READ_ONLY_SUBCOMMANDS.has(subcommand)) {
    if (subArgs.some((token) => isHelpVersionToken(token))) {
      return reject(ctx, "help_or_version", false);
    }
    if (gitHasOutput(subArgs)) {
      return reject(ctx, "mutating_flag", true);
    }
    return reject(ctx, "unsupported_invocation", false);
  }

  if (subcommand) {
    if (subArgs.some((token) => isHelpVersionToken(token))) {
      return reject(ctx, "help_or_version", false);
    }
    if (gitHasOutput(subArgs)) {
      return reject(ctx, "mutating_flag", true);
    }
  }

  return reject(ctx, "unsupported_invocation", true);
}

const NODE_VALUE_LONG = [
  "--require",
  "--import",
  "--conditions",
  "--loader",
  "--experimental-loader",
  "--input-type",
  "--env-file",
  "--title",
  "--test-reporter",
  "--test-name-pattern",
  "--test-skip-pattern",
  "--test-timeout",
  "--test-concurrency",
  "--test-reporter-destination",
  "--watch-path",
  "--inspect-port",
  "--debug-port",
  "--max-old-space-size",
  "--max-semi-space-size",
  "--stack-size",
  "--v8-pool-size",
  "--openssl-config",
  "--icu-data-dir",
  "--diagnostic-dir",
  "--report-dir",
  "--report-filename",
  "--report-signal",
  "--redirect-warnings",
  "--trace-event-file-pattern",
  "--heapsnapshot-signal",
  "--secure-heap",
  "--secure-heap-min",
];
const NODE_VALUE_SHORT = ["-r", "-C"];
const NODE_MUTATING_FLAGS = [
  "--test-update-snapshots",
  "--test-rerun-failures",
  "--test-reporter-destination",
  "--watch",
  "--watch-path",
];

function isNodeMutatingToken(token) {
  for (const flag of NODE_MUTATING_FLAGS) {
    if (token === flag || token.startsWith(flag + "=")) return true;
  }
  return false;
}

function nodeHelpToken(token) {
  return (
    token === "-h" ||
    token === "--help" ||
    token === "-v" ||
    token === "--version"
  );
}

function isNodeEvalToken(token) {
  if (
    token === "-e" ||
    token === "--eval" ||
    token.startsWith("--eval=") ||
    (token.startsWith("-e") && token.length > 2)
  ) {
    return true;
  }
  if (
    token === "-p" ||
    token === "--print" ||
    token.startsWith("--print=") ||
    (token.startsWith("-p") && token.length > 2)
  ) {
    return true;
  }
  return token.startsWith("--test=");
}

function classifyNode(ctx, args) {
  let help = false;
  let evalUnsupported = false;
  let check = false;
  let mutating = false;
  let testMode = false;
  let patternFilter = false;
  let testOnly = false;
  let firstPositional = null;
  let hasPositional = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];

    if (token === "--") {
      if (testMode) {
        if (i + 1 < args.length) hasPositional = true;
        break;
      }
      return reject(ctx, "unsupported_invocation", true);
    }

    if (!token.startsWith("-") || token === "-") {
      if (testMode) {
        hasPositional = true;
        continue;
      }
      if (!hasPositional) {
        firstPositional = token;
        hasPositional = true;
      }
      continue;
    }

    if (nodeHelpToken(token)) {
      help = true;
      continue;
    }
    if (isNodeEvalToken(token)) {
      evalUnsupported = true;
      continue;
    }
    if (token === "-c" || token === "--check") {
      check = true;
      continue;
    }

    if (isNodeMutatingToken(token)) {
      mutating = true;
      const exact =
        token === "--test-reporter-destination" || token === "--watch-path";
      if (exact && i + 1 < args.length) i++;
      continue;
    }

    if (token === "--test") {
      testMode = true;
      continue;
    }
    if (token === "--test-only") {
      testOnly = true;
      continue;
    }

    if (
      token === "--test-name-pattern" ||
      token.startsWith("--test-name-pattern=") ||
      token === "--test-skip-pattern" ||
      token.startsWith("--test-skip-pattern=")
    ) {
      patternFilter = true;
    }
    if (token === "--test-shard" || token.startsWith("--test-shard=")) {
      patternFilter = true;
      if (token === "--test-shard" && i + 1 < args.length) i++;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      NODE_VALUE_LONG,
      NODE_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }
  }

  if (help) return reject(ctx, "help_or_version", false);
  if (evalUnsupported) return reject(ctx, "unsupported_invocation", true);
  if (check) return reject(ctx, "unsupported_invocation", false);
  if (mutating) return reject(ctx, "mutating_flag", true);

  if (testMode) {
    const filtered = hasPositional || patternFilter || testOnly;
    return eligible(
      ctx,
      "test",
      filtered ? "filtered" : "full",
      "eligible_test",
      "node_test",
    );
  }

  if (firstPositional) {
    const base = firstPositional.split(/[\\/]/).pop();
    if (base === "verify.mjs") {
      return eligible(ctx, "test", "full", "eligible_test", null);
    }
  }

  return reject(ctx, "unsupported_invocation", true);
}

const PYTEST_HELP_FLAGS = new Set([
  "--collect-only",
  "--co",
  "--fixtures",
  "--fixtures-per-test",
  "--markers",
  "--trace-config",
]);

const PYTEST_LIST_FLAGS = new Set([
  "--collect-only",
  "--co",
  "--fixtures",
  "--fixtures-per-test",
  "--markers",
  "--trace-config",
]);

const PYTEST_DRY_FLAGS = new Set(["--setup-plan", "--setup-only"]);

const PYTEST_SELECTOR_BOOL = new Set([
  "-k",
  "-m",
  "--lf",
  "--last-failed",
  "--ff",
  "--failed-first",
  "--sw",
  "--stepwise",
  "-x",
  "--exitfirst",
  "--maxfail",
]);

const PYTEST_VALUE_LONG = [
  "--rootdir",
  "--confcutdir",
  "--tb",
  "--capture",
  "--color",
  "--pythonwarnings",
  "--dist",
  "--durations",
  "--show-capture",
  "--import-mode",
  "--asyncio-mode",
];
const PYTEST_VALUE_SHORT = ["-c", "-W", "-p", "-n"];

function isPytestListToken(token) {
  if (PYTEST_LIST_FLAGS.has(token)) return true;
  for (const flag of PYTEST_LIST_FLAGS) {
    if (token.startsWith(flag + "=")) return true;
  }
  return false;
}

function isPytestMutatingToken(token) {
  const named = [
    "--junitxml",
    "--junit-xml",
    "--log-file",
    "--resultlog",
    "--result-log",
    "--html",
    "--cache-clear",
    "--basetemp",
    "--override-ini",
  ];
  for (const flag of named) {
    if (token === flag || token.startsWith(flag + "=")) return true;
  }
  if (token === "-o" || token.startsWith("-o=") || (token.startsWith("-o") && token.length > 2)) {
    return true;
  }
  return false;
}

function classifyPytest(ctx, args) {
  let help = false;
  let listOnly = false;
  let dryRun = false;
  let mutating = false;
  let filtered = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];

    if (token === "--") {
      for (let j = i + 1; j < args.length; j++) {
        filtered = true;
      }
      break;
    }

    if (isHelpVersionToken(token)) {
      help = true;
      continue;
    }

    if (isPytestListToken(token)) {
      listOnly = true;
      continue;
    }

    if (PYTEST_DRY_FLAGS.has(token)) {
      dryRun = true;
      continue;
    }

    if (isPytestMutatingToken(token)) {
      mutating = true;
      if (
        (token === "--junitxml" ||
          token === "--junit-xml" ||
          token === "--log-file" ||
          token === "--resultlog" ||
          token === "--result-log" ||
          token === "--html" ||
          token === "--basetemp" ||
          token === "-o" ||
          token === "--override-ini") &&
        i + 1 < args.length
      ) {
        i++;
      }
      continue;
    }
    if (
      token === "--deselect" ||
      token.startsWith("--deselect=") ||
      token === "--ignore" ||
      token.startsWith("--ignore=") ||
      token === "--ignore-glob" ||
      token.startsWith("--ignore-glob=")
    ) {
      filtered = true;
      if (
        (token === "--deselect" ||
          token === "--ignore" ||
          token === "--ignore-glob") &&
        i + 1 < args.length
      ) {
        i++;
      }
      continue;
    }

    if (token === "--cov-report" || token.startsWith("--cov-report=")) {
      let value = null;
      if (token === "--cov-report") {
        value = args[i + 1] ?? null;
        if (value === "term" || value === "term-missing") {
          i++;
          continue;
        }
        mutating = true;
        continue;
      }
      value = token.slice("--cov-report=".length);
      if (value === "term" || value === "term-missing") {
        continue;
      }
      mutating = true;
      continue;
    }

    if (PYTEST_SELECTOR_BOOL.has(token)) {
      filtered = true;
      if (
        (token === "-k" || token === "-m" || token === "--maxfail") &&
        i + 1 < args.length
      ) {
        i++;
      }
      continue;
    }
    if (
      token.startsWith("--maxfail=") ||
      (token.startsWith("-k") && token.length > 2) ||
      (token.startsWith("-m") && token.length > 2)
    ) {
      filtered = true;
      continue;
    }

    const valueMatch = matchValueOpt(
      token,
      PYTEST_VALUE_LONG,
      PYTEST_VALUE_SHORT,
    );
    if (valueMatch.matched) {
      if (valueMatch.exact && i + 1 < args.length) i++;
      continue;
    }

    if (token.startsWith("-")) continue;
    filtered = true;
  }

  if (help) return reject(ctx, "help_or_version", false);
  if (listOnly) return reject(ctx, "list_only", false);
  if (dryRun) return reject(ctx, "dry_run", false);
  if (mutating) return reject(ctx, "mutating_flag", true);

  return eligible(
    ctx,
    "test",
    filtered ? "filtered" : "full",
    "eligible_test",
    "pytest",
  );
}

function isRuffMutatingToken(token) {
  return (
    token === "--fix" ||
    token.startsWith("--fix=") ||
    token === "--fix-only" ||
    token.startsWith("--fix-only=")
  );
}

function classifyRuff(ctx, args) {
  if (hasStandardHelp(args)) {
    return reject(ctx, "help_or_version", false);
  }

  if (args.length === 0) return reject(ctx, "unsupported_invocation", true);
  const mutatingFlag = args.some(isRuffMutatingToken);
  if (args[0].startsWith("-")) {
    return reject(ctx, "unsupported_invocation", mutatingFlag);
  }
  const subcommand = args[0];
  const subArgs = args.slice(1);

  if (subcommand === "check" || subcommand === "format") {
    let mutating = false;
    let hasCheck = false;
    for (let i = 0; i < subArgs.length; i++) {
      const token = subArgs[i];
      if (token === "--") break;
      if (isRuffMutatingToken(token)) {
        mutating = true;
        continue;
      }
      const valueMatch = matchValueOpt(
        token,
        [
          "--config",
          "--cache-dir",
          "--color",
          "--output-format",
          "--line-length",
          "--target-version",
          "--select",
          "--ignore",
          "--extend-select",
          "--extend-ignore",
          "--exclude",
          "--extend-exclude",
          "--per-file-ignores",
          "--fixable",
          "--unfixable",
          "--stdin-filename",
        ],
        ["-c"],
      );
      if (valueMatch.matched) {
        if (valueMatch.exact && i + 1 < subArgs.length) i++;
        continue;
      }
      if (subcommand === "format" && token === "--check") hasCheck = true;
    }
    if (mutating) return reject(ctx, "mutating_flag", true);
    if (subcommand === "check") {
      return eligible(ctx, "lint", "lint", "eligible_lint", null);
    }
    if (hasCheck) {
      return eligible(ctx, "format", "format", "eligible_format", null);
    }
    return reject(ctx, "mutating_flag", true);
  }

  return reject(ctx, "unsupported_invocation", true);
}

const BLACK_VALUE_LONG = [
  "--config",
  "--line-length",
  "--target-version",
  "--exclude",
  "--include",
  "--extend-exclude",
  "--force-exclude",
  "--required-version",
  "--workers",
  "--python-cell-magics",
  "--stdin-filename",
  "--code",
];
const BLACK_VALUE_SHORT = ["-l", "-t", "-c"];

function classifyBlack(ctx, args) {
  if (hasStandardHelp(args)) {
    return reject(ctx, "help_or_version", false);
  }
  let hasCheckOrDiff = false;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;
    if (token === "--check" || token === "--diff") {
      hasCheckOrDiff = true;
      continue;
    }
    const valueMatch = matchValueOpt(
      token,
      BLACK_VALUE_LONG,
      BLACK_VALUE_SHORT,
    );
    if (valueMatch.matched && valueMatch.exact && i + 1 < args.length) {
      i++;
    }
  }
  if (hasCheckOrDiff) {
    return eligible(ctx, "format", "format", "eligible_format", null);
  }
  return reject(ctx, "mutating_flag", true);
}

function classifyMypy(ctx, args) {
  if (hasStandardHelp(args)) {
    return reject(ctx, "help_or_version", false);
  }
  return eligible(ctx, "lint", "lint", "eligible_lint", null);
}

function classifyPythonUnittest(ctx, args) {
  if (hasStandardHelp(args)) {
    return reject(ctx, "help_or_version", false);
  }
  let filtered = false;
  let afterDoubleDash = false;
  for (const token of args) {
    if (token === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (afterDoubleDash || (!token.startsWith("-") && token !== "discover")) {
      filtered = true;
      break;
    }
  }
  return eligible(
    ctx,
    "test",
    filtered ? "filtered" : "full",
    "eligible_test",
    null,
  );
}

function isGoListToken(token) {
  return (
    token === "-list" ||
    token.startsWith("-list=") ||
    token === "--list" ||
    token.startsWith("--list=") ||
    token === "-test.list" ||
    token.startsWith("-test.list=") ||
    token === "--test.list" ||
    token.startsWith("--test.list=")
  );
}

function classifyGo(ctx, args) {
  if (args[0] !== "test") {
    if (hasStandardHelp(args)) {
      return reject(ctx, "help_or_version", false);
    }
    return reject(ctx, "unsupported_invocation", true);
  }
  const testArgs = args.slice(1);
  if (hasStandardHelp(testArgs)) {
    return reject(ctx, "help_or_version", false);
  }
  if (testArgs.some((token) => isGoListToken(token))) {
    return reject(ctx, "list_only", false);
  }
  if (testArgs.some((token) => token === "-c" || token === "--c")) {
    return compileOnly(ctx, false);
  }
  const filtered = testArgs.some(
    (token) =>
      token === "-run" ||
      token === "--run" ||
      token === "-bench" ||
      token === "--bench" ||
      token.startsWith("-run=") ||
      token.startsWith("--run=") ||
      token.startsWith("-bench=") ||
      token.startsWith("--bench="),
  );
  if (filtered) {
    return eligible(ctx, "test", "filtered", "eligible_test", null);
  }
  return eligible(ctx, "test", "full", "eligible_test", null);
}

function isNpmListToken(token) {
  return (
    token === "--listTests" ||
    token.startsWith("--listTests=") ||
    token === "--list-tests" ||
    token.startsWith("--list-tests=") ||
    token === "--list" ||
    token.startsWith("--list=")
  );
}

function classifyNodePackageManager(ctx, args) {
  if (hasStandardHelp(args, { includeLowerV: true })) {
    return reject(ctx, "help_or_version", false);
  }
  const isTest =
    args[0] === "test" ||
    (args[0] === "run" && (args[1] === "test" || args[1] === "check"));
  if (!isTest) return reject(ctx, "unsupported_invocation", true);
  if (args.some((token) => isNpmListToken(token))) {
    return reject(ctx, "list_only", false);
  }
  return eligible(ctx, "test", "full", "eligible_test", null);
}

function makeHasDryRunFlag(args) {
  for (const token of args) {
    if (token === "--") break;
    if (
      token === "-n" ||
      token === "--dry-run" ||
      token === "--just-print" ||
      token === "--recon" ||
      token === "-q" ||
      token === "--question" ||
      /^-[nq]+$/.test(token)
    ) {
      return true;
    }
  }
  return false;
}

function classifyMake(ctx, args) {
  if (hasStandardHelp(args, { includeLowerV: true })) {
    return reject(ctx, "help_or_version", false);
  }
  if (makeHasDryRunFlag(args)) {
    return reject(ctx, "dry_run", false);
  }

  const targets = [];
  const makeValueLong = new Set([
    "--file",
    "--makefile",
    "--directory",
    "--include-dir",
    "--old-file",
    "--what-if",
    "--load-average",
    "--eval",
    "--jobserver-auth",
    "--jobserver-fds",
  ]);
  const makeValueShort = new Set(["-f", "-C", "-I", "-o", "-W", "-l"]);
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") {
      for (let j = i + 1; j < args.length; j++) {
        if (!args[j].includes("=")) targets.push(args[j]);
      }
      break;
    }
    if (token.startsWith("-")) {
      if (
        (token === "-j" || token === "--jobs") &&
        i + 1 < args.length &&
        /^\d+$/.test(args[i + 1])
      ) {
        i++;
        continue;
      }
      if (makeValueLong.has(token) || makeValueShort.has(token)) {
        i++;
        continue;
      }
      if (
        token.startsWith("--") &&
        (token.includes("=") || makeValueLong.has(token))
      ) {
        continue;
      }
      if (/^-(?:f|C|I|o|W|l|j).+/.test(token)) continue;
      continue;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(token)) continue;
    targets.push(token);
  }

  if (
    targets.length === 0 ||
    !targets.every((target) => target === "test" || target === "check")
  ) {
    return reject(ctx, "unsupported_invocation", true);
  }
  return eligible(ctx, "test", "full", "eligible_test", null);
}

function classifyCheckLocal(ctx, args) {
  if (hasStandardHelp(args)) {
    return reject(ctx, "help_or_version", false);
  }
  return eligible(ctx, "test", "full", "eligible_test", null);
}

function isPythonProgram(command) {
  if (command === "python") return true;
  if (!command.startsWith("python")) return false;
  const rest = command.slice("python".length);
  const [major, ...parts] = rest.split(".");
  if (!major || !/^\d+$/.test(major)) return false;
  return parts.every((part) => part.length > 0 && /^\d+$/.test(part));
}

function pythonModuleIndex(args) {
  let index = 0;
  while (index < args.length) {
    const token = args[index];
    if (token === "--") return null;
    if (token === "-m") return index;
    if (
      token === "-c" ||
      (token.startsWith("-c") && token.length > 2) ||
      (token.startsWith("-") &&
        !token.startsWith("--") &&
        token.slice(1).includes("c"))
    ) {
      return null;
    }
    if (!token.startsWith("-") || token === "-") return null;
    if (token === "-W" || token === "-X" || token === "-Q") {
      index += 2;
    } else {
      index += 1;
    }
  }
  return null;
}

export function classifyCheckInvocation({
  program,
  args: rawArgs = [],
  workdir = "",
  workspace = "",
} = {}) {
  const rawProgram = typeof program === "string" ? program : "";
  const trimmedProgram = rawProgram.trim();
  const args = Array.isArray(rawArgs)
    ? rawArgs.map((arg) => (typeof arg === "string" ? arg : String(arg)))
    : [];
  const baseProgram = trimmedProgram
    ? trimmedProgram.split(/[\\/]/).pop() || ""
    : "";
  const normalizedInvocation = baseProgram
    ? [baseProgram, ...args].join(" ")
    : "";

  const ctx = {
    rawProgram,
    args,
    baseProgram,
    normalizedInvocation,
    workdir,
    workspace,
  };

  if (!baseProgram) {
    return reject(ctx, "empty_invocation", true);
  }

  if (workdirOutsideWorkspace(workdir, workspace)) {
    return reject(ctx, "external_scope", true);
  }

  const lower = baseProgram.toLowerCase();
  const command = lower.endsWith(".exe") ? lower.slice(0, -4) : lower;

  if (command === "cargo") return classifyCargo(ctx, args);
  if (command === "rustfmt") return classifyRustfmt(ctx, args);
  if (command === "git") return classifyGit(ctx, args);
  if (command === "node") return classifyNode(ctx, args);

  if (command === "pytest" || command === "py.test") {
    return classifyPytest(ctx, args);
  }

  if (isPythonProgram(command)) {
    const moduleIndex = pythonModuleIndex(args);
    if (moduleIndex !== null) {
      const moduleName = args[moduleIndex + 1]?.toLowerCase();
      const rest = args.slice(moduleIndex + 2);
      if (moduleName === "pytest" || moduleName === "py.test") {
        return classifyPytest(ctx, rest);
      }
      if (moduleName === "unittest") {
        return classifyPythonUnittest(ctx, rest);
      }
      if (moduleName === "ruff") return classifyRuff(ctx, rest);
      if (moduleName === "black") return classifyBlack(ctx, rest);
      if (moduleName === "mypy") return classifyMypy(ctx, rest);
      return reject(ctx, "unsupported_invocation", true);
    }
    if (
      args.some((token) => token === "-c") ||
      (args.length > 0 &&
        args[0].startsWith("-c") &&
        args[0].length > 2)
    ) {
      return reject(ctx, "unsupported_invocation", true);
    }
    if (hasStandardHelp(args)) {
      return reject(ctx, "help_or_version", false);
    }
    return reject(ctx, "unsupported_invocation", true);
  }

  if (command === "ruff") return classifyRuff(ctx, args);
  if (command === "black") return classifyBlack(ctx, args);
  if (command === "mypy") return classifyMypy(ctx, args);
  if (command === "go") return classifyGo(ctx, args);
  if (command === "npm" || command === "pnpm" || command === "yarn") {
    return classifyNodePackageManager(ctx, args);
  }
  if (command === "make") return classifyMake(ctx, args);
  if (command === "check-local.sh") return classifyCheckLocal(ctx, args);

  return reject(ctx, "unsupported_invocation", true);
}

const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const MAX_LINE_BUFFER = 65536;

export function createTestOutcomeTracker(testRunner) {
  const runner = testRunner ?? null;
  const streams = new Map([
    ["stdout", { decoder: new TextDecoder("utf-8"), lineBuffer: "", decoderFinished: false }],
    ["stderr", { decoder: new TextDecoder("utf-8"), lineBuffer: "", decoderFinished: false }],
  ]);
  let finalised = false;
  let resultCache = null;

  let summarySeen = false;
  let zeroTests = false;
  let testsPassed = 0;
  let testsFailed = 0;
  let testsSkipped = 0;
  let testsFiltered = 0;
  let reason = null;

  let nodeTests = 0;
  let nodePass = 0;
  let nodeFail = 0;
  let nodeCancelled = 0;
  let nodeSkipped = 0;
  let nodeTodo = 0;
  let nodeSummarySeen = false;
  let nodeOutcomeSeen = false;
  let nodeTestsSeen = false;

  let pytestExit5 = false;
  let pytestNoTestsRan = false;
  let pytestCollectedZero = false;
  let pytestSummarySeen = false;
  let pytestPassed = 0;
  let pytestFailed = 0;
  let pytestErrors = 0;
  let pytestSkipped = 0;
  let pytestDeselected = 0;

  function processLine(rawLine) {
    const line = rawLine.replace(ANSI_CSI_RE, "");

    if (runner === "cargo_test") {
      const re =
        /test result:\s*(?:ok|FAILED)\.\s*(\d+)\s+passed;\s*(\d+)\s+failed;\s*(\d+)\s+ignored;\s*(\d+)\s+measured;\s*(\d+)\s+filtered out/gi;
      let match;
      while ((match = re.exec(line)) !== null) {
        summarySeen = true;
        testsPassed += Number(match[1]);
        testsFailed += Number(match[2]);
        testsSkipped += Number(match[3]);
        testsFiltered += Number(match[5]);
      }
      return;
    }

    if (runner === "cargo_nextest") {
      if (/\bno tests to run\b/i.test(line)) {
        summarySeen = true;
        zeroTests = true;
        if (!reason) reason = "no_tests_to_run";
        return;
      }
      const summaryRe =
        /Summary\s*\[[^\]]*\]\s*(\d+)\s+tests?\s+run:\s*(.*)$/i;
      const summaryMatch = line.match(summaryRe);
      if (summaryMatch) {
        summarySeen = true;
        const runs = Number(summaryMatch[1]);
        const rest = summaryMatch[2];
        const passedMatch = rest.match(/(\d+)\s+passed\b/i);
        const failedMatch = rest.match(/(\d+)\s+failed\b/i);
        const skippedMatch = rest.match(/(\d+)\s+skipped\b/i);
        const filteredMatch = rest.match(/(\d+)\s+filtered(?:\s+out)?\b/i);
        const passed = passedMatch ? Number(passedMatch[1]) : 0;
        const failed = failedMatch ? Number(failedMatch[1]) : 0;
        const skipped = skippedMatch ? Number(skippedMatch[1]) : 0;
        testsPassed += passed;
        testsFailed += failed;
        testsSkipped += skipped;
        if (filteredMatch) testsFiltered += Number(filteredMatch[1]);
        if (runs === 0) {
          zeroTests = true;
          if (!reason) reason = "zero_tests";
        }
      }
      return;
    }

    if (runner === "node_test") {
      const tap = line.match(
        /^#\s+(tests|pass|fail|cancelled|skipped|todo)\s+(\d+)$/,
      );
      const spec = line.match(
        /^[ℹi]\s+(tests|pass|fail|cancelled|skipped|todo)\s+(\d+)$/,
      );
      const match = tap || spec;
      if (match) {
        nodeSummarySeen = true;
        const value = Number(match[2]);
        switch (match[1]) {
          case "tests":
            nodeTests = value;
            nodeTestsSeen = true;
            break;
          case "pass":
            nodePass = value;
            nodeOutcomeSeen = true;
            break;
          case "fail":
            nodeFail = value;
            nodeOutcomeSeen = true;
            break;
          case "cancelled":
            nodeCancelled = value;
            nodeOutcomeSeen = true;
            break;
          case "skipped":
            nodeSkipped = value;
            break;
          case "todo":
            nodeTodo = value;
            break;
        }
      }
      return;
    }

    if (runner === "pytest") {
      if (/\bno tests ran in\s+[\d.]+s\b/.test(line)) {
        pytestNoTestsRan = true;
        pytestSummarySeen = true;
      }
      if (/\bcollected\s+0\s+items?\b/.test(line)) {
        pytestCollectedZero = true;
      }

      const countPattern =
        /\b(\d+)\s+(passed|failed|errors?|skipped|deselected)\b/g;
      const found = {};
      let hasCount = false;
      let m;
      while ((m = countPattern.exec(line)) !== null) {
        hasCount = true;
        const value = Number(m[1]);
        const key = m[2].startsWith("error") ? "error" : m[2];
        found[key] = (found[key] ?? 0) + value;
      }
      if (hasCount) {
        pytestSummarySeen = true;
        if (found.passed !== undefined) pytestPassed = found.passed;
        if (found.failed !== undefined) pytestFailed = found.failed;
        if (found.error !== undefined) pytestErrors = found.error;
        if (found.skipped !== undefined) pytestSkipped = found.skipped;
        if (found.deselected !== undefined) {
          pytestDeselected = found.deselected;
        }
      }
    }
  }

  function streamState(streamLabel) {
    const label =
      typeof streamLabel === "string" && streamLabel.length > 0
        ? streamLabel
        : "stdout";
    let state = streams.get(label);
    if (!state) {
      state = {
        decoder: new TextDecoder("utf-8"),
        lineBuffer: "",
        decoderFinished: false,
      };
      streams.set(label, state);
    }
    return state;
  }

  function feedText(text, state) {
    if (!text) return;
    const normalized = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const parts = normalized.split("\n");
    for (let i = 0; i < parts.length - 1; i++) {
      let line = state.lineBuffer + parts[i];
      state.lineBuffer = "";
      processLine(line);
      line = "";
    }
    state.lineBuffer += parts[parts.length - 1];
    if (state.lineBuffer.length > MAX_LINE_BUFFER) {
      state.lineBuffer = state.lineBuffer.slice(-MAX_LINE_BUFFER);
    }
  }

  function push(chunk, streamLabel = "stdout") {
    if (chunk === undefined || chunk === null) return;
    const state = streamState(streamLabel);
    if (typeof chunk === "string") {
      feedText(chunk, state);
      return;
    }
    if (chunk instanceof Uint8Array || Buffer.isBuffer(chunk)) {
      const text = state.decoder.decode(chunk, { stream: true });
      feedText(text, state);
    }
  }

  function finish(exitCode, { completeOutput = true } = {}) {
    if (finalised) return resultCache;

    for (const state of streams.values()) {
      if (!state.decoderFinished) {
        state.decoderFinished = true;
        const trailing = state.decoder.decode();
        if (trailing) feedText(trailing, state);
      }
    }
    for (const state of streams.values()) {
      if (state.lineBuffer.length > 0) {
        processLine(state.lineBuffer);
        state.lineBuffer = "";
      }
    }

    let out = {
      runner,
      summary_seen: false,
      zero_tests: false,
      tests_passed: 0,
      tests_failed: 0,
      tests_skipped: 0,
      tests_filtered: 0,
      reason: null,
    };

    if (runner === "cargo_test") {
      out.summary_seen = summarySeen;
      out.tests_passed = testsPassed;
      out.tests_failed = testsFailed;
      out.tests_skipped = testsSkipped;
      out.tests_filtered = testsFiltered;
      if (summarySeen && testsPassed === 0 && testsFailed === 0) {
        out.zero_tests = true;
        out.reason = "zero_tests";
      } else if (!summarySeen && completeOutput) {
        out.zero_tests = true;
        out.reason = "missing_test_summary";
      }
    } else if (runner === "cargo_nextest") {
      out.summary_seen = summarySeen;
      out.tests_passed = testsPassed;
      out.tests_failed = testsFailed;
      out.tests_skipped = testsSkipped;
      out.tests_filtered = testsFiltered;
      if (!zeroTests && summarySeen && testsPassed === 0 && testsFailed === 0) {
        zeroTests = true;
        if (!reason) reason = "zero_tests";
      }
      if (zeroTests && !reason) reason = "zero_tests";
      out.zero_tests = zeroTests;
      out.reason = reason;
    } else if (runner === "node_test") {
      out.summary_seen = nodeSummarySeen;
      out.tests_passed = nodePass;
      out.tests_failed = nodeFail + nodeCancelled;
      out.tests_skipped = nodeSkipped + nodeTodo;
      out.tests_filtered = 0;
      if (
        nodeSummarySeen &&
        ((nodeTestsSeen && nodeTests === 0) ||
          (nodeOutcomeSeen &&
            out.tests_passed === 0 &&
            out.tests_failed === 0))
      ) {
        out.zero_tests = true;
        out.reason = "zero_tests";
      }
    } else if (runner === "pytest") {
      out.summary_seen = pytestSummarySeen;
      out.tests_passed = pytestPassed;
      out.tests_failed = pytestFailed + pytestErrors;
      out.tests_skipped = pytestSkipped;
      out.tests_filtered = pytestDeselected;
      if (exitCode === 5) {
        pytestExit5 = true;
        out.zero_tests = true;
        out.reason = "pytest_exit_5";
      } else if (
        pytestNoTestsRan ||
        pytestCollectedZero ||
        (pytestSummarySeen &&
          pytestPassed === 0 &&
          pytestFailed + pytestErrors === 0)
      ) {
        out.zero_tests = true;
        if (!out.reason) out.reason = "zero_tests";
      }
    }

    if (
      exitCode === 0 &&
      (runner === "cargo_test" ||
        runner === "cargo_nextest" ||
        runner === "node_test" ||
        runner === "pytest")
    ) {
      if (!completeOutput) {
        out.zero_tests = true;
        out.reason = "incomplete_output";
      } else if (!out.summary_seen) {
        out.zero_tests = true;
        out.reason = "missing_test_summary";
      }
    }

    finalised = true;
    resultCache = out;
    return out;
  }

  return { push, finish };
}

// A legacy zero_tests=false alone says nothing about whether a count was parsed.
export function shadowTestOutcome(classification, result) {
  if (classification.verifier_kind !== "test") return "not_applicable";
  if (!classification.test_runner ||
      ["missing_test_summary", "incomplete_output"].includes(result.eligibility_reason)) return "unknown";
  if (result.zero_tests === true) return "zero";
  return result.zero_tests === false && Number.isSafeInteger(result.tests_passed) && result.tests_passed > 0
    ? "non_zero" : "unknown";
}

// Preserve argv boundaries. Cargo selectors after -- belong to the test binary.
function isPythonBase(base) {
  if (base === "python") return true;
  if (!base.startsWith("python")) return false;
  const parts = base.slice("python".length).split(".");
  return parts.length > 0 && parts.every((part) => part.length > 0 && /^[0-9]+$/.test(part));
}

function findGitSubcommand(args) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") return null;
    if (token === "-C" || token === "-c" || token === "--git-dir" || token === "--work-tree" ||
        token === "--exec-path" || token === "--namespace") {
      i++;
      continue;
    }
    if (token.startsWith("--git-dir=") || token.startsWith("--work-tree=") ||
        token.startsWith("--exec-path=") || token.startsWith("--namespace=") ||
        (token.startsWith("-C") && token.length > 2) ||
        (token.startsWith("-c") && token.length > 2)) {
      continue;
    }
    if (token.startsWith("-")) continue;
    return token;
  }
  return null;
}

function findPythonModule(args) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") return null;
    if (token === "-m") return args[i + 1] ?? null;
    if (token === "-c" || (token.startsWith("-c") && token.length > 2) ||
        (token.startsWith("-") && !token.startsWith("--") && token.slice(1).includes("c"))) {
      return null;
    }
    if (!token.startsWith("-") || token === "-") return null;
    if (token === "-W" || token === "-X" || token === "-Q") i++;
  }
  return null;
}

const CARGO_METADATA_VALUED = new Set([
  "--features", "-F", "--target", "--target-dir", "--manifest-path", "--config",
  "--config-path", "--message-format", "--profile", "--color", "--jobs", "-j", "-Z",
  "--filter-expr", "-E", "--partition", "--run-ignored", "--exclude", "--config-file",
  "--tool-config-file", "--retries", "--failure-output", "--success-output",
  "--status-level", "--final-status-level", "--capture", "--edition", "--style-edition",
  "--emit", "--file-lines", "--print-config", "--log-file", "--baseline",
]);

function parseCargoSelectors(args) {
  const packages = [];
  const targets = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--") break;
    if (token === "-p" || token === "--package") {
      if (i + 1 < args.length) packages.push(args[++i]);
      continue;
    }
    if (token.startsWith("--package=")) {
      packages.push(token.slice("--package=".length));
      continue;
    }
    if (token.startsWith("-p") && !token.startsWith("--") && token.length > 2) {
      packages.push(token.slice(2));
      continue;
    }
    if (token === "--test" || token === "--bin" || token === "--example" || token === "--bench") {
      if (i + 1 < args.length) targets.push([token.slice(2), args[++i]]);
      continue;
    }
    const inlineTarget = ["--test=", "--bin=", "--example=", "--bench="].find((p) => token.startsWith(p));
    if (inlineTarget) {
      targets.push([inlineTarget.slice(2, -1), token.slice(inlineTarget.length)]);
      continue;
    }
    if (["--lib", "--doc", "--bins", "--tests", "--examples", "--benches"].includes(token)) {
      targets.push([token.slice(2), undefined]);
      continue;
    }
    if (CARGO_METADATA_VALUED.has(token)) {
      if (i + 1 < args.length) i++;
      continue;
    }
  }
  const out = {};
  if (packages.length === 1) out.package = packages[0];
  if (targets.length === 1) {
    out.target_kind = targets[0][0];
    if (typeof targets[0][1] === "string") out.target = targets[0][1];
  }
  return out;
}

export function checkInvocationMetadata({ program, args, workdir }, workspace) {
  const safeArgs = Array.isArray(args) ? args.map(String) : [];
  const base = path.basename(String(program || "").trim());
  const metadata = { args: safeArgs };
  if (typeof workspace === "string" && workspace.trim()) {
    const ws = path.resolve(workspace.trim());
    const wd = typeof workdir === "string" && workdir.trim()
      ? (path.isAbsolute(workdir.trim()) ? path.resolve(workdir.trim()) : path.resolve(ws, workdir.trim()))
      : ws;
    const rel = path.relative(ws, wd).split(path.sep).join("/");
    if (rel !== ".." && !rel.startsWith("../") && !path.isAbsolute(rel)) {
      metadata.cwd_rel = rel || ".";
    }
  }
  if (base === "cargo") {
    metadata.runner = "cargo";
    const found = findCargoSubcommand(safeArgs);
    if (!found.help && found.subcommand) {
      if (found.subcommand === "nextest") {
        const action = found.subArgs[0];
        if (action === "run") {
          metadata.subcommand = "nextest run";
          Object.assign(metadata, parseCargoSelectors(found.subArgs.slice(1)));
        } else if (action && !action.startsWith("-")) {
          metadata.subcommand = `nextest ${action}`;
        } else {
          metadata.subcommand = "nextest";
        }
      } else {
        metadata.subcommand = found.subcommand;
        Object.assign(metadata, parseCargoSelectors(found.subArgs));
      }
    }
  } else if (base === "node") {
    metadata.runner = "node";
    const end = safeArgs.indexOf("--");
    const pre = end < 0 ? safeArgs : safeArgs.slice(0, end);
    if (pre.includes("--test")) metadata.subcommand = "test";
  } else if (base === "pytest" || base === "py.test") {
    metadata.runner = "pytest";
  } else if (isPythonBase(base)) {
    metadata.runner = "python";
    const mod = findPythonModule(safeArgs);
    if (mod) metadata.subcommand = mod;
  } else if (base === "ruff") {
    metadata.runner = "ruff";
    if (safeArgs[0] === "check" || safeArgs[0] === "format") metadata.subcommand = safeArgs[0];
  } else if (base === "git") {
    metadata.runner = "git";
    const sub = findGitSubcommand(safeArgs);
    if (sub) metadata.subcommand = sub;
  } else if (base === "go") {
    metadata.runner = "go";
    if (safeArgs[0] && !safeArgs[0].startsWith("-")) metadata.subcommand = safeArgs[0];
  } else if (base === "npm" || base === "pnpm" || base === "yarn") {
    metadata.runner = base;
    if (safeArgs[0] === "test") metadata.subcommand = "test";
    else if (safeArgs[0] === "run" && safeArgs[1]) metadata.subcommand = `run ${safeArgs[1]}`;
  } else if (base) {
    metadata.runner = base;
  }
  return metadata;
}
