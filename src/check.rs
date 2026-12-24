//! Structured `run_check` classification and authorization.
//!
//! `run_check` receives an argv array instead of shell text. Classification is
//! deterministic and fail closed; authorization mirrors the shell policy
//! without ever joining the argv into a shell command except for narrowly
//! scoped rule helpers that parse quoted tokens.

use std::path::{Component, Path, PathBuf};

use crate::config::HostPolicy;
use crate::policy;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CheckClassification {
    pub verifier_kind: &'static str,
    pub verification_scope: &'static str,
    pub proof_eligible: bool,
    pub eligibility_reason: &'static str,
    pub may_mutate: bool,
    pub test_runner: Option<&'static str>,
}

impl<'de> serde::Deserialize<'de> for CheckClassification {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        struct Raw {
            verifier_kind: String,
            verification_scope: String,
            proof_eligible: bool,
            eligibility_reason: String,
            may_mutate: bool,
            test_runner: Option<String>,
        }
        let raw = Raw::deserialize(deserializer)?;
        Ok(Self {
            verifier_kind: static_str(raw.verifier_kind),
            verification_scope: static_str(raw.verification_scope),
            proof_eligible: raw.proof_eligible,
            eligibility_reason: static_str(raw.eligibility_reason),
            may_mutate: raw.may_mutate,
            test_runner: raw.test_runner.map(static_str),
        })
    }
}

fn static_str(value: String) -> &'static str {
    match value.as_str() {
        "test" => "test",
        "compile" => "compile",
        "lint" => "lint",
        "format" => "format",
        "diff" => "diff",
        "unknown" => "unknown",
        "full" => "full",
        "filtered" => "filtered",
        "compile_only" => "compile_only",
        "non_proof" => "non_proof",
        "eligible" => "eligible",
        "help_or_version" => "help_or_version",
        "list_only" => "list_only",
        "collection_only" => "collection_only",
        "dry_run" => "dry_run",
        "no_run" => "no_run",
        "external_scope" => "external_scope",
        "mutating_flag" => "mutating_flag",
        "unsupported_invocation" => "unsupported_invocation",
        "cargo_test" => "cargo_test",
        "cargo_nextest" => "cargo_nextest",
        "node_test" => "node_test",
        "pytest" => "pytest",
        _ => Box::leak(value.into_boxed_str()),
    }
}

fn classification(
    verifier_kind: &'static str,
    verification_scope: &'static str,
    proof_eligible: bool,
    eligibility_reason: &'static str,
    may_mutate: bool,
    test_runner: Option<&'static str>,
) -> CheckClassification {
    CheckClassification {
        verifier_kind,
        verification_scope,
        proof_eligible,
        eligibility_reason,
        may_mutate,
        test_runner,
    }
}

fn unknown() -> CheckClassification {
    classification(
        "unknown",
        "non_proof",
        false,
        "unsupported_invocation",
        true,
        None,
    )
}

fn bundled_short_help(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    rest.chars().all(|ch| ch.is_ascii_alphabetic()) && rest.chars().any(|ch| ch == 'h' || ch == 'V')
}

fn has_help_or_version(tokens: &[String]) -> bool {
    tokens.iter().any(|token| {
        matches!(token.as_str(), "-h" | "--help" | "-V" | "--version") || bundled_short_help(token)
    })
}

pub fn classify_check_invocation(
    program: &str,
    args: &[String],
    workdir: &str,
    workspace: &str,
) -> CheckClassification {
    let program = program.trim();
    let base = policy::command_base(program);
    match base {
        "cargo" => classify_cargo(args, workdir, workspace),
        "rustfmt" => classify_rustfmt(args),
        "git" => classify_git(args),
        "node" => classify_node(args),
        "pytest" | "py.test" => classify_pytest(args),
        "python" | "python3" => classify_python(args),
        "ruff" => classify_ruff(args, false),
        "black" => classify_black(args),
        "mypy" => classify_mypy(args),
        "go" => classify_go(args),
        "npm" | "pnpm" | "yarn" => classify_npm(args),
        "make" => classify_make(args),
        "check-local.sh" => classify_check_local(args),
        _ => unknown(),
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn path_escapes_workspace(value: &str, workdir: &str, workspace: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "~"
        || trimmed.starts_with("~/")
        || trimmed.starts_with("$HOME")
        || trimmed.starts_with("${HOME}")
    {
        return true;
    }
    let input = Path::new(trimmed);
    let workspace = workspace.trim();
    if workspace.is_empty() {
        return input.is_absolute() || trimmed.split(['/', '\\']).any(|part| part == "..");
    }
    let workspace_path = normalize_path(Path::new(workspace));
    let base = if input.is_absolute() {
        PathBuf::new()
    } else if !workdir.trim().is_empty() {
        PathBuf::from(workdir.trim())
    } else {
        workspace_path.clone()
    };
    let resolved = if base.as_os_str().is_empty() {
        normalize_path(input)
    } else {
        normalize_path(&base.join(input))
    };
    if workspace_path.is_absolute() != resolved.is_absolute() {
        return true;
    }
    !resolved.starts_with(&workspace_path)
}

fn cargo_subcommand_index(args: &[String]) -> Option<usize> {
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token.starts_with('+') {
            index += 1;
        } else if matches!(
            token,
            "--color" | "--config" | "-C" | "--explain" | "-Z" | "--manifest-path"
        ) {
            index += 2;
        } else if token.starts_with("--color=")
            || token.starts_with("--config=")
            || token.starts_with("--explain=")
            || token.starts_with("--manifest-path=")
            || (token.starts_with("-C") && token.len() > 2)
            || (token.starts_with("-Z") && token.len() > 2)
            || (token.starts_with('-') && token != "--")
        {
            index += 1;
        } else {
            break;
        }
    }
    (index < args.len()).then_some(index)
}

fn cargo_scope_blocked(args: &[String], workdir: &str, workspace: &str) -> bool {
    let mut external = false;
    let mut config = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            break;
        }
        match token {
            "--config" => {
                config = true;
                index += 2;
                continue;
            }
            "-C" | "--manifest-path" => {
                if let Some(value) = args.get(index + 1) {
                    if path_escapes_workspace(value, workdir, workspace) {
                        external = true;
                    }
                }
                index += 2;
                continue;
            }
            _ => {}
        }
        if token.starts_with("--config=") {
            config = true;
        } else if let Some(value) = token.strip_prefix("--manifest-path=") {
            if path_escapes_workspace(value, workdir, workspace) {
                external = true;
            }
        } else if let Some(value) = token.strip_prefix("-C") {
            if !value.is_empty() && path_escapes_workspace(value, workdir, workspace) {
                external = true;
            }
        }
        index += 1;
    }
    external || config
}

fn classify_cargo(args: &[String], workdir: &str, workspace: &str) -> CheckClassification {
    let scope_blocked = cargo_scope_blocked(args, workdir, workspace);
    let Some(index) = cargo_subcommand_index(args) else {
        return unknown();
    };
    let sub = args[index].as_str();
    let sub_args = &args[index + 1..];
    let help = has_help_or_version(args);
    let list = args
        .iter()
        .any(|token| token == "--list" || token.starts_with("--list="));
    let no_run = args.iter().any(|token| token == "--no-run");
    let preliminary = match sub {
        "test" => {
            if help {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    Some("cargo_test"),
                )
            } else if list {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "list_only",
                    false,
                    Some("cargo_test"),
                )
            } else if no_run {
                classification("compile", "compile_only", false, "no_run", false, None)
            } else if cargo_test_filtered(sub_args) {
                classification(
                    "test",
                    "filtered",
                    true,
                    "filtered",
                    false,
                    Some("cargo_test"),
                )
            } else {
                classification("test", "full", true, "eligible", false, Some("cargo_test"))
            }
        }
        "nextest" => classify_cargo_nextest(sub_args, help, list, no_run),
        "check" => {
            if help {
                classification(
                    "compile",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    None,
                )
            } else {
                classification("compile", "compile_only", true, "compile_only", false, None)
            }
        }
        "clippy" => {
            if help {
                classification("lint", "non_proof", false, "help_or_version", false, None)
            } else if args.iter().any(|token| {
                matches!(token.as_str(), "--fix" | "--fix-only")
                    || token.starts_with("--fix=")
                    || token.starts_with("--fix-only=")
            }) {
                classification("lint", "non_proof", false, "mutating_flag", true, None)
            } else {
                classification("lint", "lint", true, "lint", false, None)
            }
        }
        "fmt" => {
            if help {
                classification("format", "non_proof", false, "help_or_version", false, None)
            } else if policy::check_flag(sub_args, true) {
                classification("format", "format", true, "format", false, None)
            } else {
                classification("format", "non_proof", false, "mutating_flag", true, None)
            }
        }
        "build" => {
            if help {
                classification(
                    "compile",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    None,
                )
            } else {
                classification("compile", "compile_only", true, "compile_only", false, None)
            }
        }
        _ => return unknown(),
    };
    if scope_blocked && preliminary.verifier_kind != "unknown" {
        classification(
            preliminary.verifier_kind,
            "non_proof",
            false,
            "external_scope",
            true,
            preliminary.test_runner,
        )
    } else {
        preliminary
    }
}

fn classify_cargo_nextest(
    sub_args: &[String],
    help: bool,
    list: bool,
    no_run: bool,
) -> CheckClassification {
    let Some(action) = sub_args.first().map(String::as_str) else {
        return unknown();
    };
    match action {
        "list" => classification(
            "test",
            "non_proof",
            false,
            "list_only",
            false,
            Some("cargo_nextest"),
        ),
        "run" => {
            if help {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    Some("cargo_nextest"),
                )
            } else if list {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "list_only",
                    false,
                    Some("cargo_nextest"),
                )
            } else if no_run {
                classification("compile", "compile_only", false, "no_run", false, None)
            } else if sub_args.iter().skip(1).any(|token| {
                matches!(
                    token.as_str(),
                    "--extract-to" | "--archive-file" | "--junit-path"
                ) || token.starts_with("--extract-to=")
                    || token.starts_with("--archive-file=")
                    || token.starts_with("--junit-path=")
            }) {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "mutating_flag",
                    true,
                    Some("cargo_nextest"),
                )
            } else if nextest_filtered(&sub_args[1..]) {
                classification(
                    "test",
                    "filtered",
                    true,
                    "filtered",
                    false,
                    Some("cargo_nextest"),
                )
            } else {
                classification(
                    "test",
                    "full",
                    true,
                    "eligible",
                    false,
                    Some("cargo_nextest"),
                )
            }
        }
        _ => unknown(),
    }
}

fn cargo_test_filtered(args: &[String]) -> bool {
    let mut filtered = false;
    let mut after_separator = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if !after_separator && token == "--" {
            after_separator = true;
            index += 1;
            continue;
        }
        if after_separator {
            if matches!(token, "--exact" | "--ignored" | "--include-ignored") {
                filtered = true;
                index += 1;
                continue;
            }
            if matches!(token, "--skip" | "--test") {
                filtered = true;
                index += usize::from(args.get(index + 1).is_some()) + 1;
                continue;
            }
            if token.starts_with("--skip=") || token.starts_with("--test=") {
                filtered = true;
                index += 1;
                continue;
            }
            if token.starts_with('-') {
                if matches!(
                    token,
                    "--format" | "--test-threads" | "--logfile" | "--report-time"
                ) {
                    index += usize::from(args.get(index + 1).is_some()) + 1;
                } else {
                    index += 1;
                }
                continue;
            }
            filtered = true;
            index += 1;
            continue;
        }
        if matches!(
            token,
            "-p" | "--package"
                | "--exclude"
                | "--lib"
                | "--doc"
                | "--bins"
                | "--tests"
                | "--examples"
                | "--benches"
                | "--bin"
                | "--test"
                | "--example"
                | "--bench"
        ) {
            filtered = true;
            if matches!(
                token,
                "-p" | "--package" | "--exclude" | "--bin" | "--test" | "--example" | "--bench"
            ) {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let (name, value) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (rest, None),
            };
            if matches!(
                name,
                "package"
                    | "exclude"
                    | "lib"
                    | "doc"
                    | "bins"
                    | "tests"
                    | "examples"
                    | "benches"
                    | "bin"
                    | "test"
                    | "example"
                    | "bench"
            ) {
                filtered = true;
            }
            if value.is_none()
                && matches!(
                    name,
                    "package"
                        | "exclude"
                        | "bin"
                        | "test"
                        | "example"
                        | "bench"
                        | "features"
                        | "target"
                        | "target-dir"
                        | "manifest-path"
                        | "config"
                        | "config-path"
                        | "message-format"
                        | "profile"
                        | "color"
                        | "jobs"
                )
            {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        if token.starts_with('-') && token.len() > 1 {
            if token.starts_with("-p") && !token.starts_with("--") && token.len() > 2 {
                filtered = true;
            }
            if matches!(token, "-F" | "-j" | "-Z") {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        filtered = true;
        index += 1;
    }
    filtered
}

fn nextest_filtered(args: &[String]) -> bool {
    let mut filtered = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            if index + 1 < args.len() {
                filtered = true;
            }
            break;
        }
        if matches!(
            token,
            "-E" | "--filter-expr"
                | "-p"
                | "--package"
                | "--exclude"
                | "--lib"
                | "--doc"
                | "--bins"
                | "--tests"
                | "--examples"
                | "--benches"
                | "--bin"
                | "--test"
                | "--example"
                | "--bench"
        ) {
            filtered = true;
            if matches!(
                token,
                "-E" | "--filter-expr"
                    | "-p"
                    | "--package"
                    | "--exclude"
                    | "--bin"
                    | "--test"
                    | "--example"
                    | "--bench"
            ) {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        if (token.starts_with("-E") && token.len() > 2)
            || (token.starts_with("-p") && token.len() > 2 && !token.starts_with("--"))
            || token.starts_with("--filter-expr=")
            || token.starts_with("--package=")
            || token.starts_with("--exclude=")
        {
            filtered = true;
            index += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let (name, value) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (rest, None),
            };
            if matches!(
                name,
                "lib"
                    | "doc"
                    | "bins"
                    | "tests"
                    | "examples"
                    | "benches"
                    | "bin"
                    | "test"
                    | "example"
                    | "bench"
            ) {
                filtered = true;
            }
            if value.is_none()
                && matches!(
                    name,
                    "target"
                        | "target-dir"
                        | "features"
                        | "config"
                        | "manifest-path"
                        | "profile"
                        | "message-format"
                        | "color"
                        | "jobs"
                        | "test-threads"
                        | "retries"
                        | "baseline"
                        | "bin"
                        | "test"
                        | "example"
                        | "bench"
                )
            {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        if token.starts_with('-') && token.len() > 1 {
            if matches!(token, "-F" | "-j" | "-Z") {
                index += usize::from(args.get(index + 1).is_some()) + 1;
            } else {
                index += 1;
            }
            continue;
        }
        filtered = true;
        index += 1;
    }
    filtered
}

fn classify_rustfmt(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification("format", "non_proof", false, "help_or_version", false, None);
    }
    if policy::check_flag(args, false) {
        classification("format", "format", true, "format", false, None)
    } else {
        classification("format", "non_proof", false, "mutating_flag", true, None)
    }
}

fn git_subcommand_index(args: &[String]) -> Option<usize> {
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        match token {
            "--no-pager"
            | "--paginate"
            | "-p"
            | "--bare"
            | "--no-replace-objects"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs" => index += 1,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--exec-path" | "--namespace" => index += 2,
            "--" => return None,
            _ if token.starts_with('-') => index += 1,
            _ => return Some(index),
        }
    }
    None
}

fn git_external_scope(args: &[String]) -> bool {
    for token in args {
        if token == "--" {
            break;
        }
        if token == "-C"
            || (token.starts_with("-C") && token.len() > 2)
            || token == "-c"
            || (token.starts_with("-c") && token.len() > 2 && !token.starts_with("--"))
            || token == "--git-dir"
            || token.starts_with("--git-dir=")
            || token == "--work-tree"
            || token.starts_with("--work-tree=")
            || token == "--exec-path"
            || token.starts_with("--exec-path=")
            || token == "--namespace"
            || token.starts_with("--namespace=")
        {
            return true;
        }
    }
    false
}

fn classify_git(args: &[String]) -> CheckClassification {
    let sub_index = git_subcommand_index(args);
    let sub = sub_index.map(|index| args[index].as_str());
    let is_diff = sub == Some("diff");
    if has_help_or_version(args) {
        return classification(
            if is_diff { "diff" } else { "unknown" },
            "non_proof",
            false,
            "help_or_version",
            false,
            None,
        );
    }
    let external = git_external_scope(args);
    if !is_diff {
        if external {
            return classification("unknown", "non_proof", false, "external_scope", true, None);
        }
        return unknown();
    }
    let diff_args = &args[sub_index.unwrap_or(0) + 1..];
    let has_check = policy::diff_check_flag(diff_args);
    if external {
        return classification("diff", "non_proof", false, "external_scope", true, None);
    }
    if diff_args.iter().any(|token| token.starts_with("--output")) {
        return classification("diff", "non_proof", false, "mutating_flag", true, None);
    }
    if has_check {
        classification("diff", "diff", true, "diff", false, None)
    } else {
        unknown()
    }
}

fn classify_node(args: &[String]) -> CheckClassification {
    let mut saw_test = false;
    let mut filtered = false;
    let mut rejected_mutating = false;
    let mut watch = false;
    let mut verify_script = false;
    let mut invalid_test_flag = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            if saw_test {
                if index + 1 < args.len() {
                    filtered = true;
                }
                break;
            }
            return unknown();
        }
        if token == "--test" {
            saw_test = true;
            index += 1;
            continue;
        }
        if token.starts_with("--test=") {
            invalid_test_flag = true;
            index += 1;
            continue;
        }
        let has_test_context = saw_test
            || args.iter().any(|arg| arg == "--test")
            || args
                .iter()
                .any(|arg| arg == "verify.mjs" || arg.ends_with("/verify.mjs"));
        if matches!(token, "-h" | "--help" | "-v" | "--version") || bundled_short_help(token) {
            return if has_test_context {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    Some("node_test"),
                )
            } else {
                classification(
                    "unknown",
                    "non_proof",
                    false,
                    "help_or_version",
                    false,
                    None,
                )
            };
        }
        if token == "--test-update-snapshots"
            || token == "--test-rerun-failures"
            || token == "--test-reporter-destination"
            || token.starts_with("--test-update-snapshots=")
            || token.starts_with("--test-rerun-failures=")
            || token.starts_with("--test-reporter-destination=")
        {
            rejected_mutating = true;
            if token == "--test-reporter-destination"
                && args
                    .get(index + 1)
                    .is_some_and(|next| !next.starts_with('-'))
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if token == "--watch" || token == "--watch-path" || token.starts_with("--watch-path=") {
            watch = true;
            if token == "--watch-path"
                && args
                    .get(index + 1)
                    .is_some_and(|next| !next.starts_with('-'))
            {
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        if matches!(token, "-e" | "--eval" | "-p" | "--print" | "-c" | "--check")
            || token.starts_with("--eval=")
            || token.starts_with("--print=")
        {
            return unknown();
        }
        if token.starts_with("--test-name-pattern=") || token.starts_with("--test-skip-pattern=") {
            filtered = true;
            index += 1;
            continue;
        }
        if matches!(
            token,
            "-r" | "--require"
                | "--import"
                | "-C"
                | "--conditions"
                | "--loader"
                | "--experimental-loader"
                | "--input-type"
                | "--env-file"
                | "--title"
                | "--test-reporter"
                | "--test-name-pattern"
                | "--test-skip-pattern"
                | "--test-timeout"
                | "--test-concurrency"
        ) {
            if matches!(token, "--test-name-pattern" | "--test-skip-pattern") {
                filtered = true;
            }
            index += usize::from(args.get(index + 1).is_some()) + 1;
            continue;
        }
        if token.starts_with('-') && token.len() > 1 {
            index += 1;
            continue;
        }
        if !saw_test {
            if token == "verify.mjs" || token.ends_with("/verify.mjs") {
                verify_script = true;
                index += 1;
                continue;
            }
            if verify_script {
                index += 1;
                continue;
            }
            return unknown();
        }
        filtered = true;
        index += 1;
    }
    if invalid_test_flag && !saw_test {
        return unknown();
    }
    if rejected_mutating || watch {
        if has_test_context_args(args, saw_test) {
            return if rejected_mutating {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "mutating_flag",
                    true,
                    Some("node_test"),
                )
            } else {
                classification(
                    "test",
                    "non_proof",
                    false,
                    "unsupported_invocation",
                    false,
                    Some("node_test"),
                )
            };
        }
        return unknown();
    }
    if saw_test {
        if filtered {
            classification(
                "test",
                "filtered",
                true,
                "filtered",
                false,
                Some("node_test"),
            )
        } else {
            classification("test", "full", true, "eligible", false, Some("node_test"))
        }
    } else if verify_script {
        classification("test", "full", true, "eligible", false, Some("node_test"))
    } else {
        unknown()
    }
}

fn has_test_context_args(args: &[String], saw_test: bool) -> bool {
    saw_test
        || args.iter().any(|arg| arg == "--test")
        || args
            .iter()
            .any(|arg| arg == "verify.mjs" || arg.ends_with("/verify.mjs"))
}

fn classify_pytest(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification(
            "test",
            "non_proof",
            false,
            "help_or_version",
            false,
            Some("pytest"),
        );
    }
    let mut filtered = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            if index + 1 < args.len() {
                filtered = true;
            }
            break;
        }
        if let Some(rest) = token.strip_prefix("--") {
            let (name, value) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (rest, None),
            };
            if matches!(
                name,
                "collect-only"
                    | "co"
                    | "setup-plan"
                    | "setup-only"
                    | "fixtures"
                    | "fixtures-per-test"
                    | "markers"
                    | "trace-config"
            ) {
                return classification(
                    "test",
                    "non_proof",
                    false,
                    "collection_only",
                    false,
                    Some("pytest"),
                );
            }
            if matches!(
                name,
                "junitxml"
                    | "junit-xml"
                    | "log-file"
                    | "resultlog"
                    | "result-log"
                    | "html"
                    | "cache-clear"
                    | "basetemp"
                    | "override-ini"
            ) {
                return classification(
                    "test",
                    "non_proof",
                    false,
                    "mutating_flag",
                    true,
                    Some("pytest"),
                );
            }
            if name == "cov-report" {
                let mut consumed = false;
                let report = match value {
                    Some(value) => Some(value),
                    None => match args.get(index + 1) {
                        Some(next) if !next.starts_with('-') => {
                            consumed = true;
                            Some(next.as_str())
                        }
                        _ => None,
                    },
                };
                if report.is_some_and(|value| !value.starts_with("term")) {
                    return classification(
                        "test",
                        "non_proof",
                        false,
                        "mutating_flag",
                        true,
                        Some("pytest"),
                    );
                }
                index += 1 + usize::from(consumed);
                continue;
            }
            if matches!(
                name,
                "lf" | "last-failed" | "ff" | "failed-first" | "sw" | "stepwise" | "exitfirst"
            ) {
                filtered = true;
            }
            if name == "maxfail" {
                filtered = true;
                if value.is_none() {
                    index += usize::from(args.get(index + 1).is_some()) + 1;
                    continue;
                }
            }
            if value.is_none()
                && matches!(
                    name,
                    "rootdir"
                        | "config-file"
                        | "ignore"
                        | "ignore-glob"
                        | "deselect"
                        | "confcutdir"
                        | "log-level"
                        | "log-cli-level"
                        | "capture"
                        | "tb"
                        | "dist"
                        | "timeout"
                        | "timeout-method"
                        | "cov"
                        | "cov-source"
                        | "cov-fail-under"
                        | "maxprocesses"
                        | "numprocesses"
                        | "import-mode"
                        | "color"
                        | "code-highlight"
                        | "log-format"
                        | "log-date-format"
                        | "log-cli-format"
                        | "log-cli-date-format"
                        | "durations"
                        | "durations-min"
                        | "pastebin"
                )
            {
                index += usize::from(args.get(index + 1).is_some()) + 1;
                continue;
            }
            index += 1;
            continue;
        }
        if token == "-o" || (token.starts_with("-o") && token.len() > 2) {
            return classification(
                "test",
                "non_proof",
                false,
                "mutating_flag",
                true,
                Some("pytest"),
            );
        }
        if matches!(token, "-k" | "-m" | "-c" | "-n") {
            if matches!(token, "-k" | "-m") {
                filtered = true;
            }
            index += usize::from(args.get(index + 1).is_some()) + 1;
            continue;
        }
        if token.starts_with('-') && token.len() > 1 && !token.starts_with("--") {
            let chars: Vec<char> = token[1..].chars().collect();
            let mut consumes_next = false;
            for (offset, ch) in chars.iter().enumerate() {
                match ch {
                    'k' | 'm' => {
                        filtered = true;
                        if offset + 1 >= chars.len() {
                            consumes_next = true;
                        }
                        break;
                    }
                    'x' => filtered = true,
                    'c' | 'n' => {
                        if offset + 1 >= chars.len() {
                            consumes_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            index += 1 + usize::from(consumes_next);
            continue;
        }
        filtered = true;
        index += 1;
    }
    if filtered {
        classification("test", "filtered", true, "filtered", false, Some("pytest"))
    } else {
        classification("test", "full", true, "eligible", false, Some("pytest"))
    }
}

fn classify_python(args: &[String]) -> CheckClassification {
    let Some(module_index) = args.iter().position(|arg| arg == "-m") else {
        return unknown();
    };
    let Some(module) = args.get(module_index + 1).map(String::as_str) else {
        return unknown();
    };
    let rest = &args[module_index + 2..];
    match module {
        "pytest" => classify_pytest(rest),
        "unittest" => {
            if has_help_or_version(rest) {
                return classification("test", "non_proof", false, "help_or_version", false, None);
            }
            let filtered = rest
                .iter()
                .any(|token| !token.starts_with('-') && token != "discover");
            if filtered {
                classification("test", "filtered", true, "filtered", false, None)
            } else {
                classification("test", "full", true, "eligible", false, None)
            }
        }
        "ruff" => classify_ruff(rest, true),
        "black" => classify_black(rest),
        "mypy" => classify_mypy(rest),
        _ => unknown(),
    }
}

fn classify_ruff(args: &[String], _via_python: bool) -> CheckClassification {
    if has_help_or_version(args) {
        return classification(
            "unknown",
            "non_proof",
            false,
            "help_or_version",
            false,
            None,
        );
    }
    match args.first().map(String::as_str) {
        Some("check") => {
            if args.iter().skip(1).any(|token| {
                matches!(token.as_str(), "--fix" | "--fix-only")
                    || token.starts_with("--fix=")
                    || token.starts_with("--fix-only=")
            }) {
                classification("lint", "non_proof", false, "mutating_flag", true, None)
            } else {
                classification("lint", "lint", true, "lint", false, None)
            }
        }
        Some("format") => {
            if args.iter().skip(1).any(|token| token == "--check") {
                classification("format", "format", true, "format", false, None)
            } else {
                classification("format", "non_proof", false, "mutating_flag", true, None)
            }
        }
        _ => unknown(),
    }
}

fn classify_black(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification(
            "unknown",
            "non_proof",
            false,
            "help_or_version",
            false,
            None,
        );
    }
    if args
        .iter()
        .any(|token| matches!(token.as_str(), "--check" | "--diff"))
    {
        classification("format", "format", true, "format", false, None)
    } else {
        classification("format", "non_proof", false, "mutating_flag", true, None)
    }
}

fn classify_mypy(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification(
            "unknown",
            "non_proof",
            false,
            "help_or_version",
            false,
            None,
        );
    }
    classification("lint", "lint", true, "lint", false, None)
}

fn classify_go(args: &[String]) -> CheckClassification {
    if args.first().map(String::as_str) != Some("test") {
        return unknown();
    }
    let rest = &args[1..];
    if has_help_or_version(rest) {
        return classification("test", "non_proof", false, "help_or_version", false, None);
    }
    if rest.iter().any(|token| {
        matches!(
            token.as_str(),
            "-list" | "--list" | "-test.list" | "--test.list"
        ) || token.starts_with("-list=")
            || token.starts_with("--list=")
            || token.starts_with("-test.list=")
            || token.starts_with("--test.list=")
    }) {
        return classification("test", "non_proof", false, "list_only", false, None);
    }
    let filtered = rest.iter().any(|token| {
        matches!(token.as_str(), "-run" | "--run" | "-bench" | "--bench")
            || token.starts_with("-run=")
            || token.starts_with("--run=")
            || token.starts_with("-bench=")
            || token.starts_with("--bench=")
    });
    if filtered {
        classification("test", "filtered", true, "filtered", false, None)
    } else {
        classification("test", "full", true, "eligible", false, None)
    }
}

fn classify_npm(args: &[String]) -> CheckClassification {
    let is_check = args.first().map(String::as_str) == Some("test")
        || (args.first().map(String::as_str) == Some("run")
            && matches!(args.get(1).map(String::as_str), Some("test" | "check")));
    if !is_check {
        return unknown();
    }
    let rest = if args.first().map(String::as_str) == Some("run") {
        &args[2..]
    } else {
        &args[1..]
    };
    if has_help_or_version(rest) {
        return classification("test", "non_proof", false, "help_or_version", false, None);
    }
    if rest
        .iter()
        .any(|token| matches!(token.as_str(), "--listTests" | "--list-tests" | "--list"))
    {
        return classification("test", "non_proof", false, "list_only", false, None);
    }
    classification("test", "full", true, "eligible", false, None)
}

fn classify_make(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification("test", "non_proof", false, "help_or_version", false, None);
    }
    const DRY_RUN: &[&str] = &[
        "-n",
        "--dry-run",
        "--just-print",
        "--recon",
        "-q",
        "--question",
    ];
    if args.iter().any(|token| DRY_RUN.contains(&token.as_str())) {
        return classification("test", "non_proof", false, "dry_run", false, None);
    }
    const VALUED: &[&str] = &[
        "-C",
        "--directory",
        "-f",
        "--file",
        "-I",
        "--include-dir",
        "-o",
        "--old-file",
        "-W",
        "--what-if",
        "-j",
        "--jobs",
        "-l",
        "--load-average",
    ];
    let mut index = 0;
    while let Some(token) = args.get(index) {
        if !token.starts_with('-') {
            break;
        }
        if VALUED.contains(&token.as_str()) {
            index += 2;
        } else {
            index += 1;
        }
    }
    let Some(target) = args.get(index).map(String::as_str) else {
        return unknown();
    };
    if target == "test" || target == "check" {
        classification("test", "full", true, "eligible", false, None)
    } else {
        unknown()
    }
}

fn classify_check_local(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return classification("test", "non_proof", false, "help_or_version", false, None);
    }
    classification("test", "full", true, "eligible", false, None)
}

pub fn is_check_tool(tool: &str) -> bool {
    tool.eq_ignore_ascii_case("run_check")
}

pub fn check_denial_rule(
    program: &str,
    args: &[String],
    workdir: &str,
    workspace: Option<&str>,
    host: &HostPolicy,
) -> Option<policy::Denial> {
    if let Some(kind) = policy::secret_path_for_operand(workdir.trim(), host) {
        return Some(policy::secret_path_denial(kind));
    }
    let program = program.trim();
    if let Some(kind) = policy::secret_path_for_operand(program, host) {
        return Some(policy::secret_path_denial(kind));
    }
    let base = policy::command_base(program);
    let mut tokens = Vec::with_capacity(args.len() + 1);
    tokens.push(program.to_string());
    tokens.extend(args.iter().cloned());

    if is_shell_base(base) {
        if let Some(script) = shell_c_payload(&tokens) {
            if let Some(denied) = policy::hard_shell_denial_rule(script, workspace, host) {
                return Some(denied);
            }
        }
    }
    let mut env_split = false;
    if base == "env" {
        if let Some(payload) = policy::env_split_string_command(&tokens) {
            env_split = true;
            if let Some(denied) = policy::hard_shell_denial_rule(&payload, workspace, host) {
                return Some(denied);
            }
        }
    }
    if policy::is_search_command(base) {
        let unwrapped = policy::unwrap_command_tokens(&tokens);
        for target in policy::search_targets(unwrapped) {
            if let Some(kind) = policy::secret_path_for_operand(&target, host) {
                return Some(policy::secret_path_denial(kind));
            }
        }
        for pre in policy::search_pre_commands(unwrapped) {
            if let Some(denied) = policy::hard_shell_denial_rule(&pre, workspace, host) {
                return Some(denied);
            }
        }
        return None;
    }

    for arg in args {
        if let Some(kind) = policy::secret_path_for_operand(arg, host) {
            return Some(policy::secret_path_denial(kind));
        }
    }
    let unwrapped = policy::unwrap_command_tokens(&tokens);
    let head = policy::command_base(unwrapped.first()?);
    if matches!(head, "echo" | "printf")
        && unwrapped
            .iter()
            .skip(1)
            .any(|token| policy::segment_expands_secret_env(token))
    {
        return Some(policy::env_print_denial());
    }
    if blocked_tokens_rule(head, &unwrapped[1..], host) {
        return Some(policy::blocked_command_denial());
    }
    if head == "git" && force_push_tokens(&unwrapped[1..]) {
        return Some(policy::force_push_denial());
    }
    if head == "env" && !env_split {
        return Some(policy::env_print_denial());
    }
    if head == "printenv" {
        let names: Vec<&str> = unwrapped
            .iter()
            .skip(1)
            .map(String::as_str)
            .filter(|token| !token.starts_with('-'))
            .collect();
        if names.is_empty() || names.iter().any(|name| policy::secret_env_name(name)) {
            return Some(policy::env_print_denial());
        }
    }
    if matches!(head, "rm" | "find" | "xargs" | "shred" | "rsync") {
        let quoted = unwrapped
            .iter()
            .map(|token| policy::single_quote(token))
            .collect::<Vec<_>>()
            .join(" ");
        if policy::root_or_outside_rm(&quoted, workspace)
            || policy::mass_removal_equivalent(&quoted, workspace)
        {
            return Some(policy::forced_removal_denial());
        }
    }
    None
}

fn is_shell_base(base: &str) -> bool {
    matches!(base, "bash" | "sh" | "dash" | "zsh" | "ksh" | "fish")
}

fn shell_c_payload(tokens: &[String]) -> Option<&str> {
    let mut saw_c = false;
    let mut index = 1;
    while let Some(arg) = tokens.get(index) {
        if arg == "--" {
            index += 1;
            break;
        }
        if arg == "-o" || arg == "+o" {
            index += 2;
            continue;
        }
        if (arg.starts_with('-') || arg.starts_with('+')) && arg.len() > 1 && !arg.starts_with("--")
        {
            if arg[1..].contains('c') {
                saw_c = true;
            }
            index += 1;
            continue;
        }
        break;
    }
    if saw_c {
        tokens.get(index).map(String::as_str)
    } else {
        None
    }
}

fn blocked_tokens_rule(head: &str, args: &[String], host: &HostPolicy) -> bool {
    host.blocked_commands.iter().any(|rule| {
        let Some(rule_program) = rule.first() else {
            return false;
        };
        if policy::command_base(head) != rule_program {
            return false;
        }
        rule.len() == 1
            || args
                .windows(rule.len() - 1)
                .any(|window| window == &rule[1..])
    })
}

fn force_push_tokens(args: &[String]) -> bool {
    let Some(relative) = args.iter().position(|token| token == "push") else {
        return false;
    };
    args.iter().skip(relative + 1).any(|token| {
        token == "--force"
            || token == "--force-with-lease"
            || token.starts_with("--force-with-lease=")
            || token == "-f"
            || (token.starts_with('-') && !token.starts_with("--") && token.contains('f'))
    })
}
