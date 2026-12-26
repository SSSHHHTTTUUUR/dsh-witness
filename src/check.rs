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

impl CheckClassification {
    pub fn scope(&self) -> witness_core::VerificationScope {
        witness_core::VerificationScope::parse_wire(self.verification_scope)
    }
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
        "eligible_test" => "eligible_test",
        "eligible_compile" => "eligible_compile",
        "eligible_lint" => "eligible_lint",
        "eligible_format" => "eligible_format",
        "eligible_diff" => "eligible_diff",
        "help_or_version" => "help_or_version",
        "list_only" => "list_only",
        "collection_only" => "collection_only",
        "dry_run" => "dry_run",
        "no_run" => "no_run",
        "empty_invocation" => "empty_invocation",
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
    rejected("unsupported_invocation", true)
}

fn rejected(reason: &'static str, may_mutate: bool) -> CheckClassification {
    classification("unknown", "non_proof", false, reason, may_mutate, None)
}

fn eligible(
    verifier_kind: &'static str,
    verification_scope: &'static str,
    eligibility_reason: &'static str,
    test_runner: Option<&'static str>,
) -> CheckClassification {
    classification(
        verifier_kind,
        verification_scope,
        true,
        eligibility_reason,
        false,
        test_runner,
    )
}

fn compile_only(proof_eligible: bool) -> CheckClassification {
    classification(
        "compile",
        "compile_only",
        proof_eligible,
        if proof_eligible {
            "eligible_compile"
        } else {
            "compile_only"
        },
        false,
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

fn value_option_match(token: &str, long_names: &[&str], short_names: &[&str]) -> Option<bool> {
    for name in long_names {
        if token == *name {
            return Some(true);
        }
        if token.len() > name.len()
            && token.starts_with(name)
            && token.as_bytes()[name.len()] == b'='
        {
            return Some(false);
        }
    }
    for name in short_names {
        if token == *name {
            return Some(true);
        }
        if token.starts_with(name) && token.len() > name.len() {
            return Some(false);
        }
    }
    None
}

pub fn canonical_cwd_rel(workdir: &str, workspace: &str) -> Option<String> {
    let ws_raw = workspace.trim();
    if ws_raw.is_empty() {
        return None;
    }
    let ws = normalize_path(Path::new(ws_raw));
    let wd_raw = workdir.trim();
    let wd = if wd_raw.is_empty() {
        ws.clone()
    } else {
        let input = Path::new(wd_raw);
        if input.is_absolute() {
            normalize_path(input)
        } else {
            normalize_path(&ws.join(input))
        }
    };
    if ws.is_absolute() != wd.is_absolute() {
        return None;
    }
    let rel = wd.strip_prefix(&ws).ok()?;
    if rel.as_os_str().is_empty() {
        return Some(".".to_string());
    }
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(seg) => parts.push(seg.to_str()?.to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

fn parse_cargo_selectors(args: &[String]) -> (Option<String>, Option<String>, Option<String>) {
    let mut packages: Vec<String> = Vec::new();
    let mut targets: Vec<(&'static str, Option<String>)> = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            break;
        }
        if matches!(token, "-p" | "--package") {
            if let Some(val) = args.get(index + 1) {
                packages.push(val.clone());
                index += 2;
                continue;
            }
            index += 1;
            continue;
        }
        if let Some(val) = token.strip_prefix("--package=") {
            packages.push(val.to_string());
            index += 1;
            continue;
        }
        if token.starts_with("-p") && !token.starts_with("--") && token.len() > 2 {
            packages.push(token[2..].to_string());
            index += 1;
            continue;
        }
        let target_flag = match token {
            "--test" => Some(("test", None)),
            "--bin" => Some(("bin", None)),
            "--example" => Some(("example", None)),
            "--bench" => Some(("bench", None)),
            _ => token
                .strip_prefix("--test=")
                .map(|v| ("test", Some(v)))
                .or_else(|| token.strip_prefix("--bin=").map(|v| ("bin", Some(v))))
                .or_else(|| {
                    token
                        .strip_prefix("--example=")
                        .map(|v| ("example", Some(v)))
                })
                .or_else(|| token.strip_prefix("--bench=").map(|v| ("bench", Some(v)))),
        };
        if let Some((kind, inline)) = target_flag {
            if let Some(val) = inline {
                targets.push((kind, Some(val.to_string())));
                index += 1;
            } else if let Some(val) = args.get(index + 1) {
                targets.push((kind, Some(val.clone())));
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        let bool_kind = match token {
            "--lib" => Some("lib"),
            "--doc" => Some("doc"),
            "--bins" => Some("bins"),
            "--tests" => Some("tests"),
            "--examples" => Some("examples"),
            "--benches" => Some("benches"),
            _ => None,
        };
        if let Some(kind) = bool_kind {
            targets.push((kind, None));
            index += 1;
            continue;
        }
        if matches!(
            token,
            "--features"
                | "-F"
                | "--target"
                | "--target-dir"
                | "--manifest-path"
                | "--config"
                | "--config-path"
                | "--message-format"
                | "--profile"
                | "--color"
                | "--jobs"
                | "-j"
                | "-Z"
                | "--filter-expr"
                | "-E"
                | "--partition"
                | "--run-ignored"
                | "--exclude"
                | "--config-file"
                | "--tool-config-file"
                | "--retries"
                | "--failure-output"
                | "--success-output"
                | "--status-level"
                | "--final-status-level"
                | "--capture"
                | "--edition"
                | "--style-edition"
                | "--emit"
                | "--file-lines"
                | "--print-config"
                | "--log-file"
                | "--baseline"
        ) {
            index += usize::from(args.get(index + 1).is_some()) + 1;
            continue;
        }
        index += 1;
    }
    let package = (packages.len() == 1).then(|| packages.remove(0));
    let (target_kind, target) = if targets.len() == 1 {
        let (kind, name) = targets.remove(0);
        (Some(kind.to_string()), name)
    } else {
        (None, None)
    };
    (package, target_kind, target)
}

fn node_has_test_flag(args: &[String]) -> bool {
    for token in args {
        if token == "--" {
            break;
        }
        if token == "--test" {
            return true;
        }
    }
    false
}

/// Produce canonical matcher/invocation metadata for a check command.
/// Mirrors `bridge/witness-verifier.mjs::checkInvocationMetadata`.
pub fn canonical_check_invocation(
    program: &str,
    args: &[String],
    workdir: &str,
    workspace: &str,
) -> witness_core::CheckInvocation {
    let base = policy::command_base(program.trim());
    let cwd_rel = canonical_cwd_rel(workdir, workspace);
    let mut runner: Option<String> = None;
    let mut subcommand: Option<String> = None;
    let mut package: Option<String> = None;
    let mut target_kind: Option<String> = None;
    let mut target: Option<String> = None;

    match base {
        "cargo" => {
            runner = Some("cargo".to_string());
            if let Some(sub_idx) = cargo_subcommand_index(args) {
                let sub = args[sub_idx].as_str();
                let sub_args = &args[sub_idx + 1..];
                if sub == "nextest" {
                    if let Some(action) = sub_args.first().map(String::as_str) {
                        if action == "run" {
                            subcommand = Some("nextest run".to_string());
                            let (p, tk, t) = parse_cargo_selectors(&sub_args[1..]);
                            package = p;
                            target_kind = tk;
                            target = t;
                        } else if !action.starts_with('-') {
                            subcommand = Some(format!("nextest {action}"));
                        } else {
                            subcommand = Some("nextest".to_string());
                        }
                    } else {
                        subcommand = Some("nextest".to_string());
                    }
                } else {
                    subcommand = Some(sub.to_string());
                    let (p, tk, t) = parse_cargo_selectors(sub_args);
                    package = p;
                    target_kind = tk;
                    target = t;
                }
            }
        }
        "node" => {
            runner = Some("node".to_string());
            if node_has_test_flag(args) {
                subcommand = Some("test".to_string());
            }
        }
        "pytest" | "py.test" => {
            runner = Some("pytest".to_string());
        }
        _ if is_python_program(base) => {
            runner = Some("python".to_string());
            if let Some(module_idx) = python_module_index(args) {
                subcommand = args.get(module_idx + 1).cloned();
            }
        }
        "ruff" => {
            runner = Some("ruff".to_string());
            subcommand = args
                .first()
                .filter(|s| matches!(s.as_str(), "check" | "format"))
                .cloned();
        }
        "git" => {
            runner = Some("git".to_string());
            if let (Some(idx), _, _) = git_top_level_scan(args) {
                subcommand = args.get(idx).cloned();
            }
        }
        "go" => {
            runner = Some("go".to_string());
            subcommand = args.first().filter(|s| !s.starts_with('-')).cloned();
        }
        "npm" | "pnpm" | "yarn" => {
            runner = Some(base.to_string());
            if args.first().map(String::as_str) == Some("test") {
                subcommand = Some("test".to_string());
            } else if args.first().map(String::as_str) == Some("run") {
                if let Some(script) = args.get(1) {
                    subcommand = Some(format!("run {script}"));
                }
            }
        }
        other if !other.is_empty() => {
            runner = Some(other.to_string());
        }
        _ => {}
    }

    witness_core::CheckInvocation {
        spec_id: None,
        runner,
        subcommand,
        target_kind,
        package,
        target,
        cwd_rel,
        args: args.to_vec(),
    }
}

pub fn classify_check_invocation(
    program: &str,
    args: &[String],
    workdir: &str,
    workspace: &str,
) -> CheckClassification {
    let program = program.trim();
    if program.is_empty() {
        return rejected("empty_invocation", true);
    }
    if workdir_outside_workspace(workdir, workspace) {
        return rejected("external_scope", true);
    }
    let base = policy::command_base(program);
    match base {
        "cargo" => classify_cargo(args, workdir, workspace),
        "rustfmt" => classify_rustfmt(args),
        "git" => classify_git(args),
        "node" => classify_node(args),
        "pytest" | "py.test" => classify_pytest(args),
        _ if is_python_program(base) => classify_python(args),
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

fn is_python_program(base: &str) -> bool {
    if base == "python" {
        return true;
    }
    let Some(rest) = base.strip_prefix("python") else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    if major.is_empty() || !major.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    parts.all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn workdir_outside_workspace(workdir: &str, workspace: &str) -> bool {
    let workspace = workspace.trim();
    if workspace.is_empty() {
        return false;
    }
    let workdir = workdir.trim();
    if workdir.is_empty() {
        return false;
    }
    if workdir == "~"
        || workdir.starts_with("~/")
        || workdir.starts_with("$HOME")
        || workdir.starts_with("${HOME}")
    {
        return true;
    }
    let workspace_path = normalize_path(Path::new(workspace));
    let input = Path::new(workdir);
    let resolved = if input.is_absolute() {
        normalize_path(input)
    } else {
        normalize_path(&workspace_path.join(input))
    };
    if workspace_path.is_absolute() != resolved.is_absolute() {
        return true;
    }
    !resolved.starts_with(&workspace_path)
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
    if workdir_outside_workspace(workdir, workspace) {
        return rejected("external_scope", true);
    }
    if cargo_scope_blocked(args, workdir, workspace) {
        return rejected("external_scope", true);
    }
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
    match sub {
        "test" => {
            if help {
                rejected("help_or_version", false)
            } else if list {
                rejected("list_only", false)
            } else if no_run {
                compile_only(false)
            } else if cargo_test_mutating(sub_args) {
                rejected("mutating_flag", true)
            } else if cargo_test_filtered(sub_args) {
                eligible("test", "filtered", "eligible_test", Some("cargo_test"))
            } else {
                eligible("test", "full", "eligible_test", Some("cargo_test"))
            }
        }
        "nextest" => classify_cargo_nextest(sub_args, help, list, no_run),
        "check" => {
            if help {
                rejected("help_or_version", false)
            } else {
                compile_only(true)
            }
        }
        "clippy" => {
            if help {
                rejected("help_or_version", false)
            } else if args.iter().any(|token| {
                matches!(token.as_str(), "--fix" | "--fix-only")
                    || token.starts_with("--fix=")
                    || token.starts_with("--fix-only=")
            }) {
                rejected("mutating_flag", true)
            } else {
                eligible("lint", "lint", "eligible_lint", None)
            }
        }
        "fmt" => {
            if help {
                rejected("help_or_version", false)
            } else if policy::check_flag(sub_args, true) {
                eligible("format", "format", "eligible_format", None)
            } else {
                rejected("mutating_flag", true)
            }
        }
        "build" => {
            if help {
                rejected("help_or_version", false)
            } else {
                compile_only(false)
            }
        }
        _ => unknown(),
    }
}

fn classify_cargo_nextest(
    sub_args: &[String],
    help: bool,
    list: bool,
    no_run: bool,
) -> CheckClassification {
    if help {
        return rejected("help_or_version", false);
    }
    let Some(action) = sub_args.first().map(String::as_str) else {
        return unknown();
    };
    if action.starts_with('-') {
        return rejected("unsupported_invocation", false);
    }
    match action {
        "list" => rejected("list_only", false),
        "run" => {
            if list {
                rejected("list_only", false)
            } else if no_run {
                compile_only(false)
            } else if sub_args.iter().skip(1).any(|token| {
                matches!(
                    token.as_str(),
                    "--extract-to" | "--archive-file" | "--junit-path"
                ) || token.starts_with("--extract-to=")
                    || token.starts_with("--archive-file=")
                    || token.starts_with("--junit-path=")
            }) {
                rejected("mutating_flag", true)
            } else if nextest_filtered(&sub_args[1..]) {
                eligible("test", "filtered", "eligible_test", Some("cargo_nextest"))
            } else {
                eligible("test", "full", "eligible_test", Some("cargo_nextest"))
            }
        }
        _ => unknown(),
    }
}

fn cargo_test_mutating(args: &[String]) -> bool {
    args.iter()
        .any(|token| token == "--logfile" || token.starts_with("--logfile="))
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
        if token == "--run-ignored" || token == "--partition" {
            filtered = true;
            index += usize::from(args.get(index + 1).is_some()) + 1;
            continue;
        }
        if token.starts_with("--run-ignored=") || token.starts_with("--partition=") {
            filtered = true;
            index += 1;
            continue;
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
        return rejected("help_or_version", false);
    }
    if policy::check_flag(args, false) {
        eligible("format", "format", "eligible_format", None)
    } else {
        rejected("mutating_flag", true)
    }
}

fn git_top_level_scan(args: &[String]) -> (Option<usize>, bool, bool) {
    let mut index = 0;
    let mut external = false;
    let mut dangerous_config = false;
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
            "-C" => {
                external = true;
                index += 2;
            }
            "-c" => {
                external = true;
                dangerous_config = true;
                index += 2;
            }
            "--git-dir" | "--work-tree" | "--namespace" => {
                external = true;
                index += 2;
            }
            "--exec-path" => {
                external = true;
                dangerous_config = true;
                index += 2;
            }
            "--" => return (None, external, dangerous_config),
            token if token.starts_with("-C") && token.len() > 2 => {
                external = true;
                index += 1;
            }
            token if token.starts_with("-c") && token.len() > 2 && !token.starts_with("--") => {
                external = true;
                dangerous_config = true;
                index += 1;
            }
            token
                if token.starts_with("--git-dir=")
                    || token.starts_with("--work-tree=")
                    || token.starts_with("--namespace=") =>
            {
                external = true;
                index += 1;
            }
            token if token.starts_with("--exec-path=") => {
                external = true;
                dangerous_config = true;
                index += 1;
            }
            _ if token.starts_with('-') => index += 1,
            _ => return (Some(index), external, dangerous_config),
        }
    }
    (None, external, dangerous_config)
}

fn git_has_output(args: &[String]) -> bool {
    for token in args {
        if token == "--" {
            break;
        }
        if token == "--output" || token.starts_with("--output=") {
            return true;
        }
    }
    false
}

fn classify_git(args: &[String]) -> CheckClassification {
    let (sub_index, external, dangerous_config) = git_top_level_scan(args);
    let sub = sub_index.map(|index| args[index].as_str());
    let sub_args = sub_index.map(|index| &args[index + 1..]).unwrap_or(&[]);
    if external {
        let may_mutate = git_has_output(args) || dangerous_config;
        return rejected("external_scope", may_mutate);
    }
    if sub == Some("diff") {
        if git_has_output(sub_args) {
            return rejected("mutating_flag", true);
        }
        if has_help_or_version(args) {
            return rejected("help_or_version", false);
        }
        if policy::diff_check_flag(sub_args) {
            return eligible("diff", "diff", "eligible_diff", None);
        }
        return rejected("unsupported_invocation", false);
    }
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    const READ_ONLY_SUBCOMMANDS: &[&str] = &[
        "status",
        "log",
        "show",
        "rev-parse",
        "rev-list",
        "ls-files",
        "blame",
        "merge-base",
    ];
    match sub {
        Some(name) if READ_ONLY_SUBCOMMANDS.contains(&name) => {
            if git_has_output(sub_args) {
                rejected("mutating_flag", true)
            } else {
                rejected("unsupported_invocation", false)
            }
        }
        Some(_) => {
            if git_has_output(sub_args) {
                rejected("mutating_flag", true)
            } else {
                rejected("unsupported_invocation", true)
            }
        }
        None => unknown(),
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
        if token == "--test-only" {
            filtered = true;
            index += 1;
            continue;
        }
        if token.starts_with("--test=") {
            invalid_test_flag = true;
            index += 1;
            continue;
        }
        if matches!(token, "-h" | "--help" | "-v" | "--version") || bundled_short_help(token) {
            return rejected("help_or_version", false);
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
        if token == "--test-shard" {
            filtered = true;
            index += usize::from(args.get(index + 1).is_some()) + 1;
            continue;
        }
        if token.starts_with("--test-shard=") {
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
        return rejected("mutating_flag", true);
    }
    if saw_test {
        if filtered {
            eligible("test", "filtered", "eligible_test", Some("node_test"))
        } else {
            eligible("test", "full", "eligible_test", Some("node_test"))
        }
    } else if verify_script {
        eligible("test", "full", "eligible_test", None)
    } else {
        unknown()
    }
}

fn classify_pytest(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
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
                    | "fixtures"
                    | "fixtures-per-test"
                    | "markers"
                    | "trace-config"
            ) {
                return rejected("list_only", false);
            }
            if matches!(name, "setup-plan" | "setup-only") {
                return rejected("dry_run", false);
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
                return rejected("mutating_flag", true);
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
                if !matches!(report, Some("term") | Some("term-missing")) {
                    return rejected("mutating_flag", true);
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
            if matches!(name, "deselect" | "ignore" | "ignore-glob") {
                filtered = true;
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
            return rejected("mutating_flag", true);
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
        eligible("test", "filtered", "eligible_test", Some("pytest"))
    } else {
        eligible("test", "full", "eligible_test", Some("pytest"))
    }
}

fn classify_python(args: &[String]) -> CheckClassification {
    let Some(module_index) = python_module_index(args) else {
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
                return rejected("help_or_version", false);
            }
            let filtered = rest
                .iter()
                .any(|token| !token.starts_with('-') && token != "discover");
            if filtered {
                eligible("test", "filtered", "eligible_test", None)
            } else {
                eligible("test", "full", "eligible_test", None)
            }
        }
        "ruff" => classify_ruff(rest, true),
        "black" => classify_black(rest),
        "mypy" => classify_mypy(rest),
        _ => unknown(),
    }
}

fn python_module_index(args: &[String]) -> Option<usize> {
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            return None;
        }
        if token == "-m" {
            return Some(index);
        }
        if token == "-c"
            || (token.starts_with("-c") && token.len() > 2)
            || (token.starts_with('-') && !token.starts_with("--") && token[1..].contains('c'))
        {
            return None;
        }
        if !token.starts_with('-') || token == "-" {
            return None;
        }
        if matches!(token, "-W" | "-X" | "-Q") {
            index += 2;
        } else {
            index += 1;
        }
    }
    None
}

fn classify_ruff(args: &[String], _via_python: bool) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    const VALUE_LONG: &[&str] = &[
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
    ];
    let first = args.first().map(String::as_str);
    let any_mutating = args.iter().any(|token| {
        matches!(token.as_str(), "--fix" | "--fix-only")
            || token.starts_with("--fix=")
            || token.starts_with("--fix-only=")
    });
    match first {
        Some(subcommand @ ("check" | "format")) => {
            let sub_args = &args[1..];
            let mut mutating = false;
            let mut has_check = false;
            let mut index = 0;
            while index < sub_args.len() {
                let token = sub_args[index].as_str();
                if token == "--" {
                    break;
                }
                if matches!(token, "--fix" | "--fix-only")
                    || token.starts_with("--fix=")
                    || token.starts_with("--fix-only=")
                {
                    mutating = true;
                    index += 1;
                    continue;
                }
                if let Some(exact) = value_option_match(token, VALUE_LONG, &["-c"]) {
                    index += 1 + usize::from(exact && index + 1 < sub_args.len());
                    continue;
                }
                if subcommand == "format" && token == "--check" {
                    has_check = true;
                }
                index += 1;
            }
            if mutating {
                rejected("mutating_flag", true)
            } else if subcommand == "check" {
                eligible("lint", "lint", "eligible_lint", None)
            } else if has_check {
                eligible("format", "format", "eligible_format", None)
            } else {
                rejected("mutating_flag", true)
            }
        }
        Some(first) if first.starts_with('-') => rejected("unsupported_invocation", any_mutating),
        _ => unknown(),
    }
}

fn classify_black(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    const VALUE_LONG: &[&str] = &[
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
    const VALUE_SHORT: &[&str] = &["-l", "-t", "-c"];
    let mut has_check_or_diff = false;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            break;
        }
        if matches!(token, "--check" | "--diff") {
            has_check_or_diff = true;
            index += 1;
            continue;
        }
        if let Some(exact) = value_option_match(token, VALUE_LONG, VALUE_SHORT) {
            index += 1 + usize::from(exact && index + 1 < args.len());
            continue;
        }
        index += 1;
    }
    if has_check_or_diff {
        eligible("format", "format", "eligible_format", None)
    } else {
        rejected("mutating_flag", true)
    }
}

fn classify_mypy(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    eligible("lint", "lint", "eligible_lint", None)
}

fn classify_go(args: &[String]) -> CheckClassification {
    if args.first().map(String::as_str) != Some("test") {
        return unknown();
    }
    let rest = &args[1..];
    if has_help_or_version(rest) {
        return rejected("help_or_version", false);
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
        return rejected("list_only", false);
    }
    if rest.iter().any(|token| token == "-c" || token == "--c") {
        return compile_only(false);
    }
    let filtered = rest.iter().any(|token| {
        matches!(token.as_str(), "-run" | "--run" | "-bench" | "--bench")
            || token.starts_with("-run=")
            || token.starts_with("--run=")
            || token.starts_with("-bench=")
            || token.starts_with("--bench=")
    });
    if filtered {
        eligible("test", "filtered", "eligible_test", None)
    } else {
        eligible("test", "full", "eligible_test", None)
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
        return rejected("help_or_version", false);
    }
    if rest.iter().any(|token| {
        matches!(token.as_str(), "--listTests" | "--list-tests" | "--list")
            || token.starts_with("--listTests=")
            || token.starts_with("--list-tests=")
            || token.starts_with("--list=")
    }) {
        return rejected("list_only", false);
    }
    eligible("test", "full", "eligible_test", None)
}

fn classify_make(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    if make_has_dry_run_flag(args) {
        return rejected("dry_run", false);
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
        "-l",
        "--load-average",
        "--eval",
        "--makefile",
        "--jobserver-auth",
        "--jobserver-fds",
    ];
    let mut targets = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            for rest in &args[index + 1..] {
                if !is_make_variable_assignment(rest) {
                    targets.push(rest.as_str());
                }
            }
            break;
        }
        if token.starts_with('-') && token != "-" {
            if matches!(token, "-j" | "--jobs")
                && args.get(index + 1).is_some_and(|next| {
                    !next.is_empty() && next.chars().all(|ch| ch.is_ascii_digit())
                })
            {
                index += 2;
                continue;
            }
            if VALUED.contains(&token) {
                index += 2;
                continue;
            }
            if token.starts_with("--") && token.contains('=') {
                index += 1;
                continue;
            }
            if !token.starts_with("--")
                && token.len() > 2
                && matches!(
                    token.as_bytes()[1],
                    b'f' | b'C' | b'I' | b'o' | b'W' | b'l' | b'j'
                )
            {
                index += 1;
                continue;
            }
            index += 1;
            continue;
        }
        if is_make_variable_assignment(token) {
            index += 1;
            continue;
        }
        targets.push(token);
        index += 1;
    }
    if !targets.is_empty()
        && targets
            .iter()
            .all(|target| *target == "test" || *target == "check")
    {
        eligible("test", "full", "eligible_test", None)
    } else {
        rejected("unsupported_invocation", true)
    }
}

fn make_has_dry_run_flag(args: &[String]) -> bool {
    for token in args {
        if token == "--" {
            break;
        }
        if matches!(
            token.as_str(),
            "-n" | "--dry-run" | "--just-print" | "--recon" | "-q" | "--question"
        ) || (token.starts_with('-')
            && token.len() > 1
            && token[1..].chars().all(|ch| ch == 'n' || ch == 'q'))
        {
            return true;
        }
    }
    false
}

fn is_make_variable_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn classify_check_local(args: &[String]) -> CheckClassification {
    if has_help_or_version(args) {
        return rejected("help_or_version", false);
    }
    eligible("test", "full", "eligible_test", None)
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

    let unwrapped = policy::unwrap_command_tokens(&tokens);
    let unwrapped_head = unwrapped.first().map(|token| policy::command_base(token));
    let head = unwrapped_head.unwrap_or(base);
    let mut env_split = false;
    if let Some(payload) = policy::env_split_string_command(unwrapped) {
        env_split = true;
        if let Some(denied) = policy::hard_shell_denial_rule(&payload, workspace, host) {
            return Some(denied);
        }
    }
    if unwrapped_head.is_some_and(is_shell_base) {
        if let Some(script) = shell_c_payload(unwrapped) {
            if let Some(denied) = policy::hard_shell_denial_rule(script, workspace, host) {
                return Some(denied);
            }
        }
    }
    if policy::is_search_command(head) {
        if blocked_tokens_rule(head, &unwrapped[1..], host) {
            return Some(policy::blocked_command_denial());
        }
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
    for token in args.iter().skip(relative + 1) {
        if token == "--" {
            break;
        }
        if token == "--force"
            || token == "--force-with-lease"
            || token.starts_with("--force-with-lease=")
            || token == "-f"
            || (token.starts_with('-') && !token.starts_with("--") && token.contains('f'))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HostPolicy;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn check_denial_unwraps_wrappers_before_shell_and_env_split() {
        let host = HostPolicy::default();
        for (program, argv, expected_rule) in [
            (
                "command",
                vec!["bash", "-c", "systemctl reboot"],
                "blocked-command",
            ),
            ("nohup", vec!["sh", "-c", "rm -rf /"], "forced-removal"),
            (
                "command",
                vec!["env", "-S", "systemctl reboot"],
                "blocked-command",
            ),
            ("env", vec!["-S", "git push --force"], "history-rewrite"),
        ] {
            let denied = check_denial_rule(
                program,
                &args(&argv),
                "/work/repo",
                Some("/work/repo"),
                &host,
            )
            .unwrap_or_else(|| panic!("expected denial for {program} {argv:?}"));
            assert_eq!(denied.rule, expected_rule, "{program} {argv:?}");
        }
        assert!(check_denial_rule(
            "command",
            &args(&["bash", "-c", "echo ok"]),
            "/work/repo",
            Some("/work/repo"),
            &host
        )
        .is_none());
    }

    #[test]
    fn blocked_commands_are_checked_before_search_early_return() {
        let host = HostPolicy {
            blocked_commands: vec![
                vec!["grep".to_string()],
                vec!["rg".to_string(), "--hidden".to_string()],
            ],
            ..HostPolicy::default()
        };
        for (program, argv) in [
            ("grep", vec!["foo", "src"]),
            ("nohup", vec!["grep", "foo", "src"]),
            ("rg", vec!["--hidden", "foo", "src"]),
        ] {
            let denied = check_denial_rule(
                program,
                &args(&argv),
                "/work/repo",
                Some("/work/repo"),
                &host,
            )
            .unwrap_or_else(|| panic!("expected blocked denial for {program} {argv:?}"));
            assert_eq!(denied.rule, "blocked-command", "{program} {argv:?}");
        }
    }

    #[test]
    fn force_push_stops_scanning_flags_at_double_dash() {
        let host = HostPolicy::default();
        let deny = |items: &[&str]| {
            check_denial_rule("git", &args(items), "/work/repo", Some("/work/repo"), &host)
                .map(|denied| denied.rule)
        };
        assert_eq!(
            deny(&["push", "--force", "origin", "main"]),
            Some("history-rewrite")
        );
        assert_eq!(
            deny(&["push", "origin", "main", "-f"]),
            Some("history-rewrite")
        );
        assert_eq!(deny(&["push", "origin", "--", "--force"]), None);
    }

    #[test]
    fn canonical_check_invocation_distinguishes_target_kinds() {
        let test_inv = canonical_check_invocation(
            "cargo",
            &args(&["test", "-p", "pkg", "--test", "smoke", "--", "--nocapture"]),
            "/repo/sub",
            "/repo",
        );
        assert_eq!(test_inv.runner.as_deref(), Some("cargo"));
        assert_eq!(test_inv.subcommand.as_deref(), Some("test"));
        assert_eq!(test_inv.package.as_deref(), Some("pkg"));
        assert_eq!(test_inv.target_kind.as_deref(), Some("test"));
        assert_eq!(test_inv.target.as_deref(), Some("smoke"));
        assert_eq!(test_inv.cwd_rel.as_deref(), Some("sub"));

        let bin_inv = canonical_check_invocation(
            "cargo",
            &args(&["test", "--bin", "smoke"]),
            "/repo",
            "/repo",
        );
        assert_eq!(bin_inv.target_kind.as_deref(), Some("bin"));
        assert_eq!(bin_inv.target.as_deref(), Some("smoke"));

        let lib_inv =
            canonical_check_invocation("cargo", &args(&["test", "--lib"]), "/repo", "/repo");
        assert_eq!(lib_inv.target_kind.as_deref(), Some("lib"));
        assert_eq!(lib_inv.target, None);

        let ex_inv = canonical_check_invocation(
            "cargo",
            &args(&[
                "test",
                "--example=demo",
                "--target",
                "x86_64-unknown-linux-gnu",
            ]),
            "/repo",
            "/repo",
        );
        assert_eq!(ex_inv.target_kind.as_deref(), Some("example"));
        assert_eq!(ex_inv.target.as_deref(), Some("demo"));
    }
}
