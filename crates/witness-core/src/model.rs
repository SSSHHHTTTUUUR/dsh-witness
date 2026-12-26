//! Data model and wire parsing helpers for the acceptance kernel.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Strongly typed obligation identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GoalId(pub String);

impl GoalId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for GoalId {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for GoalId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl AsRef<str> for GoalId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GoalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskMode {
    Fix,
    DiagnoseReadOnly,
    Research,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub version: u32,
    pub contract_id: String,
    pub revision: u64,
    pub hash: String,
    pub task_id: String,
    pub session_id: String,
    pub task_mode: TaskMode,
    pub obligations: Vec<Obligation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationOrigin {
    User,
    ProjectPolicy,
    Orchestrator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Baseline,
    PreEdit,
    PostEdit,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationScope {
    Full,
    Filtered,
    Lint,
    Build,
    Format,
    Diff,
    Compile,
    Typecheck,
    CompileOnly,
    NonProof,
    Unknown,
}

impl VerificationScope {
    pub fn parse_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Self::Full,
            "filtered" => Self::Filtered,
            "lint" => Self::Lint,
            "build" => Self::Build,
            "compile_only" => Self::CompileOnly,
            "format" => Self::Format,
            "diff" => Self::Diff,
            "compile" => Self::Compile,
            "typecheck" => Self::Typecheck,
            "non_proof" => Self::NonProof,
            _ => Self::Unknown,
        }
    }

    pub fn is_proof_scope(self) -> bool {
        !matches!(self, Self::NonProof | Self::Unknown)
    }

    pub fn satisfies(self, required: RequiredScope) -> bool {
        if !self.is_proof_scope() {
            return false;
        }
        match required {
            RequiredScope::Full => self == Self::Full,
            RequiredScope::Filtered => matches!(self, Self::Filtered | Self::Full),
            RequiredScope::Lint => self == Self::Lint,
            RequiredScope::Build => self == Self::Build,
            RequiredScope::Compile => matches!(self, Self::Compile | Self::CompileOnly),
            RequiredScope::Format => self == Self::Format,
            RequiredScope::Diff => self == Self::Diff,
            RequiredScope::Typecheck => self == Self::Typecheck,
            RequiredScope::Any => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredScope {
    Full,
    Filtered,
    Lint,
    Build,
    Format,
    Diff,
    Compile,
    Typecheck,
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObligationKind {
    CheckPass {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matcher: Option<CheckMatcher>,
        verifier_kind: String,
        required_scope: RequiredScope,
        #[serde(default)]
        require_non_zero_tests: bool,
    },
    CheckExpectFail {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matcher: Option<CheckMatcher>,
        verifier_kind: String,
        #[serde(default)]
        expected_exit_codes: Option<Vec<i32>>,
    },
    WorkspaceNoMutation,
    WorkspaceDiffScope {
        #[serde(default)]
        allowed_paths: Vec<String>,
        #[serde(default)]
        forbidden_diff_patterns: Vec<String>,
    },
    LogFact {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_goal_id: Option<GoalId>,
        needle: String,
        #[serde(default)]
        require_in_report: bool,
    },
    SemanticReview {
        claim: String,
    },
    ReportConsistency {
        #[serde(default)]
        required_facts: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub id: GoalId,
    pub origin: ObligationOrigin,
    pub blocking: bool,
    pub phase: Phase,
    pub kind: ObligationKind,
}

impl Obligation {
    pub fn report_consistency(
        id: impl Into<GoalId>,
        origin: ObligationOrigin,
        required_facts: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            origin,
            blocking: false,
            phase: Phase::Any,
            kind: ObligationKind::ReportConsistency { required_facts },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Fresh,
    Stale,
    Unknown,
}

impl Freshness {
    pub fn parse_wire(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fresh" => Self::Fresh,
            "stale" => Self::Stale,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidencePhase {
    PreEdit,
    Current,
}

impl EvidencePhase {
    pub fn parse_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pre_edit" => Some(Self::PreEdit),
            "current" => Some(Self::Current),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRecord {
    pub evidence_id: String,
    pub check_id: String,
    pub task_id: String,
    pub session_id: String,
    pub verifier_kind: String,
    pub verification_scope: VerificationScope,
    pub proof_eligible: bool,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<String>,
    pub freshness: Freshness,
    #[serde(default)]
    pub test_outcome: TestOutcome,
    #[serde(default)]
    pub invocation: CheckInvocation,
    pub phase: EvidencePhase,
    #[serde(default)]
    pub start_revision: Option<u64>,
    #[serde(default)]
    pub end_revision: Option<u64>,
    #[serde(default)]
    pub workspace_revision: Option<u64>,
    #[serde(default)]
    pub output_tail: String,
    #[serde(default)]
    pub cleanup_incomplete: bool,
    #[serde(default)]
    pub start_seq: Option<u64>,
    #[serde(default)]
    pub check_seq: Option<u64>,
    #[serde(default)]
    pub authorization: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogReadRecord {
    pub evidence_id: String,
    pub check_id: String,
    pub task_id: String,
    pub session_id: String,
    pub excerpt: String,
    #[serde(default)]
    pub revision: Option<u64>,
    pub freshness: Freshness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditSummaryRecord {
    pub evidence_id: String,
    pub task_id: String,
    pub session_id: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnstructuredRecord {
    pub evidence_id: String,
    pub tool: String,
    pub task_id: String,
    pub session_id: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub revision: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionStatus {
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assumption {
    pub id: String,
    pub claim: String,
    #[serde(default)]
    pub affects_obligations: Vec<GoalId>,
    pub status: AssumptionStatus,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceStore {
    #[serde(default)]
    pub checks: Vec<CheckRecord>,
    #[serde(default)]
    pub log_reads: Vec<LogReadRecord>,
    #[serde(default)]
    pub edit_summaries: Vec<EditSummaryRecord>,
    #[serde(default)]
    pub unstructured: Vec<UnstructuredRecord>,
    #[serde(default)]
    pub report_text: Option<String>,
    #[serde(default)]
    pub assumptions: Vec<Assumption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDiffExcerpt {
    pub path: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSnapshot {
    #[serde(default)]
    pub changed_files_complete: bool,
    #[serde(default)]
    pub diff_scan_complete: bool,
    pub current_revision: u64,
    #[serde(default)]
    pub first_mutation_revision: Option<u64>,
    pub has_git: bool,
    #[serde(default)]
    pub baseline_digest: Option<String>,
    #[serde(default)]
    pub current_digest: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub diff_excerpts: Vec<FileDiffExcerpt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewerKind {
    Jev,
    IndependentSubagent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Pass,
    Fail,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecord {
    pub obligation_id: GoalId,
    pub task_id: String,
    pub session_id: String,
    pub contract_revision: u64,
    pub claim_digest: String,
    pub reviewer_kind: ReviewerKind,
    pub evaluated_revision: u64,
    pub verdict: ReviewVerdict,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub blockers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceStatus {
    Accepted,
    Incomplete,
    Rejected,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    Accepted,
    Incomplete,
    Rejected,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Consistent,
    Incomplete,
    Inconsistent,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SatisfiedGoal {
    pub obligation_id: GoalId,
    pub evidence_ids: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedReason {
    MissingEvidence,
    StaleEvidence,
    CheckFailed,
    ZeroTests,
    UnknownOutcome,
    PolicyViolation,
    ReviewPending,
    ReviewFailed,
    ReviewStale,
    BlockedByAssumption,
    ForeignEvidenceIgnored,
    ReportMismatch,
}

impl UnresolvedReason {
    pub(crate) fn is_hard_rejection(self) -> bool {
        matches!(
            self,
            Self::CheckFailed | Self::PolicyViolation | Self::ReviewFailed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnresolvedGoal {
    pub obligation_id: GoalId,
    pub blocking: bool,
    pub reason: UnresolvedReason,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    ReviewPassOverFailedCheck,
    ReviewPassOverStaleCheck,
    MutationDuringReadOnlyTask,
    CheckFailedAfterPass,
    ConflictingCheckReplay,
    ConflictingReviews,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    pub kind: ConflictKind,
    pub obligation_id: GoalId,
    pub blocking: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceVerdict {
    pub status: AcceptanceStatus,
    pub proof_status: ProofStatus,
    pub report_status: ReportStatus,
    pub satisfied: Vec<SatisfiedGoal>,
    pub unresolved: Vec<UnresolvedGoal>,
    pub contradictions: Vec<Conflict>,
    pub assumptions: Vec<Assumption>,
}

pub(crate) fn norm_token(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub(crate) fn scope_ids_match(contract: &Contract, task_id: &str, session_id: &str) -> bool {
    !contract.task_id.trim().is_empty()
        && !contract.session_id.trim().is_empty()
        && !task_id.trim().is_empty()
        && !session_id.trim().is_empty()
        && task_id == contract.task_id
        && session_id == contract.session_id
}

pub(crate) fn merge_freshness(a: Freshness, b: Freshness) -> Freshness {
    use Freshness::{Fresh, Stale, Unknown};
    match (a, b) {
        (Stale, _) | (_, Stale) => Stale,
        (Unknown, _) | (_, Unknown) => Unknown,
        (Fresh, Fresh) => Fresh,
    }
}

pub(crate) fn merge_phase(a: EvidencePhase, b: EvidencePhase) -> EvidencePhase {
    if a == EvidencePhase::PreEdit || b == EvidencePhase::PreEdit {
        EvidencePhase::PreEdit
    } else {
        EvidencePhase::Current
    }
}

/// Deterministic 128-bit FNV-1a hex digest (no external crate, stable across versions).
pub fn fnv1a128_hex(input: &[u8]) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in input {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 ^= u64::from(b.wrapping_add(0x9e));
        h2 = h2.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a128:{h1:016x}{h2:016x}")
}

/// Stable identity of the reviewed claim or deterministic check specification.
pub fn claim_digest(kind: &ObligationKind) -> String {
    match kind {
        ObligationKind::SemanticReview { claim } => fnv1a128_hex(claim.trim().as_bytes()),
        _ => fnv1a128_hex(&serde_json::to_vec(kind).expect("serializable obligation kind")),
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutcome {
    NonZero,
    Zero,
    #[default]
    Unknown,
    NotApplicable,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckInvocation {
    pub spec_id: Option<String>,
    #[serde(default)]
    pub runner: Option<String>,
    #[serde(default)]
    pub subcommand: Option<String>,
    #[serde(default)]
    pub target_kind: Option<String>,
    pub package: Option<String>,
    pub target: Option<String>,
    pub cwd_rel: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckMatcher {
    pub spec_id: Option<String>,
    #[serde(default)]
    pub runner: Option<String>,
    #[serde(default)]
    pub subcommand: Option<String>,
    #[serde(default)]
    pub target_kind: Option<String>,
    pub package: Option<String>,
    pub target: Option<String>,
    pub cwd_rel: Option<String>,
    #[serde(default)]
    pub required_args: Vec<String>,
}

fn is_benign_display_flag(token: &str) -> bool {
    matches!(
        token,
        "--nocapture"
            | "--color"
            | "-v"
            | "--verbose"
            | "-q"
            | "--quiet"
            | "--show-output"
            | "--format"
            | "--no-fail-fast"
            | "--test-threads"
            | "--report-time"
    ) || token.starts_with("--color=")
        || token.starts_with("--format=")
        || token.starts_with("--test-threads=")
        || token.starts_with("--report-time=")
}

fn required_args_allow(required_args: &[String], token: &str) -> bool {
    required_args.iter().any(|req| req == token)
}

fn skip_python_prefix(args: &[String]) -> usize {
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--" {
            return i;
        }
        if token == "-m" {
            return (i + 2).min(args.len());
        }
        if matches!(token, "-W" | "-X" | "-Q") {
            i = (i + 2).min(args.len());
            continue;
        }
        if token.starts_with('-') && token != "-" {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_cargo_prefix(args: &[String]) -> (usize, bool) {
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--" {
            return (i, false);
        }
        if token.starts_with('+') {
            i += 1;
        } else if matches!(
            token,
            "--color" | "--config" | "-C" | "--explain" | "-Z" | "--manifest-path"
        ) {
            i = (i + 2).min(args.len());
        } else if token.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let Some(sub) = args.get(i).map(String::as_str) else {
        return (i, false);
    };
    if sub == "test" {
        (i + 1, true)
    } else if sub == "nextest" && args.get(i + 1).map(String::as_str) == Some("run") {
        (i + 2, true)
    } else {
        (i + 1, false)
    }
}

fn has_pytest_bundled_narrow_flag(token: &str) -> Option<bool> {
    if !token.starts_with('-') || token.starts_with("--") || token.len() <= 1 {
        return None;
    }
    let chars: Vec<char> = token[1..].chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        match ch {
            'k' | 'm' | 'x' => return Some(true),
            'c' | 'n' | 'o' | 'r' | 'W' => {
                // Option takes a value: if at end of bundle, next token is its value.
                return Some(false);
            }
            _ => {
                let _ = idx;
            }
        }
    }
    Some(false)
}

fn pytest_short_takes_next(token: &str) -> bool {
    if !token.starts_with('-') || token.starts_with("--") || token.len() <= 1 {
        return false;
    }
    let chars: Vec<char> = token[1..].chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, 'c' | 'n' | 'o' | 'r' | 'W' | 'k' | 'm') {
            return idx + 1 == chars.len();
        }
    }
    false
}

fn has_unrequested_narrowing_arg(matcher: &CheckMatcher, run: &CheckInvocation) -> bool {
    let mut after_sep = false;
    let is_node = run.runner.as_deref() == Some("node");
    let is_cargo = matches!(run.runner.as_deref(), Some("cargo") | None);
    let is_python_pytest =
        run.runner.as_deref() == Some("python") && run.subcommand.as_deref() == Some("pytest");
    let is_pytest = run.runner.as_deref() == Some("pytest") || is_python_pytest;
    let is_go = run.runner.as_deref() == Some("go");

    let (start_idx, cargo_is_test) = if is_python_pytest {
        (skip_python_prefix(&run.args), false)
    } else if is_cargo {
        skip_cargo_prefix(&run.args)
    } else {
        (0, false)
    };
    let mut i = start_idx;
    while i < run.args.len() {
        let token = run.args[i].as_str();
        if !after_sep && token == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if is_benign_display_flag(token) {
            if matches!(
                token,
                "--color" | "--format" | "--test-threads" | "--report-time"
            ) {
                i += 1;
            }
            i += 1;
            continue;
        }
        let flag_name = token.split_once('=').map_or(token, |(name, _)| name);
        let requested = required_args_allow(&matcher.required_args, token);

        let universal_narrow = matches!(
            flag_name,
            "--skip"
                | "--exact"
                | "--ignored"
                | "--include-ignored"
                | "--test-name-pattern"
                | "--test-skip-pattern"
                | "--test-only"
                | "--test-shard"
                | "--filter-expr"
                | "--exclude"
                | "--partition"
                | "--run-ignored"
        );
        if universal_narrow && !requested {
            return true;
        }

        if is_pytest {
            if matches!(
                flag_name,
                "--lf"
                    | "--last-failed"
                    | "--ff"
                    | "--failed-first"
                    | "--sw"
                    | "--stepwise"
                    | "--exitfirst"
                    | "--maxfail"
                    | "--deselect"
                    | "--ignore"
                    | "--ignore-glob"
            ) && !requested
            {
                return true;
            }
            if has_pytest_bundled_narrow_flag(token) == Some(true) && !requested {
                return true;
            }
            if matches!(
                flag_name,
                "-o" | "--override-ini"
                    | "--rootdir"
                    | "--confcutdir"
                    | "--tb"
                    | "--capture"
                    | "--color"
                    | "-r"
                    | "--durations"
                    | "--basetemp"
                    | "--junitxml"
                    | "--cache-dir"
                    | "-c"
                    | "-n"
                    | "--dist"
                    | "-W"
                    | "--asyncio-mode"
            ) || pytest_short_takes_next(token)
            {
                if !token.contains('=') {
                    i += 1;
                }
                i += 1;
                continue;
            }
        }

        if !is_pytest
            && (token == "-k" || (!is_cargo && token.starts_with("-k") && !token.starts_with("--")))
            && !requested
        {
            return true;
        }
        if is_cargo
            && (token == "-E" || (token.starts_with("-E") && !token.starts_with("--")))
            && !requested
        {
            return true;
        }
        if is_go
            && matches!(
                flag_name,
                "-run"
                    | "--run"
                    | "-bench"
                    | "--bench"
                    | "-skip"
                    | "--skip"
                    | "-short"
                    | "--short"
                    | "-test.run"
                    | "-test.skip"
                    | "-test.bench"
                    | "-test.short"
                    | "-failfast"
            )
            && !requested
        {
            return true;
        }

        if matches!(
            flag_name,
            "--lib"
                | "--doc"
                | "--bins"
                | "--tests"
                | "--examples"
                | "--benches"
                | "--bin"
                | "--example"
                | "--bench"
        ) {
            let kind = flag_name.trim_start_matches("--");
            let allowed_by_kind = !after_sep && matcher.target_kind.as_deref() == Some(kind);
            if !requested && !allowed_by_kind {
                return true;
            }
            if matches!(flag_name, "--bin" | "--example" | "--bench") && !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        if flag_name == "--test" {
            let node_mode = !after_sep && is_node;
            let allowed_by_kind = !after_sep && matcher.target_kind.as_deref() == Some("test");
            if !node_mode && !requested && !allowed_by_kind {
                return true;
            }
            if !node_mode && !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        if !after_sep
            && (flag_name == "--package"
                || token == "-p"
                || (token.starts_with("-p") && !token.starts_with("--")))
        {
            if !requested && matcher.package.is_none() {
                return true;
            }
            if (flag_name == "--package" || token == "-p") && !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        if is_cargo
            && !after_sep
            && matches!(
                flag_name,
                "--features"
                    | "-F"
                    | "--target"
                    | "--target-dir"
                    | "--manifest-path"
                    | "--config"
                    | "--config-path"
                    | "--message-format"
                    | "--profile"
                    | "--jobs"
                    | "-j"
                    | "-Z"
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
            )
        {
            if !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        if is_cargo && after_sep && matches!(flag_name, "--logfile" | "--skip") {
            if !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        if is_node
            && !after_sep
            && matches!(
                flag_name,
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
                    | "--test-timeout"
                    | "--test-concurrency"
            )
        {
            if !token.contains('=') {
                i += 1;
            }
            i += 1;
            continue;
        }

        // Reject unrequested positional test filters for test runners.
        if !token.starts_with('-') && (cargo_is_test || is_pytest || is_node) && !requested {
            return true;
        }

        i += 1;
    }
    false
}

impl CheckMatcher {
    fn matches(&self, run: &CheckInvocation) -> bool {
        [
            (&self.spec_id, &run.spec_id),
            (&self.runner, &run.runner),
            (&self.subcommand, &run.subcommand),
            (&self.target_kind, &run.target_kind),
            (&self.package, &run.package),
            (&self.target, &run.target),
            (&self.cwd_rel, &run.cwd_rel),
        ]
        .iter()
        .all(|(want, got)| want.is_none() || want == got)
            && self.required_args.iter().all(|arg| run.args.contains(arg))
            && !has_unrequested_narrowing_arg(self, run)
    }
}

impl Obligation {
    pub(crate) fn matches_check(&self, check: &CheckRecord) -> bool {
        match &self.kind {
            ObligationKind::CheckPass { matcher, .. }
            | ObligationKind::CheckExpectFail { matcher, .. } => matcher
                .as_ref()
                .is_none_or(|m| m.matches(&check.invocation)),
            _ => false,
        }
    }
}

/// Shared admission rules for HTTP contracts and direct kernel callers.
pub fn validate_contract(
    obligations: &[Obligation],
    assumptions: &[Assumption],
) -> Result<(), &'static str> {
    use ObligationKind::*;
    let mut ids = std::collections::BTreeSet::new();
    if !obligations
        .iter()
        .any(|o| o.blocking && !matches!(o.kind, ReportConsistency { .. }))
    {
        return Err("missing blocking engineering obligation");
    }
    for o in obligations {
        if o.id.as_str().trim().is_empty() || !ids.insert(&o.id) {
            return Err("empty or duplicate obligation id");
        }
        match &o.kind {
            CheckPass {
                verifier_kind,
                matcher,
                ..
            }
            | CheckExpectFail {
                verifier_kind,
                matcher,
                ..
            } => {
                if verifier_kind.trim().is_empty() || norm_token(verifier_kind) == "unknown" {
                    return Err("invalid verifier kind");
                }
                if let Some(m) = matcher {
                    if m == &CheckMatcher::default()
                        || [
                            &m.spec_id,
                            &m.runner,
                            &m.subcommand,
                            &m.target_kind,
                            &m.package,
                            &m.target,
                            &m.cwd_rel,
                        ]
                        .into_iter()
                        .flatten()
                        .chain(&m.required_args)
                        .any(|s| s.trim().is_empty())
                    {
                        return Err("empty check matcher");
                    }
                }
            }
            LogFact {
                needle,
                source_goal_id,
                ..
            } if needle.trim().is_empty()
                || source_goal_id.as_ref().is_some_and(|id| {
                    !obligations.iter().any(|p| {
                        p.id == *id && matches!(p.kind, CheckPass { .. } | CheckExpectFail { .. })
                    })
                }) =>
            {
                return Err("invalid log fact or source goal");
            }
            SemanticReview { claim } if claim.trim().is_empty() => {
                return Err("empty review claim")
            }
            _ => {}
        }
    }
    if assumptions
        .iter()
        .flat_map(|a| &a.affects_obligations)
        .any(|id| !ids.contains(id))
    {
        return Err("dangling assumption reference");
    }
    Ok(())
}
