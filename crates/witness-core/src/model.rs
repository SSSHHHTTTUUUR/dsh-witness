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
    pub package: Option<String>,
    pub target: Option<String>,
    pub cwd_rel: Option<String>,
    #[serde(default)]
    pub required_args: Vec<String>,
}

impl CheckMatcher {
    fn matches(&self, run: &CheckInvocation) -> bool {
        [
            (&self.spec_id, &run.spec_id),
            (&self.package, &run.package),
            (&self.target, &run.target),
            (&self.cwd_rel, &run.cwd_rel),
        ]
        .iter()
        .all(|(want, got)| want.is_none() || want == got)
            && self.required_args.iter().all(|arg| run.args.contains(arg))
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
                        || [&m.spec_id, &m.package, &m.target, &m.cwd_rel]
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
            } => {
                if needle.trim().is_empty()
                    || source_goal_id.as_ref().is_some_and(|id| {
                        !obligations.iter().any(|p| {
                            p.id == *id
                                && matches!(p.kind, CheckPass { .. } | CheckExpectFail { .. })
                        })
                    })
                {
                    return Err("invalid log fact or source goal");
                }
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
