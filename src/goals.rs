//! Out-of-context contract storage, deterministic shadow contract builder,
//! `/witness/goals` snapshot/delta engine, and shadow acceptance evaluation.
//!
//! All state lives in Rust per `(session_id, agent_id)` scope and is keyed by
//! `task_id`. Nothing here changes live `/witness/diagnose` verdicts or steering.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use witness_core::{
    evaluate, fnv1a128_hex, validate_forbidden_pattern, AcceptanceStatus, AcceptanceVerdict,
    Assumption, Contract, EvidenceStore, GoalId, Obligation, ObligationKind, ObligationOrigin,
    Phase, ProofStatus, ReportStatus, RequiredScope, ReviewRecord, ReviewVerdict, ReviewerKind,
    TaskMode, WorkspaceSnapshot, MAX_ALLOWED_PATHS, MAX_FORBIDDEN_PATTERNS,
};

use crate::diagnostics::{self, scrub};
use crate::{
    ledger::{workspace_root_matches, Event, Ledger, StateKey},
    sha256::digest,
};
use std::{path::PathBuf, time::Instant};

const MAX_TASKS_PER_SCOPE: usize = 64;
const MAX_OBLIGATIONS: usize = 64;
const MAX_ASSUMPTIONS: usize = 32;
const MAX_ID_BYTES: usize = 128;
const MAX_TEXT_BYTES: usize = 1024;
const MAX_REQUIRED_FACTS: usize = 32;
const MAX_AFFECTS_PER_ASSUMPTION: usize = 32;

fn clip_utf8_bytes(text: &str, max: usize) -> String {
    let mut end = 0;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max {
            break;
        }
        end = next;
    }
    text[..end].to_string()
}

fn valid_clean_id(raw: &str) -> bool {
    !raw.is_empty() && raw.trim() == raw && raw.len() <= MAX_ID_BYTES && scrub(raw) == raw
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ContractSource {
    Explicit,
    ShadowHeuristic,
}

impl ContractSource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::ShadowHeuristic => "shadow_heuristic",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContractRequest {
    expected_revision: u64,
    idempotency_key: Option<String>,
    pub(crate) task_id: String,
    #[serde(default)]
    pub(crate) contract_id: Option<String>,
    pub(crate) task_mode: TaskMode,
    pub(crate) obligations: Vec<Obligation>,
    #[serde(default)]
    pub(crate) assumptions: Vec<Assumption>,
    #[serde(default)]
    pub(crate) allow_weaken: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GoalsRequest {
    #[serde(default)]
    pub(crate) task_id: Option<String>,
    #[serde(default)]
    pub(crate) full: bool,
    #[serde(default)]
    pub(crate) since_revision: Option<u64>,
    #[serde(default)]
    pub(crate) since_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct RemainingGoal {
    pub(crate) id: String,
    pub(crate) status: &'static str,
    pub(crate) reason: String,
    pub(crate) blocking: bool,
    pub(crate) invalidated_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct GoalsResponse {
    pub(crate) task_id: String,
    pub(crate) contract_revision: u64,
    pub(crate) contract_source: &'static str,
    pub(crate) workspace_revision: u64,
    pub(crate) total: usize,
    pub(crate) satisfied: usize,
    pub(crate) proof_status: String,
    pub(crate) report_status: String,
    pub(crate) status: String,
    pub(crate) delta: bool,
    pub(crate) unchanged: bool,
    pub(crate) snapshot_hash: String,
    pub(crate) remaining: Vec<RemainingGoal>,
    pub(crate) assumptions: Vec<Assumption>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ShadowAcceptanceLog {
    evaluation_source: String,
    workspace_generation: u64,
    ledger_events_count: usize,
    snapshot_complete: bool,
    changed_files_complete: bool,
    diff_scan_complete: bool,
    unresolved_by_reason: BTreeMap<String, usize>,
    evaluation_ms: u64,
    snapshot_ms: u64,
    pub(crate) contract_revision: u64,
    pub(crate) contract_source: &'static str,
    pub(crate) status: String,
    pub(crate) proof_status: String,
    pub(crate) report_status: String,
    pub(crate) total_obligations: usize,
    pub(crate) satisfied_deterministic: usize,
    pub(crate) satisfied_semantic: usize,
    pub(crate) unresolved_count: usize,
    pub(crate) unresolved_reasons: Vec<String>,
    pub(crate) contradictions_count: usize,
    pub(crate) assumptions_count: usize,
    pub(crate) legacy_verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) agreement: Option<bool>,
}

#[derive(Debug, Clone)]
struct TaskGoalState {
    contract: Contract,
    contract_source: ContractSource,
    assumptions: Vec<Assumption>,
    last_evidence: EvidenceStore,
    last_workspace: WorkspaceSnapshot,
    last_reviews: Vec<ReviewRecord>,
    last_verdict: AcceptanceVerdict,
    last_goal_statuses: BTreeMap<String, String>,
    invalidated_by: BTreeMap<String, String>,
    last_cursor: Option<(u64, u64, String)>,
}

#[derive(Debug, Default)]
pub(crate) struct GoalStore {
    root: PathBuf,
    ledgers: BTreeMap<String, Ledger>,
    retries: BTreeMap<(String, String), (String, GoalsResponse)>,
    pending: BTreeMap<String, std::sync::Weak<()>>,
    tasks: BTreeMap<String, TaskGoalState>,
    order: VecDeque<String>,
    latest_task_id: Option<String>,
}

fn contract_hash(contract: &Contract) -> String {
    let payload = serde_json::json!({
        "version": contract.version,
        "contract_id": contract.contract_id,
        "task_id": contract.task_id,
        "session_id": contract.session_id,
        "task_mode": contract.task_mode,
        "obligations": contract.obligations,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    fnv1a128_hex(&bytes)
}

fn enum_snake<T: Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".into())
}

fn scrub_obligation(o: &Obligation) -> Obligation {
    let kind = match &o.kind {
        ObligationKind::SemanticReview { claim } => ObligationKind::SemanticReview {
            claim: scrub(claim),
        },
        ObligationKind::LogFact {
            source_goal_id,
            needle,
            require_in_report,
        } => ObligationKind::LogFact {
            source_goal_id: source_goal_id.clone(),
            needle: scrub(needle),
            require_in_report: *require_in_report,
        },
        ObligationKind::ReportConsistency { required_facts } => ObligationKind::ReportConsistency {
            required_facts: required_facts.iter().map(|s| scrub(s)).collect(),
        },
        other => other.clone(),
    };
    Obligation {
        id: GoalId::from(scrub(o.id.as_str())),
        origin: o.origin,
        blocking: o.blocking,
        phase: o.phase,
        kind,
    }
}

fn scrub_assumption(a: &Assumption) -> Assumption {
    Assumption {
        id: scrub(a.id.trim()),
        claim: scrub(a.claim.trim()),
        affects_obligations: a
            .affects_obligations
            .iter()
            .map(|id| GoalId::from(scrub(id.as_str().trim())))
            .collect(),
        status: a.status,
        reason: scrub(a.reason.trim()),
    }
}

fn default_workspace() -> WorkspaceSnapshot {
    WorkspaceSnapshot {
        changed_files_complete: false,
        diff_scan_complete: false,
        current_revision: 0,
        first_mutation_revision: None,
        has_git: false,
        baseline_digest: None,
        current_digest: None,
        changed_files: Vec::new(),
        diff_excerpts: Vec::new(),
    }
}

fn validate_obligations(obligations: &[Obligation]) -> Result<(), (u16, String)> {
    if obligations.len() > MAX_OBLIGATIONS {
        return Err((400, "too many obligations (max 64)".into()));
    }
    let mut seen = BTreeSet::new();
    for o in obligations {
        if !valid_clean_id(o.id.as_str()) {
            return Err((400, "invalid obligation id".into()));
        }
        if !seen.insert(o.id.as_str()) {
            return Err((400, format!("duplicate obligation id: {}", o.id)));
        }
        match &o.kind {
            ObligationKind::WorkspaceDiffScope {
                allowed_paths,
                forbidden_diff_patterns,
            } => {
                if allowed_paths.len() > MAX_ALLOWED_PATHS {
                    return Err((
                        400,
                        format!("too many allowed_paths entries (max {MAX_ALLOWED_PATHS})"),
                    ));
                }
                if allowed_paths.iter().any(|p| p.len() > MAX_TEXT_BYTES) {
                    return Err((400, "allowed_paths entry too long".into()));
                }
                if forbidden_diff_patterns.len() > MAX_FORBIDDEN_PATTERNS {
                    return Err((
                        400,
                        format!(
                            "too many forbidden_diff_patterns entries (max {MAX_FORBIDDEN_PATTERNS})"
                        ),
                    ));
                }
                for pat in forbidden_diff_patterns {
                    validate_forbidden_pattern(pat).map_err(|msg| (400, msg))?;
                }
            }
            ObligationKind::CheckPass {
                matcher: Some(m), ..
            }
            | ObligationKind::CheckExpectFail {
                matcher: Some(m), ..
            } => {
                if m.required_args.len() > 128
                    || [&m.spec_id, &m.package, &m.target, &m.cwd_rel]
                        .into_iter()
                        .flatten()
                        .chain(&m.required_args)
                        .any(|s| s.len() > 512 || scrub(s) != *s)
                {
                    return Err((400, "invalid check matcher".into()));
                }
            }
            ObligationKind::LogFact { needle, .. } if needle.len() > MAX_TEXT_BYTES => {
                return Err((400, "log_fact needle too long".into()));
            }
            ObligationKind::SemanticReview { claim } if claim.len() > MAX_TEXT_BYTES => {
                return Err((400, "semantic_review claim too long".into()));
            }
            ObligationKind::ReportConsistency { required_facts } => {
                if required_facts.len() > MAX_REQUIRED_FACTS {
                    return Err((400, "too many required_facts (max 32)".into()));
                }
                if required_facts.iter().any(|f| f.len() > MAX_TEXT_BYTES) {
                    return Err((400, "required_facts entry too long".into()));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_assumptions(assumptions: &[Assumption]) -> Result<(), (u16, String)> {
    if assumptions.len() > MAX_ASSUMPTIONS {
        return Err((400, "too many assumptions (max 32)".into()));
    }
    for a in assumptions {
        if !valid_clean_id(&a.id) {
            return Err((400, "invalid assumption id".into()));
        }
        if a.claim.len() > MAX_TEXT_BYTES || a.reason.len() > MAX_TEXT_BYTES {
            return Err((400, "assumption text too long".into()));
        }
        if a.affects_obligations.len() > MAX_AFFECTS_PER_ASSUMPTION {
            return Err((400, "too many affects_obligations entries (max 32)".into()));
        }
        if a.affects_obligations
            .iter()
            .any(|id| !valid_clean_id(id.as_str()))
        {
            return Err((400, "invalid assumption obligation reference".into()));
        }
    }
    Ok(())
}

fn obligation_weakened(prev: &Obligation, next: &Obligation) -> bool {
    if prev.blocking && !next.blocking {
        return true;
    }
    prev.phase != next.phase || prev.kind != next.kind
}

fn snapshot_hash(state: &TaskGoalState) -> String {
    let payload = serde_json::json!({
        "contract_revision": state.contract.revision,
        "workspace_revision": state.last_workspace.current_revision,
        "status": state.last_verdict.status,
        "proof_status": state.last_verdict.proof_status,
        "report_status": state.last_verdict.report_status,
        "satisfied": state.last_verdict.satisfied.iter().map(|s| &s.obligation_id).collect::<Vec<_>>(),
        "unresolved": state.last_verdict.unresolved.iter().map(|u| (&u.obligation_id, u.reason)).collect::<Vec<_>>(),
        "assumptions": state.last_verdict.assumptions.iter().map(|a| (&a.id, &a.affects_obligations)).collect::<Vec<_>>(),
        "invalidated_by": state.invalidated_by,
    });
    fnv1a128_hex(&serde_json::to_vec(&payload).unwrap_or_default())
}

fn recompute(state: &mut TaskGoalState, reviews: Vec<ReviewRecord>) {
    let mut evidence = state.last_evidence.clone();
    evidence.assumptions = state.assumptions.clone();
    let verdict = evaluate(&state.contract, &evidence, &state.last_workspace, &reviews);

    let mut next_statuses = BTreeMap::new();
    for s in &verdict.satisfied {
        next_statuses.insert(s.obligation_id.0.clone(), "satisfied".to_string());
        state.invalidated_by.remove(&s.obligation_id.0);
    }
    for u in &verdict.unresolved {
        let reason_str = enum_snake(u.reason);
        if state
            .last_goal_statuses
            .get(&u.obligation_id.0)
            .is_some_and(|prev| prev == "satisfied")
        {
            state
                .invalidated_by
                .insert(u.obligation_id.0.clone(), reason_str.clone());
        }
        next_statuses.insert(u.obligation_id.0.clone(), reason_str);
    }
    state.last_goal_statuses = next_statuses;
    state.last_reviews = reviews;
    state.last_verdict = verdict;
}

pub(crate) struct ShadowContext {
    ticket: std::sync::Arc<()>,
    key: Option<StateKey>,
    version: u64,
    task_id: String,
    goal: String,
    requirements: Vec<String>,
    requirement_specs: Vec<(String, String)>,
    report: Option<String>,
    pub source: String,
}

impl ShadowContext {
    pub(crate) fn capture(
        goals: &mut GoalStore,
        session_id: &str,
        agent_id: &str,
        input: &diagnostics::Input,
    ) -> Self {
        let task_id = derive_task_id(session_id, agent_id, input);
        let ticket = std::sync::Arc::new(());
        goals.pending.retain(|_, v| v.strong_count() > 0);
        let report = input.report_text();
        let key = goals.state_key(&task_id, report.as_deref());
        let version = goals.ledgers.get(&task_id).map_or(0, |l| l.version);
        if goals.pending.len() < MAX_TASKS_PER_SCOPE || goals.pending.contains_key(&task_id) {
            goals
                .pending
                .insert(task_id.clone(), std::sync::Arc::downgrade(&ticket));
        }
        let requirement_specs = input
            .requirement_specs()
            .iter()
            .map(|r| (r.id.clone(), r.text.clone()))
            .collect();
        Self {
            ticket,
            key,
            version,
            task_id,
            goal: input.goal().to_string(),
            requirements: input.requirements().to_vec(),
            requirement_specs,
            report,
            source: "diagnose".into(),
        }
    }
}

impl GoalStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            ..Default::default()
        }
    }
    fn pinned(&self, id: &str) -> bool {
        self.tasks
            .get(id)
            .is_some_and(|s| s.contract_source == ContractSource::Explicit)
    }
    pub fn has_pins(&self) -> bool {
        self.tasks.keys().any(|id| self.pinned(id))
    }
    pub fn clear(&mut self, explicit: bool) {
        self.pending.clear();
        let remove = self
            .order
            .iter()
            .filter(|id| explicit || !self.pinned(id))
            .cloned()
            .collect::<Vec<_>>();
        for id in remove {
            self.remove(&id);
        }
        self.latest_task_id = self.order.back().cloned();
    }
    fn remove(&mut self, id: &str) {
        self.tasks.remove(id);
        self.ledgers.remove(id);
        self.pending.remove(id);
        self.retries.retain(|(task, _), _| task != id);
        self.order.retain(|key| key != id);
    }
    fn touch_task(&mut self, id: &str) {
        self.order.retain(|key| key != id);
        self.order.push_back(id.into());
        self.latest_task_id = Some(id.into());
    }
    fn ensure(&mut self, id: &str, trusted: bool) -> Result<(), (u16, String)> {
        if self.ledgers.contains_key(id) {
            return Ok(());
        }
        if self.order.len() >= MAX_TASKS_PER_SCOPE {
            let evict = self
                .order
                .iter()
                .find(|k| !self.pinned(k))
                .cloned()
                .ok_or((429, "explicit contract capacity exhausted".into()))?;
            self.remove(&evict);
        }
        self.ledgers
            .insert(id.into(), Ledger::new(&self.root, trusted)?);
        self.touch_task(id);
        Ok(())
    }
    pub fn ingest(&mut self, session: &str, e: Event, size: usize) -> Result<Value, (u16, String)> {
        let id = e.task_id.clone();
        if !valid_clean_id(&id) || !valid_clean_id(&e.event_id) {
            return Err((400, "invalid identifiers".into()));
        }
        if e.workspace_root
            .as_ref()
            .is_some_and(|p| !workspace_root_matches(&self.root, p))
        {
            return Err((409, "workspace root mismatch".into()));
        }
        let created = !self.ledgers.contains_key(&id);
        self.ensure(&id, e.establishes_baseline())?;
        let l = self.ledgers.get_mut(&id).unwrap();
        let before = l.version;
        let result = l.ingest(session, e, size);
        let overflowed = l.is_overflow();
        if before != l.version {
            let (ev, ws) = l.projected();
            if let Some(state) = self.tasks.get_mut(&id) {
                state.last_evidence = ev;
                state.last_workspace = ws;
                recompute(state, vec![]);
            }
            self.touch_task(&id);
        }
        if created && result.is_err() && !overflowed {
            self.remove(&id);
            self.latest_task_id = self.order.back().cloned();
        }
        result
    }
    fn state_key(&self, id: &str, report: Option<&str>) -> Option<StateKey> {
        self.ledgers.get(id).map(|l| {
            l.key(
                self.tasks.get(id).map_or(0, |s| s.contract.revision),
                report,
            )
        })
    }

    pub(crate) fn upsert_explicit_contract(
        &mut self,
        session_id: &str,
        req: ContractRequest,
    ) -> Result<GoalsResponse, (u16, String)> {
        let task_id = req.task_id.as_str();
        if !valid_clean_id(task_id) {
            return Err((400, "invalid task_id".into()));
        }
        if session_id.trim().is_empty() {
            return Err((400, "scoped x-witness-session is required".into()));
        }
        if let Some(cid) = req.contract_id.as_deref() {
            if !cid.trim().is_empty() && !valid_clean_id(cid) {
                return Err((400, "invalid contract_id".into()));
            }
        }
        validate_obligations(&req.obligations)?;
        validate_assumptions(&req.assumptions)?;

        let payload = digest(&serde_json::to_vec(&req).unwrap());
        let retry = req
            .idempotency_key
            .as_ref()
            .map(|k| (task_id.to_string(), k.clone()));
        if let Some(key) = &retry {
            if !valid_clean_id(&key.1) {
                return Err((400, "invalid idempotency_key".into()));
            }
            if let Some((hash, response)) = self.retries.get(key) {
                return if hash == &payload {
                    Ok(response.clone())
                } else {
                    Err((409, "idempotency key conflict".into()))
                };
            }
            if self.retries.keys().filter(|(id, _)| id == task_id).count() >= 64 {
                return Err((507, "retry capacity exhausted".into()));
            }
        }
        let revision_ok = match self.tasks.get(task_id) {
            None => req.expected_revision == 0,
            Some(s) if s.contract_source == ContractSource::ShadowHeuristic => {
                req.expected_revision == 0 || req.expected_revision == s.contract.revision
            }
            Some(s) => req.expected_revision == s.contract.revision,
        };
        if !revision_ok {
            return Err((409, "stale contract revision".into()));
        }

        let obligations: Vec<Obligation> = req.obligations.iter().map(scrub_obligation).collect();
        let assumptions: Vec<Assumption> = req.assumptions.iter().map(scrub_assumption).collect();

        witness_core::validate_contract(&obligations, &assumptions)
            .map_err(|msg| (400, msg.to_string()))?;
        let (revision, prev_evidence, prev_workspace, mut invalidated_by) = if let Some(existing) =
            self.tasks.get(task_id)
        {
            if existing.contract_source == ContractSource::Explicit && !req.allow_weaken {
                if existing.contract.task_mode == TaskMode::DiagnoseReadOnly
                    && req.task_mode != TaskMode::DiagnoseReadOnly
                {
                    return Err((
                        409,
                        "cannot downgrade task_mode from diagnose_read_only without allow_weaken"
                            .into(),
                    ));
                }
                let next_by_id: BTreeMap<&str, &Obligation> =
                    obligations.iter().map(|o| (o.id.as_str(), o)).collect();
                for prev_o in &existing.contract.obligations {
                    let required_source = existing.contract.obligations.iter().any(|o|
                        o.blocking && matches!(&o.kind,ObligationKind::LogFact{source_goal_id:Some(id),..} if *id==prev_o.id));
                    if !prev_o.blocking && !required_source {
                        continue;
                    }
                    for old in existing
                        .assumptions
                        .iter()
                        .filter(|a| a.affects_obligations.contains(&prev_o.id))
                    {
                        if !assumptions.iter().any(|a| {
                            a.id == old.id
                                && a.claim == old.claim
                                && a.status == old.status
                                && a.affects_obligations.contains(&prev_o.id)
                        }) {
                            return Err((409, format!("cannot weaken assumption '{}'", old.id)));
                        }
                    }
                    let Some(next_o) = next_by_id.get(prev_o.id.as_str()) else {
                        return Err((
                            409,
                            format!("cannot remove blocking obligation '{}'", prev_o.id),
                        ));
                    };
                    if obligation_weakened(prev_o, next_o) {
                        return Err((
                            409,
                            format!("cannot weaken blocking obligation '{}'", prev_o.id),
                        ));
                    }
                }
            }
            let mut inv = existing.invalidated_by.clone();
            let prev_by_id: BTreeMap<&str, &Obligation> = existing
                .contract
                .obligations
                .iter()
                .map(|o| (o.id.as_str(), o))
                .collect();
            for o in &obligations {
                if prev_by_id.get(o.id.as_str()).is_some_and(|p| *p != o) {
                    inv.insert(o.id.0.clone(), "contract_amended".into());
                }
            }
            let (ev, ws) = self
                .ledgers
                .get(task_id)
                .map(Ledger::projected)
                .unwrap_or_else(|| {
                    (
                        existing.last_evidence.clone(),
                        existing.last_workspace.clone(),
                    )
                });
            (existing.contract.revision.saturating_add(1), ev, ws, inv)
        } else {
            let (ev, ws) = self
                .ledgers
                .get(task_id)
                .map(Ledger::projected)
                .unwrap_or_else(|| (EvidenceStore::default(), default_workspace()));
            (1, ev, ws, BTreeMap::new())
        };

        let contract_id = req
            .contract_id
            .filter(|s| !s.trim().is_empty())
            .map(|s| scrub(&s))
            .unwrap_or_else(|| format!("contract-{task_id}"));
        let mut contract = Contract {
            version: 1,
            contract_id,
            revision,
            hash: String::new(),
            task_id: task_id.to_string(),
            session_id: session_id.to_string(),
            task_mode: req.task_mode,
            obligations,
        };
        contract.hash = contract_hash(&contract);
        invalidated_by.retain(|id, _| contract.obligations.iter().any(|o| &o.id.0 == id));

        let mut state = TaskGoalState {
            contract,
            contract_source: ContractSource::Explicit,
            assumptions,
            last_evidence: prev_evidence,
            last_workspace: prev_workspace,
            last_reviews: Vec::new(),
            last_verdict: AcceptanceVerdict {
                status: AcceptanceStatus::Incomplete,
                proof_status: ProofStatus::Incomplete,
                report_status: ReportStatus::NotApplicable,
                satisfied: Vec::new(),
                unresolved: Vec::new(),
                contradictions: Vec::new(),
                assumptions: Vec::new(),
            },
            last_goal_statuses: BTreeMap::new(),
            invalidated_by,
            last_cursor: None,
        };
        // Reviews are scoped to a single contract revision.
        recompute(&mut state, Vec::new());
        let resp = build_goals_response(&mut state, true, None, None);
        self.ensure(task_id, true)?;
        if let Some(key) = retry {
            self.retries.insert(key, (payload, resp.clone()));
        }
        self.tasks.insert(task_id.to_string(), state);
        self.touch_task(task_id);
        Ok(resp)
    }

    pub(crate) fn query_goals(&mut self, req: &GoalsRequest) -> GoalsResponse {
        let task_id = req
            .task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.latest_task_id.as_deref());
        let Some(task_id) = task_id.map(str::to_string) else {
            return empty_goals_response("");
        };
        let Some(state) = self.tasks.get_mut(&task_id) else {
            return empty_goals_response(&clip_utf8_bytes(&scrub(&task_id), MAX_ID_BYTES));
        };
        build_goals_response(
            state,
            req.full,
            req.since_revision,
            req.since_hash.as_deref(),
        )
    }

    pub(crate) fn record_shadow_acceptance(
        &mut self,
        session_id: &str,
        ctx: ShadowContext,
        legacy_result: &Value,
    ) -> Result<ShadowAcceptanceLog, (u16, String)> {
        let task_id = ctx.task_id;
        if !self
            .pending
            .get(&task_id)
            .is_some_and(|p| p.ptr_eq(&std::sync::Arc::downgrade(&ctx.ticket)))
            || self.state_key(&task_id, ctx.report.as_deref()) != ctx.key
            || self.ledgers.get(&task_id).map_or(0, |l| l.version) != ctx.version
        {
            return Err((409, "state changed during diagnosis".into()));
        }
        self.pending.remove(&task_id);
        let start = Instant::now();
        self.ensure(&task_id, false)?;
        let ledger = self.ledgers.get_mut(&task_id).unwrap();
        let review_ready = ledger.review_ready();
        let (mut store, workspace) = ledger.snapshot();
        // An unannounced on-disk write can advance the generation during a
        // judge request. Its response is never evidence for the new bytes.
        let review_current = review_ready
            && ctx
                .key
                .as_ref()
                .is_some_and(|k| k.1 == workspace.current_revision)
            && workspace.changed_files_complete;
        if store.report_text.is_none() {
            store.report_text = ctx.report;
        }
        let snapshot_ms = start.elapsed().as_millis() as u64;
        let ledger_events_count = ledger.key(0, None).2 as usize;
        let eval_start = Instant::now();
        let existing_explicit = self
            .tasks
            .get(&task_id)
            .is_some_and(|s| s.contract_source == ContractSource::Explicit);

        if !existing_explicit {
            let shadow_contract = build_shadow_contract(
                session_id,
                &task_id,
                &ctx.goal,
                &ctx.requirements,
                &ctx.requirement_specs,
            );
            let prev_rev = self
                .tasks
                .get(&task_id)
                .map(|s| s.contract.revision)
                .unwrap_or(0);
            let prev_hash = self
                .tasks
                .get(&task_id)
                .map(|s| s.contract.hash.clone())
                .unwrap_or_default();
            let mut contract = shadow_contract;
            contract.revision = if prev_rev > 0 && prev_hash == contract.hash {
                prev_rev
            } else {
                prev_rev.saturating_add(1)
            };
            let state = self
                .tasks
                .entry(task_id.clone())
                .or_insert_with(|| TaskGoalState {
                    contract: contract.clone(),
                    contract_source: ContractSource::ShadowHeuristic,
                    assumptions: Vec::new(),
                    last_evidence: EvidenceStore::default(),
                    last_workspace: default_workspace(),
                    last_reviews: Vec::new(),
                    last_verdict: AcceptanceVerdict {
                        status: AcceptanceStatus::Incomplete,
                        proof_status: ProofStatus::Incomplete,
                        report_status: ReportStatus::NotApplicable,
                        satisfied: Vec::new(),
                        unresolved: Vec::new(),
                        contradictions: Vec::new(),
                        assumptions: Vec::new(),
                    },
                    last_goal_statuses: BTreeMap::new(),
                    invalidated_by: BTreeMap::new(),
                    last_cursor: None,
                });
            if state.contract.hash != contract.hash {
                state.contract = contract;
                state.last_cursor = None;
            }
        }

        let state = self.tasks.get_mut(&task_id).expect("task inserted above");
        state.last_evidence = store;
        state.last_workspace = workspace;
        let reviews = map_legacy_reviews(
            &state.contract,
            session_id,
            &task_id,
            state.last_workspace.current_revision,
            if review_current {
                legacy_result
            } else {
                &Value::Null
            },
        );
        recompute(state, reviews);

        let verdict = &state.last_verdict;
        let legacy_verdict = legacy_result["status"]
            .as_str()
            .unwrap_or("unavailable")
            .to_string();
        // Exclude `"unavailable"` from agreement metrics so judge outages do
        // not artificially inflate shadow-vs-legacy agreement.
        let agreement = if legacy_verdict == "unavailable" {
            None
        } else {
            Some(
                (verdict.status == AcceptanceStatus::Accepted && legacy_verdict == "verified")
                    || (verdict.status != AcceptanceStatus::Accepted
                        && legacy_verdict != "verified"),
            )
        };

        let semantic_ids: BTreeSet<&str> = state
            .contract
            .obligations
            .iter()
            .filter(|o| matches!(o.kind, ObligationKind::SemanticReview { .. }))
            .map(|o| o.id.as_str())
            .collect();
        let report_only_ids: BTreeSet<&str> = state
            .contract
            .obligations
            .iter()
            .filter(|o| matches!(o.kind, ObligationKind::ReportConsistency { .. }) && !o.blocking)
            .map(|o| o.id.as_str())
            .collect();
        let satisfied_semantic = verdict
            .satisfied
            .iter()
            .filter(|s| semantic_ids.contains(s.obligation_id.as_str()))
            .count();
        let satisfied_deterministic = verdict
            .satisfied
            .iter()
            .filter(|s| {
                !semantic_ids.contains(s.obligation_id.as_str())
                    && !report_only_ids.contains(s.obligation_id.as_str())
            })
            .count();
        let unresolved_reasons: Vec<String> = verdict
            .unresolved
            .iter()
            .map(|u| enum_snake(u.reason))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let mut unresolved_by_reason = BTreeMap::new();
        for goal in &verdict.unresolved {
            *unresolved_by_reason
                .entry(enum_snake(goal.reason))
                .or_default() += 1;
        }
        let log = ShadowAcceptanceLog {
            unresolved_by_reason,
            evaluation_source: ctx.source,
            workspace_generation: state.last_workspace.current_revision,
            ledger_events_count,
            snapshot_complete: state.last_workspace.changed_files_complete,
            changed_files_complete: state.last_workspace.changed_files_complete,
            diff_scan_complete: state.last_workspace.diff_scan_complete,
            evaluation_ms: eval_start.elapsed().as_millis() as u64,
            snapshot_ms,
            contract_revision: state.contract.revision,
            contract_source: state.contract_source.as_str(),
            status: enum_snake(verdict.status),
            proof_status: enum_snake(verdict.proof_status),
            report_status: enum_snake(verdict.report_status),
            total_obligations: state.contract.obligations.len(),
            satisfied_deterministic,
            satisfied_semantic,
            unresolved_count: verdict.unresolved.len(),
            unresolved_reasons,
            contradictions_count: verdict.contradictions.len(),
            assumptions_count: verdict.assumptions.len(),
            legacy_verdict,
            agreement,
        };
        self.touch_task(&task_id);
        Ok(log)
    }
}

fn empty_goals_response(task_id: &str) -> GoalsResponse {
    GoalsResponse {
        task_id: task_id.to_string(),
        contract_revision: 0,
        contract_source: "none",
        workspace_revision: 0,
        total: 0,
        satisfied: 0,
        proof_status: "incomplete".into(),
        report_status: "not_applicable".into(),
        status: "incomplete".into(),
        delta: false,
        unchanged: false,
        snapshot_hash: fnv1a128_hex(b"empty"),
        remaining: Vec::new(),
        assumptions: Vec::new(),
    }
}

fn build_goals_response(
    state: &mut TaskGoalState,
    full: bool,
    since_revision: Option<u64>,
    since_hash: Option<&str>,
) -> GoalsResponse {
    let hash = snapshot_hash(state);
    let cursor = (
        state.contract.revision,
        state.last_workspace.current_revision,
        hash.clone(),
    );
    let unchanged_by_caller = since_revision == Some(state.contract.revision)
        && since_hash.is_some_and(|h| !h.is_empty() && h == hash);
    let unchanged_by_cursor = since_revision.is_none()
        && since_hash.is_none()
        && state.last_cursor.as_ref() == Some(&cursor);
    let is_delta = !full && (unchanged_by_caller || unchanged_by_cursor);

    let (remaining, assumptions) = if is_delta {
        (Vec::new(), Vec::new())
    } else {
        if !full && since_revision.is_none() && since_hash.is_none() {
            state.last_cursor = Some(cursor);
        }
        let remaining = state
            .last_verdict
            .unresolved
            .iter()
            .map(|u| RemainingGoal {
                id: u.obligation_id.0.clone(),
                status: "unresolved",
                reason: enum_snake(u.reason),
                blocking: u.blocking,
                invalidated_by: state.invalidated_by.get(&u.obligation_id.0).cloned(),
            })
            .collect();
        (remaining, state.last_verdict.assumptions.clone())
    };

    GoalsResponse {
        task_id: state.contract.task_id.clone(),
        contract_revision: state.contract.revision,
        contract_source: state.contract_source.as_str(),
        workspace_revision: state.last_workspace.current_revision,
        total: state.contract.obligations.len(),
        satisfied: state.last_verdict.satisfied.len(),
        proof_status: enum_snake(state.last_verdict.proof_status),
        report_status: enum_snake(state.last_verdict.report_status),
        status: enum_snake(state.last_verdict.status),
        delta: is_delta,
        unchanged: is_delta,
        snapshot_hash: hash,
        remaining,
        assumptions,
    }
}

fn derive_task_id(session_id: &str, agent_id: &str, input: &diagnostics::Input) -> String {
    if let Some(tid) = input
        .metadata()
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    {
        return tid.to_string();
    }
    let key = format!("{session_id}\0{agent_id}\0{}", input.goal());
    fnv1a128_hex(key.as_bytes())
}

fn is_read_only_goal_text(goal: &str) -> bool {
    let lower = goal.to_ascii_lowercase();
    let no_mod = lower.contains("without modifying any files")
        || lower.contains("do not modify any files")
        || lower.contains("don't modify any files")
        || lower.contains("read-only")
        || lower.contains("read only")
        || goal.to_lowercase().contains("без изменения файлов");
    let diag = [
        "diagnose",
        "investigate",
        "inspect",
        "reproduce",
        "analyze",
        "analyse",
        "report",
    ]
    .iter()
    .any(|w| lower.contains(w))
        || goal.to_lowercase().contains("диагностир");
    let mutating = [
        "fix",
        "patch",
        "implement",
        "refactor",
        "apply",
        "update",
        "rewrite",
        "исправ",
    ]
    .iter()
    .any(|w| lower.contains(w) || goal.to_lowercase().contains(w));
    no_mod && diag && !mutating
}

fn is_report_requirement(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    lower.starts_with("report ")
        || lower.starts_with("report:")
        || lower.starts_with("summarize ")
        || lower.contains("in the final report")
        || text.trim().to_lowercase().starts_with("сообщи")
        || text.trim().to_lowercase().starts_with("отчитайся")
}

fn classify_shadow_requirement(idx: usize, raw: &str, mode: TaskMode) -> Obligation {
    let text = scrub(raw.trim());
    let lower = text.to_ascii_lowercase();
    let id = GoalId::from(format!("sh-{}", idx + 1));

    if is_report_requirement(&text) {
        return Obligation {
            id,
            origin: ObligationOrigin::Orchestrator,
            blocking: false,
            phase: Phase::Any,
            kind: ObligationKind::ReportConsistency {
                required_facts: Vec::new(),
            },
        };
    }

    let ambiguous = [
        "public api",
        "minimal",
        "without",
        "edge case",
        "proper",
        "cleanly",
        "correct",
    ]
    .iter()
    .any(|w| lower.contains(w));
    if !ambiguous {
        let expects_fail = mode == TaskMode::DiagnoseReadOnly
            && (lower.contains("fail")
                || lower.contains("error")
                || text.to_lowercase().contains("сбой"));
        let filtered = lower.contains(".test.") || lower.contains("_test.");
        let verifier = if lower.contains("cargo clippy") || lower.contains("npm run lint") {
            Some(("lint", RequiredScope::Lint))
        } else if lower.contains("cargo test")
            || lower.contains("node --test")
            || lower.contains("pytest")
            || lower.contains("npm test")
        {
            Some((
                "test",
                if filtered {
                    RequiredScope::Filtered
                } else {
                    RequiredScope::Full
                },
            ))
        } else if lower.contains("cargo fmt") && lower.contains("--check") {
            Some(("format", RequiredScope::Format))
        } else if lower.contains("git diff --check") {
            Some(("diff", RequiredScope::Diff))
        } else if lower.contains("cargo check") {
            Some(("compile", RequiredScope::Compile))
        } else {
            None
        };
        if let Some((kind_str, scope)) = verifier {
            let phase = if mode == TaskMode::Fix {
                Phase::PostEdit
            } else {
                Phase::Any
            };
            let kind = if expects_fail {
                ObligationKind::CheckExpectFail {
                    matcher: None,
                    verifier_kind: kind_str.into(),
                    expected_exit_codes: None,
                }
            } else {
                ObligationKind::CheckPass {
                    matcher: None,
                    verifier_kind: kind_str.into(),
                    required_scope: scope,
                    require_non_zero_tests: kind_str == "test",
                }
            };
            return Obligation {
                id,
                origin: ObligationOrigin::Orchestrator,
                blocking: true,
                phase,
                kind,
            };
        }
    }

    Obligation {
        id,
        origin: ObligationOrigin::Orchestrator,
        blocking: true,
        phase: if mode == TaskMode::Fix {
            Phase::PostEdit
        } else {
            Phase::Any
        },
        kind: ObligationKind::SemanticReview { claim: text },
    }
}

pub(crate) fn build_shadow_contract(
    session_id: &str,
    task_id: &str,
    goal: &str,
    requirements: &[String],
    requirement_specs: &[(String, String)],
) -> Contract {
    let mode = if is_read_only_goal_text(goal) {
        TaskMode::DiagnoseReadOnly
    } else {
        TaskMode::Fix
    };
    let mut obligations = Vec::new();
    if mode == TaskMode::DiagnoseReadOnly {
        obligations.push(Obligation {
            id: GoalId::from("sh-no-mutation"),
            origin: ObligationOrigin::Orchestrator,
            blocking: true,
            phase: Phase::Any,
            kind: ObligationKind::WorkspaceNoMutation,
        });
    }
    let req_texts: Vec<String> = if !requirement_specs.is_empty() {
        requirement_specs
            .iter()
            .map(|(_, text)| text.clone())
            .filter(|s| !s.trim().is_empty())
            .collect()
    } else {
        requirements.to_vec()
    };
    let mut seen = BTreeSet::new();
    for (idx, text) in req_texts.iter().take(24).enumerate() {
        let trimmed = text.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
            continue;
        }
        obligations.push(classify_shadow_requirement(idx, trimmed, mode));
    }
    let mut contract = Contract {
        version: 1,
        contract_id: format!("shadow-{task_id}"),
        revision: 1,
        hash: String::new(),
        task_id: task_id.to_string(),
        session_id: session_id.to_string(),
        task_mode: mode,
        obligations,
    };
    contract.hash = contract_hash(&contract);
    contract
}

fn map_legacy_reviews(
    contract: &Contract,
    session_id: &str,
    task_id: &str,
    evaluated_revision: u64,
    legacy_result: &Value,
) -> Vec<ReviewRecord> {
    let mut out = Vec::new();
    let Some(items) = legacy_result["items"].as_array() else {
        return out;
    };
    for obligation in &contract.obligations {
        let ObligationKind::SemanticReview { ref claim } = obligation.kind else {
            continue;
        };
        let claim_norm = claim.trim();
        let matched = items.iter().find(|item| {
            let rid = item["requirement_id"].as_str().unwrap_or("");
            if !rid.is_empty() && rid != obligation.id.as_str() {
                return false;
            }
            let text = item["item"]
                .as_str()
                .or_else(|| item["requirement"].as_str())
                .unwrap_or("")
                .trim();
            !text.is_empty() && text == claim_norm
        });
        let Some(item) = matched else {
            continue;
        };
        let verdict = match item["status"].as_str().unwrap_or("") {
            "verified" | "pass" => ReviewVerdict::Pass,
            "failed" | "defect" => ReviewVerdict::Fail,
            _ => ReviewVerdict::Inconclusive,
        };
        out.push(ReviewRecord {
            obligation_id: obligation.id.clone(),
            task_id: task_id.to_string(),
            session_id: session_id.to_string(),
            contract_revision: contract.revision,
            claim_digest: witness_core::claim_digest(&obligation.kind),
            reviewer_kind: ReviewerKind::Jev,
            evaluated_revision,
            verdict,
            reason: scrub(item["feedback"].as_str().unwrap_or("")),
            blockers: Vec::new(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_contract_prevents_weakening_and_supports_delta() {
        let mut store = GoalStore::default();
        let req = ContractRequest {
            expected_revision: 0,
            idempotency_key: None,
            task_id: "t1".into(),
            contract_id: None,
            task_mode: TaskMode::Fix,
            obligations: vec![Obligation {
                id: "tests".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::PostEdit,
                kind: ObligationKind::CheckPass {
                    matcher: None,
                    verifier_kind: "test".into(),
                    required_scope: RequiredScope::Full,
                    require_non_zero_tests: true,
                },
            }],
            assumptions: Vec::new(),
            allow_weaken: false,
        };
        let r1 = store.upsert_explicit_contract("s1", req.clone()).unwrap();
        assert_eq!(r1.contract_revision, 1);
        assert!(!r1.delta);
        assert_eq!(r1.remaining.len(), 1);

        assert!(!store.query_goals(&GoalsRequest::default()).delta);
        // Delta on repeated read with same state.
        let d = store.query_goals(&GoalsRequest {
            task_id: Some("t1".into()),
            full: false,
            since_revision: None,
            since_hash: None,
        });
        assert!(d.delta && d.unchanged && d.remaining.is_empty());

        // Full always returns snapshot.
        let full = store.query_goals(&GoalsRequest {
            task_id: Some("t1".into()),
            full: true,
            since_revision: Some(1),
            since_hash: Some(r1.snapshot_hash),
        });
        assert!(!full.delta && full.remaining.len() == 1);

        // Removing blocking obligation fails with 409 unless allow_weaken=true.
        let mut weakened = req.clone();
        weakened.expected_revision = 1;
        weakened.obligations[0].id = "replacement".into();
        assert_eq!(
            store
                .upsert_explicit_contract("s1", weakened)
                .unwrap_err()
                .0,
            409
        );

        // Secret-bearing IDs are rejected (no silent collapse collisions).
        let mut secret_id = req.clone();
        secret_id.obligations[0].id = GoalId::from("g-sk-11111111");
        assert_eq!(
            store
                .upsert_explicit_contract("s1", secret_id)
                .unwrap_err()
                .0,
            400
        );

        // Invalid or excess forbidden_diff_patterns are rejected at upsert time.
        let mut bad_regex = req.clone();
        bad_regex.task_id = "t-regex".into();
        bad_regex.obligations = vec![Obligation {
            id: "scope".into(),
            origin: ObligationOrigin::ProjectPolicy,
            blocking: true,
            phase: Phase::Any,
            kind: ObligationKind::WorkspaceDiffScope {
                allowed_paths: vec!["src/lib.rs".into()],
                forbidden_diff_patterns: vec!["(unclosed".into()],
            },
        }];
        assert_eq!(
            store
                .upsert_explicit_contract("s1", bad_regex)
                .unwrap_err()
                .0,
            400
        );

        // task_mode downgrade from diagnose_read_only -> fix requires allow_weaken=true.
        let ro_req = ContractRequest {
            expected_revision: 0,
            idempotency_key: None,
            task_id: "t-ro".into(),
            contract_id: None,
            task_mode: TaskMode::DiagnoseReadOnly,
            obligations: vec![Obligation {
                id: "nomut".into(),
                origin: ObligationOrigin::ProjectPolicy,
                blocking: true,
                phase: Phase::Any,
                kind: ObligationKind::WorkspaceNoMutation,
            }],
            assumptions: Vec::new(),
            allow_weaken: false,
        };
        store
            .upsert_explicit_contract("s1", ro_req.clone())
            .unwrap();
        let mut downgraded = ro_req.clone();
        downgraded.expected_revision = 1;
        downgraded.task_mode = TaskMode::Fix;
        assert_eq!(
            store
                .upsert_explicit_contract("s1", downgraded)
                .unwrap_err()
                .0,
            409
        );
        let mut downgraded_ok = ro_req;
        downgraded_ok.expected_revision = 1;
        downgraded_ok.task_mode = TaskMode::Fix;
        downgraded_ok.allow_weaken = true;
        assert_eq!(
            store
                .upsert_explicit_contract("s1", downgraded_ok)
                .unwrap()
                .contract_revision,
            2
        );

        // Empty query scrubs secret-like task_id before echoing, without
        // corrupting ordinary words containing "sk-" (e.g. "task-shadow-1").
        let benign = store.query_goals(&GoalsRequest {
            task_id: Some("task-shadow-1".into()),
            full: true,
            since_revision: None,
            since_hash: None,
        });
        assert_eq!(benign.task_id, "task-shadow-1");
        assert_eq!(
            scrub("disk-cleanup risk-report flask-server"),
            "disk-cleanup risk-report flask-server"
        );
        let empty = store.query_goals(&GoalsRequest {
            task_id: Some("xoxb-1234567890".into()),
            full: true,
            since_revision: None,
            since_hash: None,
        });
        assert!(!empty.task_id.contains("1234567890"));
        let empty_sk = store.query_goals(&GoalsRequest {
            task_id: Some("sk-123456".into()),
            full: true,
            since_revision: None,
            since_hash: None,
        });
        assert!(!empty_sk.task_id.contains("123456"));

        // "unavailable" legacy verdict omits agreement (does not inflate metrics).
        let input=diagnostics::Input::parse(serde_json::json!({"kind":"acceptance","goal":"Run cargo test","requirements":["Run cargo test"]})).unwrap();
        let ctx = ShadowContext::capture(&mut store, "s1", "a", &input);
        let log = store
            .record_shadow_acceptance("s1", ctx, &serde_json::json!({ "status": "unavailable" }))
            .unwrap();
        assert_eq!(log.legacy_verdict, "unavailable");
        assert!(log.agreement.is_none());
    }
    #[test]
    fn amendment_protects_log_parent_and_discards_inflight_reviews() {
        let root = std::env::temp_dir().join(format!("witness-cas-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let mut store = GoalStore::new(root.clone());
        let mut req:ContractRequest=serde_json::from_value(serde_json::json!({
            "expected_revision":0,"task_id":"task", "task_mode":"fix",
            "obligations":[
                {"id":"source","origin":"user","blocking":false,"phase":"any","kind":{"type":"check_pass","verifier_kind":"test","required_scope":"full"}},
                {"id":"fact","origin":"user","blocking":true,"phase":"any","kind":{"type":"log_fact","needle":"marker","source_goal_id":"source"}},
                {"id":"review","origin":"user","blocking":true,"phase":"any","kind":{"type":"semantic_review","claim":"API unchanged"}}
            ]
        })).unwrap();
        store.upsert_explicit_contract("s", req.clone()).unwrap();
        let input=diagnostics::Input::parse(serde_json::json!({"kind":"acceptance","metadata":{"task_id":"task"},"goal":"fix","requirements":["API unchanged"]})).unwrap();
        let review = serde_json::json!({"status":"verified","items":[{"item":"API unchanged","status":"verified"}]});
        let ctx = ShadowContext::capture(&mut store, "s", "a", &input);
        let log = store.record_shadow_acceptance("s", ctx, &review).unwrap();
        assert_eq!(log.satisfied_semantic, 1);
        let pending = ShadowContext::capture(&mut store, "s", "a", &input);
        req.expected_revision = 1;
        let ObligationKind::CheckPass { required_scope, .. } = &mut req.obligations[0].kind else {
            panic!()
        };
        *required_scope = RequiredScope::Filtered;
        assert_eq!(
            store
                .upsert_explicit_contract("s", req.clone())
                .unwrap_err()
                .0,
            409
        );
        req.allow_weaken = true;
        let amended = store.upsert_explicit_contract("s", req).unwrap();
        assert_eq!(amended.satisfied, 0);
        assert!(store
            .record_shadow_acceptance("s", pending, &review)
            .is_err());
        assert!(store.tasks["task"].last_reviews.is_empty());
        let stale = ShadowContext::capture(&mut store, "s", "a", &input);
        std::fs::write(root.join("external"), "changed while judging").unwrap();
        let log = store.record_shadow_acceptance("s", stale, &review).unwrap();
        assert_eq!(log.workspace_generation, 1);
        assert_eq!(log.satisfied_semantic, 0);
        let older = ShadowContext::capture(&mut store, "s", "a", &input);
        let newer = ShadowContext::capture(&mut store, "s", "a", &input);
        store.record_shadow_acceptance("s", newer, &review).unwrap();
        assert!(store
            .record_shadow_acceptance("s", older, &Value::Null)
            .is_err());
        let pending = ShadowContext::capture(&mut store, "s", "a", &input);
        store.ingest("s",serde_json::from_value(serde_json::json!({"task_id":"task","event_id":"edit","type":"mutation_observed","source":"edit","paths":[]})).unwrap(),128).unwrap();
        assert!(store
            .record_shadow_acceptance("s", pending, &review)
            .is_err());
        let pending = ShadowContext::capture(&mut store, "s", "a", &input);
        store.clear(true);
        assert!(store
            .record_shadow_acceptance("s", pending, &review)
            .is_err());
        assert!(store.tasks.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_capacity_and_late_baseline() {
        let mut store = GoalStore::default();
        for i in 0..=MAX_TASKS_PER_SCOPE {
            let req=serde_json::from_value(serde_json::json!({"task_id":format!("t{i}"),"expected_revision":0,"task_mode":"diagnose_read_only",
                "obligations":[{"id":"ro","origin":"user","blocking":true,"phase":"any","kind":{"type":"workspace_no_mutation"}}]})).unwrap();
            let result = store.upsert_explicit_contract("s", req);
            if i == MAX_TASKS_PER_SCOPE {
                assert_eq!(result.unwrap_err().0, 429)
            } else {
                result.unwrap();
            }
        }
        assert!(store.pinned("t0"));
        let mut store = GoalStore::new(
            std::env::current_dir()
                .unwrap()
                .join("crates/witness-core/src"),
        );
        let input=diagnostics::Input::parse(serde_json::json!({"kind":"acceptance","metadata":{"task_id":"late"},"goal":"inspect read-only","requirements":["Inspect"]})).unwrap();
        for _ in 0..2 {
            let ctx = ShadowContext::capture(&mut store, "s", "a", &input);
            assert!(
                !store
                    .record_shadow_acceptance("s", ctx, &Value::Null)
                    .unwrap()
                    .changed_files_complete
            );
        }
    }

    #[test]
    fn explicit_replaces_shadow_heuristic_and_validates_whitespace() {
        let root = std::env::temp_dir().join(format!("witness-goals-3b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let mut store = GoalStore::new(root.clone());

        // Whitespace-padded task_id / event_id / idempotency_key are rejected with 400.
        let padded_event: Event = serde_json::from_value(serde_json::json!({
            "task_id": " task-ws ", "event_id": "ev1", "type": "task_started"
        }))
        .unwrap();
        assert_eq!(store.ingest("s", padded_event, 64).unwrap_err().0, 400);
        let padded_eid: Event = serde_json::from_value(serde_json::json!({
            "task_id": "task-ws", "event_id": " ev1 ", "type": "task_started"
        }))
        .unwrap();
        assert_eq!(store.ingest("s", padded_eid, 64).unwrap_err().0, 400);

        let base_req: ContractRequest = serde_json::from_value(serde_json::json!({
            "expected_revision": 0,
            "task_id": " t-pad ",
            "task_mode": "fix",
            "obligations": []
        }))
        .unwrap();
        assert_eq!(
            store
                .upsert_explicit_contract("s", base_req.clone())
                .unwrap_err()
                .0,
            400
        );
        let mut bad_idem = base_req;
        bad_idem.task_id = "t-pad".into();
        bad_idem.idempotency_key = Some(" key-1 ".into());
        assert_eq!(
            store.upsert_explicit_contract("s", bad_idem).unwrap_err().0,
            400
        );

        // Create heuristic shadow state first (rev 1), then replace with explicit expected_revision: 0.
        let input = diagnostics::Input::parse(serde_json::json!({
            "kind": "acceptance",
            "metadata": {"task_id": "t-shadow"},
            "goal": "Fix bug and run cargo test",
            "requirements": ["Run cargo test"]
        }))
        .unwrap();
        let ctx = ShadowContext::capture(&mut store, "s", "a", &input);
        let log = store
            .record_shadow_acceptance("s", ctx, &Value::Null)
            .unwrap();
        assert_eq!(log.contract_source, "shadow_heuristic");
        assert_eq!(log.contract_revision, 1);

        // Bogus expected_revision against shadow heuristic fails with 409.
        let mut wrong_rev: ContractRequest = serde_json::from_value(serde_json::json!({
            "expected_revision": 9,
            "task_id": "t-shadow",
            "task_mode": "fix",
            "obligations": [{"id": "tests", "origin": "user", "blocking": true, "phase": "any",
                "kind": {"type": "check_pass", "verifier_kind": "test", "required_scope": "full"}}]
        }))
        .unwrap();
        assert_eq!(
            store
                .upsert_explicit_contract("s", wrong_rev.clone())
                .unwrap_err()
                .0,
            409
        );

        // expected_revision: 0 cleanly replaces shadow heuristic entry -> rev 2, explicit.
        wrong_rev.expected_revision = 0;
        let replaced = store
            .upsert_explicit_contract("s", wrong_rev.clone())
            .unwrap();
        assert_eq!(replaced.contract_source, "explicit");
        assert_eq!(replaced.contract_revision, 2);

        // Stale revisions (0 or 1) against an existing explicit contract still fail with 409.
        assert_eq!(
            store
                .upsert_explicit_contract("s", wrong_rev.clone())
                .unwrap_err()
                .0,
            409
        );
        wrong_rev.expected_revision = 1;
        assert_eq!(
            store
                .upsert_explicit_contract("s", wrong_rev)
                .unwrap_err()
                .0,
            409
        );

        // State change race returns 409 from record_shadow_acceptance.
        let stale_ctx = ShadowContext::capture(&mut store, "s", "a", &input);
        store
            .ingest(
                "s",
                serde_json::from_value(serde_json::json!({
                    "task_id": "t-shadow", "event_id": "mut-1", "type": "mutation_observed",
                    "source": "edit", "paths": ["a.rs"]
                }))
                .unwrap(),
                96,
            )
            .unwrap();
        assert_eq!(
            store
                .record_shadow_acceptance("s", stale_ctx, &Value::Null)
                .unwrap_err()
                .0,
            409
        );

        std::fs::remove_dir_all(&root).unwrap();
    }
}
