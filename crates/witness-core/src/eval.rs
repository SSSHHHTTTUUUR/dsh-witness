//! Canonicalization and pure obligation evaluation for the acceptance kernel.

use crate::model::{
    claim_digest, merge_freshness, merge_phase, norm_token, scope_ids_match, validate_contract,
    AcceptanceStatus, AcceptanceVerdict, Assumption, AssumptionStatus, CheckInvocation,
    CheckRecord, Conflict, ConflictKind, Contract, EvidencePhase, EvidenceStore, Freshness, GoalId,
    LogReadRecord, Obligation, ObligationKind, Phase, ProofStatus, ReportStatus, RequiredScope,
    ReviewRecord, ReviewVerdict, SatisfiedGoal, TestOutcome, UnresolvedGoal, UnresolvedReason,
    VerificationScope, WorkspaceSnapshot,
};
use crate::workspace::{
    canonical_edits, evaluate_diff_scope, evaluate_no_mutation, workspace_mutated,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
struct CanonicalCheck {
    record: CheckRecord,
    evidence_ids: BTreeSet<String>,
    conflicted_replay: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct EvalOutcome {
    pub(crate) satisfied: Option<SatisfiedGoal>,
    pub(crate) unresolved: Option<UnresolvedGoal>,
    pub(crate) conflicts: Vec<Conflict>,
}

impl EvalOutcome {
    pub(crate) fn ok(
        id: &GoalId,
        evidence_ids: impl IntoIterator<Item = String>,
        detail: String,
    ) -> Self {
        let mut ids: Vec<String> = evidence_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        ids.retain(|s| !s.is_empty());
        Self {
            satisfied: Some(SatisfiedGoal {
                obligation_id: id.clone(),
                evidence_ids: ids,
                detail,
            }),
            unresolved: None,
            conflicts: Vec::new(),
        }
    }

    pub(crate) fn err(obligation: &Obligation, reason: UnresolvedReason, detail: String) -> Self {
        Self {
            satisfied: None,
            unresolved: Some(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason,
                detail,
            }),
            conflicts: Vec::new(),
        }
    }
}

fn canonical_checks(
    contract: &Contract,
    checks: &[CheckRecord],
) -> (Vec<CanonicalCheck>, Vec<CheckRecord>) {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct FullCheckKey<'a> {
        start_seq: Option<u64>,
        check_seq: Option<u64>,
        workspace_revision: Option<u64>,
        end_revision: Option<u64>,
        start_revision: Option<u64>,
        check_id: &'a str,
        evidence_id: &'a str,
        exit_code: Option<i32>,
        signal: Option<&'a str>,
        proof_eligible: bool,
        test_outcome: TestOutcome,
        invocation: &'a CheckInvocation,
        freshness: Freshness,
        phase: EvidencePhase,
        verifier_kind: &'a str,
        verification_scope: VerificationScope,
        cleanup_incomplete: bool,
        output_tail: &'a str,
        authorization: Option<&'a str>,
        task_id: &'a str,
        session_id: &'a str,
    }
    fn full_key(r: &CheckRecord) -> FullCheckKey<'_> {
        FullCheckKey {
            start_seq: r.start_seq,
            check_seq: r.check_seq,
            workspace_revision: r.workspace_revision,
            end_revision: r.end_revision,
            start_revision: r.start_revision,
            check_id: r.check_id.trim(),
            evidence_id: r.evidence_id.trim(),
            exit_code: r.exit_code,
            signal: r.signal.as_deref(),
            proof_eligible: r.proof_eligible,
            test_outcome: r.test_outcome,
            invocation: &r.invocation,
            freshness: r.freshness,
            phase: r.phase,
            verifier_kind: r.verifier_kind.as_str(),
            verification_scope: r.verification_scope,
            cleanup_incomplete: r.cleanup_incomplete,
            output_tail: r.output_tail.as_str(),
            authorization: r.authorization.as_deref(),
            task_id: r.task_id.as_str(),
            session_id: r.session_id.as_str(),
        }
    }

    let mut foreign = Vec::new();
    let mut by_key: BTreeMap<String, CanonicalCheck> = BTreeMap::new();
    let mut by_evidence_id: BTreeMap<String, String> = BTreeMap::new();

    let mut ordered: Vec<&CheckRecord> = checks.iter().collect();
    ordered.sort_by(|a, b| full_key(a).cmp(&full_key(b)));

    for rec in ordered {
        if !scope_ids_match(contract, &rec.task_id, &rec.session_id) {
            foreign.push(rec.clone());
            continue;
        }
        let eid = rec.evidence_id.trim().to_string();
        let cid = rec.check_id.trim().to_string();
        let key = if !cid.is_empty() {
            format!("chk:{cid}")
        } else {
            format!("eid:{eid}")
        };
        if !eid.is_empty() {
            if let Some(prev_key) = by_evidence_id.get(&eid) {
                if prev_key != &key {
                    if let Some(existing) = by_key.get_mut(prev_key) {
                        existing.conflicted_replay = true;
                    }
                    continue;
                }
            }
            by_evidence_id.insert(eid.clone(), key.clone());
        }
        if let Some(existing) = by_key.get_mut(&key) {
            let material_diff = existing.record.exit_code != rec.exit_code
                || existing.record.signal != rec.signal
                || existing.record.invocation != rec.invocation
                || existing.record.test_outcome != rec.test_outcome
                || norm_token(&existing.record.verifier_kind) != norm_token(&rec.verifier_kind)
                || existing.record.verification_scope != rec.verification_scope
                || existing.record.start_revision != rec.start_revision
                || existing.record.end_revision != rec.end_revision
                || existing.record.workspace_revision != rec.workspace_revision
                || existing.record.start_seq != rec.start_seq
                || existing.record.authorization != rec.authorization
                || existing.record.proof_eligible != rec.proof_eligible
                || existing.record.cleanup_incomplete != rec.cleanup_incomplete;
            if material_diff {
                existing.conflicted_replay = true;
            }
            existing.record.freshness = merge_freshness(existing.record.freshness, rec.freshness);
            existing.record.phase = merge_phase(existing.record.phase, rec.phase);
            existing.record.proof_eligible &= rec.proof_eligible;
            existing.record.cleanup_incomplete |= rec.cleanup_incomplete;
            if existing.record.output_tail.is_empty() && !rec.output_tail.is_empty() {
                existing.record.output_tail = rec.output_tail.clone();
            }
            if !eid.is_empty() {
                existing.evidence_ids.insert(eid);
            }
        } else {
            let mut evidence_ids = BTreeSet::new();
            if !eid.is_empty() {
                evidence_ids.insert(eid);
            }
            by_key.insert(
                key,
                CanonicalCheck {
                    record: rec.clone(),
                    evidence_ids,
                    conflicted_replay: false,
                },
            );
        }
    }

    let mut out: Vec<CanonicalCheck> = by_key.into_values().collect();
    out.sort_by(|a, b| check_order_key(&a.record).cmp(&check_order_key(&b.record)));
    (out, foreign)
}

fn canonical_log_reads(
    contract: &Contract,
    records: &[LogReadRecord],
) -> (Vec<LogReadRecord>, Vec<LogReadRecord>) {
    let mut foreign = Vec::new();
    let mut by_key: BTreeMap<(String, String, Option<u64>), LogReadRecord> = BTreeMap::new();
    for rec in records {
        if !scope_ids_match(contract, &rec.task_id, &rec.session_id) {
            foreign.push(rec.clone());
            continue;
        }
        let key = (rec.check_id.clone(), rec.excerpt.clone(), rec.revision);
        by_key
            .entry(key)
            .and_modify(|existing| {
                existing.freshness = merge_freshness(existing.freshness, rec.freshness);
                if rec.evidence_id < existing.evidence_id {
                    existing.evidence_id = rec.evidence_id.clone();
                }
            })
            .or_insert_with(|| rec.clone());
    }
    (by_key.into_values().collect(), foreign)
}

fn canonical_assumptions(assumptions: &[Assumption]) -> Vec<Assumption> {
    let mut ordered: Vec<&Assumption> = assumptions.iter().collect();
    ordered.sort_by(|a, b| {
        (&a.id, a.status, &a.claim, &a.reason).cmp(&(&b.id, b.status, &b.claim, &b.reason))
    });
    let mut by_key: BTreeMap<String, Assumption> = BTreeMap::new();
    for item in ordered {
        let mut affects = item.affects_obligations.clone();
        affects.sort();
        affects.dedup();
        let norm = Assumption {
            id: item.id.clone(),
            claim: item.claim.clone(),
            affects_obligations: affects,
            status: item.status,
            reason: item.reason.clone(),
        };
        by_key
            .entry(item.id.clone())
            .and_modify(|existing| {
                let mut merged = existing.affects_obligations.clone();
                merged.extend(norm.affects_obligations.iter().cloned());
                merged.sort();
                merged.dedup();
                existing.affects_obligations = merged;
            })
            .or_insert(norm);
    }
    by_key.into_values().collect()
}

fn check_order_key(rec: &CheckRecord) -> (Option<u64>, Option<u64>, Option<u64>, &str) {
    (
        rec.end_revision,
        rec.workspace_revision,
        rec.check_seq,
        rec.check_id.trim(),
    )
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct PassRankKey<'a> {
    end_revision: Option<u64>,
    workspace_revision: Option<u64>,
    has_start_seq: bool,
    primary_seq: Option<u64>,
    check_seq: Option<u64>,
    check_id: &'a str,
}

fn pass_rank_key(rec: &CheckRecord, any_start_seq: bool) -> PassRankKey<'_> {
    if any_start_seq {
        PassRankKey {
            end_revision: rec.end_revision,
            workspace_revision: rec.workspace_revision,
            has_start_seq: rec.start_seq.is_some(),
            primary_seq: rec.start_seq,
            check_seq: rec.check_seq,
            check_id: rec.check_id.trim(),
        }
    } else {
        PassRankKey {
            end_revision: rec.end_revision,
            workspace_revision: rec.workspace_revision,
            has_start_seq: true,
            primary_seq: rec.check_seq,
            check_seq: rec.check_seq,
            check_id: rec.check_id.trim(),
        }
    }
}

fn check_admissible_for_phase(
    rec: &CheckRecord,
    phase: Phase,
    workspace: &WorkspaceSnapshot,
    mutated: bool,
) -> Result<(), UnresolvedReason> {
    match phase {
        Phase::Baseline | Phase::PreEdit => {
            let (Some(start), Some(end), Some(wrev)) =
                (rec.start_revision, rec.end_revision, rec.workspace_revision)
            else {
                return Err(UnresolvedReason::StaleEvidence);
            };
            if start > end || wrev != end || end > workspace.current_revision {
                return Err(UnresolvedReason::StaleEvidence);
            }
            if let Some(first_mut) = workspace.first_mutation_revision {
                if end >= first_mut || wrev >= first_mut {
                    return Err(UnresolvedReason::StaleEvidence);
                }
            } else if mutated || end > 0 || wrev > 0 {
                return Err(UnresolvedReason::StaleEvidence);
            }
            if rec.freshness == Freshness::Unknown {
                return Err(UnresolvedReason::UnknownOutcome);
            }
            // The evidence wire marks pre_edit checks freshness=stale once a later edit
            // invalidates them for post-edit proof. For Baseline/PreEdit
            // obligations, the strict revision bound above proves pre-edit order.
            Ok(())
        }
        Phase::PostEdit => {
            if !mutated && workspace.current_revision == 0 {
                return Err(UnresolvedReason::StaleEvidence);
            }
            if rec.freshness != Freshness::Fresh || rec.phase == EvidencePhase::PreEdit {
                return Err(UnresolvedReason::StaleEvidence);
            }
            let (Some(start), Some(end), Some(wrev)) =
                (rec.start_revision, rec.end_revision, rec.workspace_revision)
            else {
                return Err(UnresolvedReason::StaleEvidence);
            };
            if start != end || end != wrev || wrev != workspace.current_revision {
                return Err(UnresolvedReason::StaleEvidence);
            }
            Ok(())
        }
        Phase::Any => {
            if mutated || workspace.current_revision > 0 {
                check_admissible_for_phase(rec, Phase::PostEdit, workspace, mutated)
            } else {
                if rec.freshness != Freshness::Fresh || rec.phase == EvidencePhase::PreEdit {
                    return Err(UnresolvedReason::StaleEvidence);
                }
                let (Some(start), Some(end), Some(wrev)) =
                    (rec.start_revision, rec.end_revision, rec.workspace_revision)
                else {
                    return Err(UnresolvedReason::StaleEvidence);
                };
                if start != 0 || end != 0 || wrev != 0 {
                    return Err(UnresolvedReason::StaleEvidence);
                }
                Ok(())
            }
        }
    }
}

fn bad_check_blocks_pass(pass: &CheckRecord, bad: &CheckRecord, any_start_seq: bool) -> bool {
    let pass_rev = (pass.end_revision, pass.workspace_revision);
    let bad_rev = (bad.end_revision, bad.workspace_revision);
    if bad_rev > pass_rev {
        return true;
    }
    if bad_rev < pass_rev {
        return false;
    }
    if bad.check_seq.is_none() {
        return true;
    }
    if any_start_seq {
        return match (pass.start_seq, pass.check_seq, bad.check_seq) {
            (Some(p_start), Some(p_finish), Some(b_finish)) => {
                p_finish < p_start || p_start <= b_finish
            }
            (Some(p_start), None, Some(b_finish)) => p_start <= b_finish,
            // Mixed generation: a pass with unknown start_seq cannot supersede a bad check.
            (None, _, _) => true,
            (_, _, None) => true,
        };
    }
    match (pass.check_seq, bad.check_seq) {
        (Some(ps), Some(bs)) => bs >= ps,
        _ => true,
    }
}

fn check_authorization_ok(rec: &CheckRecord) -> bool {
    rec.authorization
        .as_deref()
        .is_some_and(|auth| auth.trim().eq_ignore_ascii_case("allowed"))
}

fn is_expected_nonzero_exit(code: i32, expected: Option<&[i32]>) -> bool {
    if code <= 0 || code >= 128 || code == 124 {
        return false;
    }
    match expected {
        Some(codes) => codes.contains(&code),
        None => true,
    }
}

struct CheckEvalCtx<'a> {
    checks: &'a [CanonicalCheck],
    foreign: &'a [CheckRecord],
    workspace: &'a WorkspaceSnapshot,
    mutated: bool,
}

fn conflicted_replay_for_obligation(
    obligation: &Obligation,
    want_kind: &str,
    checks: &[CanonicalCheck],
    scope_match: impl Fn(VerificationScope) -> bool,
) -> Option<EvalOutcome> {
    for c in checks {
        if !c.conflicted_replay {
            continue;
        }
        if !obligation.matches_check(&c.record) || norm_token(&c.record.verifier_kind) != want_kind
        {
            continue;
        }
        if !scope_match(c.record.verification_scope) {
            continue;
        }
        return Some(EvalOutcome {
            satisfied: None,
            unresolved: Some(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason: UnresolvedReason::UnknownOutcome,
                detail: format!("conflicting replay for check_id={}", c.record.check_id),
            }),
            conflicts: vec![Conflict {
                kind: ConflictKind::ConflictingCheckReplay,
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                detail: format!(
                    "conflicting replay records for check_id={}",
                    c.record.check_id
                ),
            }],
        });
    }
    None
}

fn evaluate_check_pass(
    obligation: &Obligation,
    verifier_kind: &str,
    required_scope: RequiredScope,
    ctx: &CheckEvalCtx<'_>,
) -> EvalOutcome {
    let CheckEvalCtx {
        checks,
        foreign,
        workspace,
        mutated,
    } = *ctx;
    let want_kind = norm_token(verifier_kind);
    if want_kind.is_empty() || want_kind == "unknown" {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            "invalid verifier_kind in obligation".into(),
        );
    }

    if let Some(conflict) = conflicted_replay_for_obligation(obligation, &want_kind, checks, |s| {
        s.satisfies(required_scope)
    }) {
        return conflict;
    }

    let mut matching_any = Vec::new();
    let mut admissible = Vec::new();
    let mut stale_seen = false;
    let mut unknown_seen = false;
    let mut conflicts = Vec::new();

    for c in checks {
        if !obligation.matches_check(&c.record) || norm_token(&c.record.verifier_kind) != want_kind
        {
            continue;
        }
        if !c.record.verification_scope.satisfies(required_scope) {
            continue;
        }
        matching_any.push(c);
        match check_admissible_for_phase(&c.record, obligation.phase, workspace, mutated) {
            Ok(()) => admissible.push(c),
            Err(UnresolvedReason::StaleEvidence) => stale_seen = true,
            Err(_) => unknown_seen = true,
        }
    }

    if admissible.is_empty() {
        let foreign_match = foreign.iter().any(|rec| {
            obligation.matches_check(rec)
                && norm_token(&rec.verifier_kind) == want_kind
                && rec.verification_scope.satisfies(required_scope)
        });
        let (reason, detail) = if stale_seen {
            (
                UnresolvedReason::StaleEvidence,
                format!("only stale/wrong-phase {want_kind} checks found"),
            )
        } else if unknown_seen {
            (
                UnresolvedReason::UnknownOutcome,
                format!("only unknown-freshness {want_kind} checks found"),
            )
        } else if foreign_match {
            (
                UnresolvedReason::ForeignEvidenceIgnored,
                format!("matching {want_kind} check belongs to another task/session"),
            )
        } else {
            (
                UnresolvedReason::MissingEvidence,
                format!("no eligible {want_kind} check matching required scope {required_scope:?}"),
            )
        };
        return EvalOutcome::err(obligation, reason, detail);
    }

    admissible.sort_by(|a, b| check_order_key(&a.record).cmp(&check_order_key(&b.record)));
    let any_start_seq = admissible.iter().any(|c| c.record.start_seq.is_some());
    let mut last_pass: Option<&CanonicalCheck> = None;
    let mut last_bad: Option<(&CanonicalCheck, UnresolvedReason)> = None;
    let mut bad_without_seq: Option<(&CanonicalCheck, UnresolvedReason)> = None;

    for c in &admissible {
        let r = &c.record;
        if !r.proof_eligible
            || !check_authorization_ok(r)
            || r.cleanup_incomplete
            || r.signal.is_some()
        {
            if r.check_seq.is_none() {
                bad_without_seq = Some((c, UnresolvedReason::UnknownOutcome));
            }
            last_bad = Some((c, UnresolvedReason::UnknownOutcome));
            continue;
        }
        match r.exit_code {
            Some(0) => {
                if r.test_outcome == TestOutcome::Zero {
                    if r.check_seq.is_none() {
                        bad_without_seq = Some((c, UnresolvedReason::ZeroTests));
                    }
                    last_bad = Some((c, UnresolvedReason::ZeroTests));
                    continue;
                }
                if matches!(
                    obligation.kind,
                    ObligationKind::CheckPass {
                        require_non_zero_tests: true,
                        ..
                    }
                ) && r.test_outcome != TestOutcome::NonZero
                {
                    if r.check_seq.is_none() {
                        bad_without_seq = Some((c, UnresolvedReason::UnknownOutcome));
                    }
                    last_bad = Some((c, UnresolvedReason::UnknownOutcome));
                    continue;
                }
                if last_pass.is_none_or(|prev| {
                    pass_rank_key(r, any_start_seq) >= pass_rank_key(&prev.record, any_start_seq)
                }) {
                    last_pass = Some(c);
                }
            }
            Some(_) => {
                if r.check_seq.is_none() {
                    bad_without_seq = Some((c, UnresolvedReason::CheckFailed));
                }
                last_bad = Some((c, UnresolvedReason::CheckFailed));
            }
            None => {
                if r.check_seq.is_none() {
                    bad_without_seq = Some((c, UnresolvedReason::UnknownOutcome));
                }
                last_bad = Some((c, UnresolvedReason::UnknownOutcome));
            }
        }
    }

    let effective_bad = bad_without_seq.or(last_bad);
    if let (Some(pass), Some((bad, bad_reason))) = (last_pass, effective_bad) {
        if bad_check_blocks_pass(&pass.record, &bad.record, any_start_seq) {
            conflicts.push(Conflict {
                kind: ConflictKind::CheckFailedAfterPass,
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                detail: format!(
                    "check_id={} produced {:?} (exit={:?}, test_outcome={:?}, signal={:?}, cleanup_incomplete={}, proof_eligible={}) after passing check_id={}",
                    bad.record.check_id,
                    bad_reason,
                    bad.record.exit_code,
                    bad.record.test_outcome,
                    bad.record.signal,
                    bad.record.cleanup_incomplete,
                    bad.record.proof_eligible,
                    pass.record.check_id
                ),
            });
            return EvalOutcome {
                satisfied: None,
                unresolved: Some(UnresolvedGoal {
                    obligation_id: obligation.id.clone(),
                    blocking: obligation.blocking,
                    reason: bad_reason,
                    detail: format!(
                        "latest {want_kind} check {} did not pass ({bad_reason:?})",
                        bad.record.check_id
                    ),
                }),
                conflicts,
            };
        }
    }

    if let Some(pass) = last_pass {
        return EvalOutcome::ok(
            &obligation.id,
            pass.evidence_ids.iter().cloned(),
            format!(
                "{want_kind} passed (check_id={}, scope={:?}, rev={:?})",
                pass.record.check_id,
                pass.record.verification_scope,
                pass.record.workspace_revision
            ),
        );
    }

    if let Some((bad, bad_reason)) = last_bad {
        return EvalOutcome::err(
            obligation,
            bad_reason,
            format!(
                "{want_kind} check {} did not pass (reason={bad_reason:?}, exit={:?}, test_outcome={:?}, signal={:?}, cleanup_incomplete={}, proof_eligible={})",
                bad.record.check_id,
                bad.record.exit_code,
                bad.record.test_outcome,
                bad.record.signal,
                bad.record.cleanup_incomplete,
                bad.record.proof_eligible
            ),
        );
    }

    if !matching_any.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::UnknownOutcome,
            format!("{want_kind} check outcome is incomplete"),
        );
    }
    EvalOutcome::err(
        obligation,
        UnresolvedReason::MissingEvidence,
        format!("no passing {want_kind} check"),
    )
}

fn evaluate_check_expect_fail(
    obligation: &Obligation,
    verifier_kind: &str,
    expected_exit_codes: Option<&[i32]>,
    ctx: &CheckEvalCtx<'_>,
) -> EvalOutcome {
    let CheckEvalCtx {
        checks,
        foreign,
        workspace,
        mutated,
    } = *ctx;
    let want_kind = norm_token(verifier_kind);
    if want_kind.is_empty() || want_kind == "unknown" {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            "invalid verifier_kind in obligation".into(),
        );
    }

    if let Some(conflict) =
        conflicted_replay_for_obligation(obligation, &want_kind, checks, |s| s.is_proof_scope())
    {
        return conflict;
    }

    let mut admissible = Vec::new();
    let mut stale_seen = false;
    let mut unknown_seen = false;
    for c in checks {
        if !obligation.matches_check(&c.record) || norm_token(&c.record.verifier_kind) != want_kind
        {
            continue;
        }
        if !c.record.verification_scope.is_proof_scope() {
            continue;
        }
        match check_admissible_for_phase(&c.record, obligation.phase, workspace, mutated) {
            Ok(()) => admissible.push(c),
            Err(UnresolvedReason::StaleEvidence) => stale_seen = true,
            Err(_) => unknown_seen = true,
        }
    }
    if admissible.is_empty() {
        let foreign_match = foreign.iter().any(|rec| {
            obligation.matches_check(rec)
                && norm_token(&rec.verifier_kind) == want_kind
                && rec.verification_scope.is_proof_scope()
        });
        let reason = if stale_seen {
            UnresolvedReason::StaleEvidence
        } else if unknown_seen {
            UnresolvedReason::UnknownOutcome
        } else if foreign_match {
            UnresolvedReason::ForeignEvidenceIgnored
        } else {
            UnresolvedReason::MissingEvidence
        };
        return EvalOutcome::err(
            obligation,
            reason,
            format!(
                "no eligible expected-failure {want_kind} check for phase {:?}",
                obligation.phase
            ),
        );
    }

    admissible.sort_by(|a, b| check_order_key(&a.record).cmp(&check_order_key(&b.record)));
    let any_start_seq = admissible.iter().any(|c| c.record.start_seq.is_some());
    let mut last_match: Option<&CanonicalCheck> = None;
    let mut last_bad: Option<(&CanonicalCheck, UnresolvedReason)> = None;
    let mut bad_without_seq: Option<(&CanonicalCheck, UnresolvedReason)> = None;
    for c in &admissible {
        let r = &c.record;
        if !r.proof_eligible
            || !check_authorization_ok(r)
            || r.cleanup_incomplete
            || r.signal.is_some()
        {
            if r.check_seq.is_none() {
                bad_without_seq = Some((c, UnresolvedReason::UnknownOutcome));
            }
            last_bad = Some((c, UnresolvedReason::UnknownOutcome));
            continue;
        }
        match r.exit_code {
            Some(code) if is_expected_nonzero_exit(code, expected_exit_codes) => {
                if last_match.is_none_or(|prev| {
                    pass_rank_key(r, any_start_seq) >= pass_rank_key(&prev.record, any_start_seq)
                }) {
                    last_match = Some(c);
                }
            }
            Some(0) => {
                if r.check_seq.is_none() {
                    bad_without_seq = Some((c, UnresolvedReason::CheckFailed));
                }
                last_bad = Some((c, UnresolvedReason::CheckFailed));
            }
            _ => {
                if r.check_seq.is_none() {
                    bad_without_seq = Some((c, UnresolvedReason::UnknownOutcome));
                }
                last_bad = Some((c, UnresolvedReason::UnknownOutcome));
            }
        }
    }

    let effective_bad = bad_without_seq.or(last_bad);
    if let (Some(matched), Some((bad, bad_reason))) = (last_match, effective_bad) {
        if bad_check_blocks_pass(&matched.record, &bad.record, any_start_seq) {
            return EvalOutcome {
                satisfied: None,
                unresolved: Some(UnresolvedGoal {
                    obligation_id: obligation.id.clone(),
                    blocking: obligation.blocking,
                    reason: bad_reason,
                    detail: format!(
                        "{want_kind} check {} produced {:?} (exit={:?}) after expected failure {}",
                        bad.record.check_id,
                        bad_reason,
                        bad.record.exit_code,
                        matched.record.check_id
                    ),
                }),
                conflicts: vec![Conflict {
                    kind: ConflictKind::CheckFailedAfterPass,
                    obligation_id: obligation.id.clone(),
                    blocking: obligation.blocking,
                    detail: format!(
                        "check_id={} produced {:?} (exit={:?}) after expected failure {}",
                        bad.record.check_id,
                        bad_reason,
                        bad.record.exit_code,
                        matched.record.check_id
                    ),
                }],
            };
        }
    }

    if let Some(m) = last_match {
        return EvalOutcome::ok(
            &obligation.id,
            m.evidence_ids.iter().cloned(),
            format!(
                "{want_kind} failed as expected (check_id={}, exit_code={:?})",
                m.record.check_id, m.record.exit_code
            ),
        );
    }

    if let Some((bad, bad_reason)) = last_bad {
        return EvalOutcome::err(
            obligation,
            bad_reason,
            format!(
                "{want_kind} check {} did not produce an expected failure (exit={:?}, signal={:?})",
                bad.record.check_id, bad.record.exit_code, bad.record.signal
            ),
        );
    }

    EvalOutcome::err(
        obligation,
        UnresolvedReason::UnknownOutcome,
        format!("no genuine expected non-zero exit for {want_kind}"),
    )
}

struct LogEvalCtx<'a> {
    log_reads: &'a [LogReadRecord],
    foreign_logs: &'a [LogReadRecord],
    checks: &'a [CanonicalCheck],
    report_text: Option<&'a str>,
    workspace: &'a WorkspaceSnapshot,
    mutated: bool,
}

fn evaluate_log_fact(
    obligation: &Obligation,
    needle: &str,
    require_in_report: bool,
    source: Option<&SatisfiedGoal>,
    ctx: &LogEvalCtx<'_>,
) -> EvalOutcome {
    let LogEvalCtx {
        log_reads,
        foreign_logs,
        checks,
        report_text,
        workspace,
        mutated,
    } = *ctx;
    if needle.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            "empty needle in LogFact".into(),
        );
    }

    let bound = |c: &CanonicalCheck| {
        source.is_none_or(|goal| {
            !c.record.check_id.trim().is_empty()
                && goal
                    .evidence_ids
                    .iter()
                    .any(|id| c.evidence_ids.contains(id))
        })
    };
    let checks_by_id: BTreeMap<&str, &CanonicalCheck> = checks
        .iter()
        .filter(|c| bound(c) && !c.record.check_id.trim().is_empty())
        .map(|c| (c.record.check_id.trim(), c))
        .collect();

    let mut matched_ids = BTreeSet::new();
    let mut stale_match = false;
    for log in log_reads {
        if !log.excerpt.contains(needle) {
            continue;
        }
        let cid = log.check_id.trim();
        let Some(parent) = checks_by_id.get(cid) else {
            continue;
        };
        if parent.conflicted_replay
            || !parent.record.proof_eligible
            || !parent.record.verification_scope.is_proof_scope()
            || !check_authorization_ok(&parent.record)
            || parent.record.cleanup_incomplete
        {
            continue;
        }
        let parent_ok =
            check_admissible_for_phase(&parent.record, obligation.phase, workspace, mutated)
                .is_ok();
        let bound_to_parent =
            log.revision.is_some() && log.revision == parent.record.workspace_revision;
        let rev_ok = bound_to_parent
            && match obligation.phase {
                Phase::Baseline | Phase::PreEdit => {
                    log.freshness != Freshness::Unknown
                        && if let Some(m) = workspace.first_mutation_revision {
                            log.revision
                                .is_some_and(|r| r < m && r <= workspace.current_revision)
                        } else {
                            !mutated && log.revision == Some(0)
                        }
                }
                Phase::PostEdit => {
                    log.freshness == Freshness::Fresh
                        && log.revision == Some(workspace.current_revision)
                }
                Phase::Any => {
                    if mutated || workspace.current_revision > 0 {
                        log.freshness == Freshness::Fresh
                            && log.revision == Some(workspace.current_revision)
                    } else {
                        log.freshness == Freshness::Fresh && log.revision == Some(0)
                    }
                }
            };
        if parent_ok && rev_ok {
            if !log.evidence_id.trim().is_empty() {
                matched_ids.insert(log.evidence_id.clone());
            }
        } else {
            stale_match = true;
        }
    }

    if matched_ids.is_empty() {
        for c in checks {
            if !bound(c)
                || c.conflicted_replay
                || !c.record.proof_eligible
                || !c.record.verification_scope.is_proof_scope()
                || !check_authorization_ok(&c.record)
                || c.record.cleanup_incomplete
                || !c.record.output_tail.contains(needle)
            {
                continue;
            }
            if check_admissible_for_phase(&c.record, obligation.phase, workspace, mutated).is_ok() {
                matched_ids.extend(c.evidence_ids.iter().cloned());
            } else {
                stale_match = true;
            }
        }
    }

    if matched_ids.is_empty() {
        let foreign_match = foreign_logs.iter().any(|l| l.excerpt.contains(needle));
        let reason = if stale_match {
            UnresolvedReason::StaleEvidence
        } else if foreign_match {
            UnresolvedReason::ForeignEvidenceIgnored
        } else {
            UnresolvedReason::MissingEvidence
        };
        return EvalOutcome::err(
            obligation,
            reason,
            format!("needle '{needle}' not found in admissible log_reads/output_tail"),
        );
    }

    if require_in_report {
        let in_report = report_text.is_some_and(|text| text.contains(needle));
        if !in_report {
            return EvalOutcome::err(
                obligation,
                UnresolvedReason::ReportMismatch,
                format!("needle '{needle}' found in logs but missing from final report"),
            );
        }
    }

    EvalOutcome::ok(
        &obligation.id,
        matched_ids,
        format!("needle '{needle}' verified in tool log output"),
    )
}

fn current_review(
    r: &ReviewRecord,
    contract: &Contract,
    obligation: &Obligation,
    workspace: &WorkspaceSnapshot,
    mutated: bool,
) -> bool {
    let phase_ok = |evaluated_revision: u64| -> bool {
        match obligation.phase {
            Phase::Baseline | Phase::PreEdit => {
                if evaluated_revision > workspace.current_revision {
                    return false;
                }
                if let Some(first_mut) = workspace.first_mutation_revision {
                    evaluated_revision < first_mut
                } else {
                    !mutated && evaluated_revision == 0
                }
            }
            Phase::PostEdit => {
                (mutated || workspace.current_revision > 0)
                    && evaluated_revision == workspace.current_revision
            }
            Phase::Any => evaluated_revision == workspace.current_revision,
        }
    };

    phase_ok(r.evaluated_revision)
        && r.contract_revision == contract.revision
        && r.claim_digest == claim_digest(&obligation.kind)
}

fn evaluate_semantic_review(
    contract: &Contract,
    obligation: &Obligation,
    reviews: &[ReviewRecord],
    workspace: &WorkspaceSnapshot,
    mutated: bool,
) -> EvalOutcome {
    let mut matching: Vec<&ReviewRecord> = reviews
        .iter()
        .filter(|r| r.obligation_id == obligation.id)
        .collect();
    if matching.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::ReviewPending,
            "no review record for semantic obligation".into(),
        );
    }

    matching.retain(|r| scope_ids_match(contract, &r.task_id, &r.session_id));
    if matching.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::ForeignEvidenceIgnored,
            "matching review belongs to another task/session".into(),
        );
    }

    let mut current: Vec<&ReviewRecord> = matching
        .into_iter()
        .filter(|r| current_review(r, contract, obligation, workspace, mutated))
        .collect();
    if current.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::ReviewStale,
            format!(
                "reviews do not match phase {:?} at current_revision={}",
                obligation.phase, workspace.current_revision
            ),
        );
    }

    // Sort deterministically so conflict/failure reasons never depend on input order.
    current.sort_by(|a, b| {
        (a.reviewer_kind, a.verdict, &a.reason, &a.blockers).cmp(&(
            b.reviewer_kind,
            b.verdict,
            &b.reason,
            &b.blockers,
        ))
    });

    let mut conflicts = Vec::new();
    let has_pass = current.iter().any(|r| {
        r.verdict == ReviewVerdict::Pass && r.blockers.iter().all(|b| b.trim().is_empty())
    });
    let blocked_pass = current.iter().find(|r| {
        r.verdict == ReviewVerdict::Pass && r.blockers.iter().any(|b| !b.trim().is_empty())
    });
    let fail = current.iter().find(|r| r.verdict == ReviewVerdict::Fail);
    let has_inconclusive = current
        .iter()
        .any(|r| r.verdict == ReviewVerdict::Inconclusive);

    if let Some(bp) = blocked_pass {
        conflicts.push(Conflict {
            kind: ConflictKind::ConflictingReviews,
            obligation_id: obligation.id.clone(),
            blocking: obligation.blocking,
            detail: "Pass review carries non-empty blockers".into(),
        });
        return EvalOutcome {
            satisfied: None,
            unresolved: Some(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason: UnresolvedReason::ReviewFailed,
                detail: format!(
                    "review listed unresolved blockers: {}",
                    bp.blockers
                        .iter()
                        .filter(|b| !b.trim().is_empty())
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
            }),
            conflicts,
        };
    }

    if let Some(fail_rec) = fail {
        if has_pass {
            conflicts.push(Conflict {
                kind: ConflictKind::ConflictingReviews,
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                detail: "conflicting Pass and Fail reviews at current revision".into(),
            });
        }
        return EvalOutcome {
            satisfied: None,
            unresolved: Some(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason: UnresolvedReason::ReviewFailed,
                detail: if !fail_rec.reason.trim().is_empty() {
                    fail_rec.reason.clone()
                } else {
                    "reviewer rejected semantic obligation".into()
                },
            }),
            conflicts,
        };
    }

    if has_inconclusive {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::ReviewPending,
            if has_pass {
                "inconclusive review prevents accepting concurrent Pass review".into()
            } else {
                "review verdict is inconclusive".into()
            },
        );
    }

    if has_pass {
        let mut ids: Vec<String> = current
            .iter()
            .filter(|r| r.verdict == ReviewVerdict::Pass)
            .map(|r| format!("review:{:?}@rev{}", r.reviewer_kind, r.evaluated_revision))
            .collect();
        ids.sort();
        ids.dedup();
        return EvalOutcome::ok(
            &obligation.id,
            ids,
            format!(
                "semantic review passed at revision {}",
                workspace.current_revision
            ),
        );
    }

    EvalOutcome::err(
        obligation,
        UnresolvedReason::ReviewPending,
        "review verdict is inconclusive".into(),
    )
}

fn evaluate_report_consistency(
    obligation: &Obligation,
    required_facts: &[String],
    report_text: Option<&str>,
) -> EvalOutcome {
    let Some(report) = report_text else {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "final report_text missing".into(),
        );
    };
    let missing: Vec<&str> = required_facts
        .iter()
        .map(String::as_str)
        .filter(|fact| !fact.is_empty() && !report.contains(fact))
        .collect();
    if missing.is_empty() {
        EvalOutcome::ok(
            &obligation.id,
            Vec::<String>::new(),
            "report contains all required facts".into(),
        )
    } else {
        EvalOutcome::err(
            obligation,
            UnresolvedReason::ReportMismatch,
            format!("report missing facts: {}", missing.join(", ")),
        )
    }
}

/// Pure acceptance evaluation kernel entry point.
pub fn evaluate(
    contract: &Contract,
    evidence: &EvidenceStore,
    workspace: &WorkspaceSnapshot,
    reviews: &[ReviewRecord],
) -> AcceptanceVerdict {
    if let Err(detail) = validate_contract(&contract.obligations, &evidence.assumptions) {
        return AcceptanceVerdict {
            status: AcceptanceStatus::Rejected,
            proof_status: ProofStatus::Rejected,
            report_status: ReportStatus::NotApplicable,
            satisfied: vec![],
            contradictions: vec![],
            assumptions: canonical_assumptions(&evidence.assumptions),
            unresolved: vec![UnresolvedGoal {
                obligation_id: contract.contract_id.clone().into(),
                blocking: true,
                reason: UnresolvedReason::PolicyViolation,
                detail: detail.into(),
            }],
        };
    }
    let (checks, foreign_checks) = canonical_checks(contract, &evidence.checks);
    let (log_reads, foreign_logs) = canonical_log_reads(contract, &evidence.log_reads);
    let edits = canonical_edits(contract, &evidence.edit_summaries);
    let assumptions = canonical_assumptions(&evidence.assumptions);
    let mutated = workspace_mutated(workspace, &edits);

    let contract_ids_valid =
        !contract.task_id.trim().is_empty() && !contract.session_id.trim().is_empty();
    let mut obligations: Vec<&Obligation> = contract.obligations.iter().collect();
    // Resolve parent checks before dependent log facts, regardless of goal order.
    obligations.sort_by_key(|o| (matches!(o.kind, ObligationKind::LogFact { .. }), &o.id));
    let mut satisfied: Vec<SatisfiedGoal> = Vec::new();
    let mut unresolved = Vec::new();
    let mut contradictions = Vec::new();
    let mut report_consistent = 0usize;
    let mut report_incomplete = 0usize;
    let mut report_inconsistent = 0usize;
    let mut report_total = 0usize;

    let check_ctx = CheckEvalCtx {
        checks: &checks,
        foreign: &foreign_checks,
        workspace,
        mutated,
    };
    let log_ctx = LogEvalCtx {
        log_reads: &log_reads,
        foreign_logs: &foreign_logs,
        checks: &checks,
        report_text: evidence.report_text.as_deref(),
        workspace,
        mutated,
    };
    for obligation in obligations {
        let is_report_only = matches!(obligation.kind, ObligationKind::ReportConsistency { .. })
            && !obligation.blocking;
        if !contract_ids_valid {
            unresolved.push(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason: UnresolvedReason::PolicyViolation,
                detail: "contract missing non-empty task_id or session_id".into(),
            });
            continue;
        }
        let outcome = match &obligation.kind {
            ObligationKind::CheckPass {
                verifier_kind,
                required_scope,
                ..
            } => evaluate_check_pass(obligation, verifier_kind, *required_scope, &check_ctx),
            ObligationKind::CheckExpectFail {
                verifier_kind,
                expected_exit_codes,
                ..
            } => evaluate_check_expect_fail(
                obligation,
                verifier_kind,
                expected_exit_codes.as_deref(),
                &check_ctx,
            ),
            ObligationKind::WorkspaceNoMutation => {
                evaluate_no_mutation(contract, obligation, workspace, &edits)
            }
            ObligationKind::WorkspaceDiffScope {
                allowed_paths,
                forbidden_diff_patterns,
            } => evaluate_diff_scope(
                obligation,
                allowed_paths,
                forbidden_diff_patterns,
                workspace,
                &edits,
            ),
            ObligationKind::LogFact {
                needle,
                require_in_report,
                source_goal_id,
            } => {
                let source = source_goal_id
                    .as_ref()
                    .and_then(|id| satisfied.iter().find(|g| &g.obligation_id == id));
                if source_goal_id.is_some() && source.is_none() {
                    EvalOutcome::err(
                        obligation,
                        UnresolvedReason::MissingEvidence,
                        "source check not satisfied".into(),
                    )
                } else {
                    evaluate_log_fact(obligation, needle, *require_in_report, source, &log_ctx)
                }
            }
            ObligationKind::SemanticReview { .. } => {
                evaluate_semantic_review(contract, obligation, reviews, workspace, mutated)
            }
            ObligationKind::ReportConsistency { required_facts } => evaluate_report_consistency(
                obligation,
                required_facts,
                evidence.report_text.as_deref(),
            ),
        };

        contradictions.extend(outcome.conflicts);

        // Invariant 5: a positive in-session ReviewRecord on a deterministic
        // obligation can never override a failed or stale deterministic check/policy.
        if !matches!(
            obligation.kind,
            ObligationKind::SemanticReview { .. } | ObligationKind::ReportConsistency { .. }
        ) {
            if let Some(ref unres) = outcome.unresolved {
                let review_claims_pass = reviews.iter().any(|r| {
                    scope_ids_match(contract, &r.task_id, &r.session_id)
                        && r.obligation_id == obligation.id
                        && r.verdict == ReviewVerdict::Pass
                        && r.blockers.iter().all(|b| b.trim().is_empty())
                        && current_review(r, contract, obligation, workspace, mutated)
                });
                if review_claims_pass
                    && matches!(
                        unres.reason,
                        UnresolvedReason::CheckFailed | UnresolvedReason::PolicyViolation
                    )
                {
                    contradictions.push(Conflict {
                        kind: ConflictKind::ReviewPassOverFailedCheck,
                        obligation_id: obligation.id.clone(),
                        blocking: obligation.blocking,
                        detail: format!(
                            "review claimed Pass while deterministic obligation is {:?}",
                            unres.reason
                        ),
                    });
                }
            }
        }

        if is_report_only {
            report_total += 1;
            if outcome.satisfied.is_some() {
                report_consistent += 1;
            } else if let Some(ref unres) = outcome.unresolved {
                if unres.reason == UnresolvedReason::MissingEvidence {
                    report_incomplete += 1;
                } else {
                    report_inconsistent += 1;
                }
            }
        }

        if let Some(sat) = outcome.satisfied {
            satisfied.push(sat);
        }
        if let Some(unres) = outcome.unresolved {
            unresolved.push(unres);
        }
    }

    let report_status = if report_total == 0 {
        ReportStatus::NotApplicable
    } else if report_inconsistent > 0 {
        ReportStatus::Inconsistent
    } else if report_incomplete > 0 {
        ReportStatus::Incomplete
    } else if report_consistent == report_total {
        ReportStatus::Consistent
    } else {
        ReportStatus::Incomplete
    };

    let blocking_ids: BTreeSet<GoalId> = contract
        .obligations
        .iter()
        .filter(|o| o.blocking)
        .map(|o| o.id.clone())
        .collect();
    let mut parent_to_blocking_dependents: BTreeMap<GoalId, BTreeSet<GoalId>> = BTreeMap::new();
    let mut nonblocking_log_dependents: BTreeMap<GoalId, BTreeSet<GoalId>> = BTreeMap::new();
    for o in &contract.obligations {
        if let ObligationKind::LogFact {
            source_goal_id: Some(parent_id),
            ..
        } = &o.kind
        {
            if o.blocking {
                parent_to_blocking_dependents
                    .entry(parent_id.clone())
                    .or_default()
                    .insert(o.id.clone());
            } else {
                nonblocking_log_dependents
                    .entry(parent_id.clone())
                    .or_default()
                    .insert(o.id.clone());
            }
        }
    }
    let unverified_affected: BTreeSet<GoalId> = assumptions
        .iter()
        .filter(|a| a.status == AssumptionStatus::Unverified)
        .flat_map(|a| a.affects_obligations.iter().cloned())
        .collect();
    let mut blocking_assumptions: BTreeSet<GoalId> = unverified_affected
        .iter()
        .filter(|id| blocking_ids.contains(*id))
        .cloned()
        .collect();
    let mut transitive_blocked: BTreeMap<GoalId, GoalId> = BTreeMap::new();
    for affected_parent in &unverified_affected {
        if let Some(dependents) = parent_to_blocking_dependents.get(affected_parent) {
            for dep in dependents {
                blocking_assumptions.insert(dep.clone());
                transitive_blocked
                    .entry(dep.clone())
                    .or_insert_with(|| affected_parent.clone());
            }
        }
    }

    let existing_unresolved: BTreeSet<GoalId> =
        unresolved.iter().map(|u| u.obligation_id.clone()).collect();
    for id in &blocking_assumptions {
        if !existing_unresolved.contains(id) {
            satisfied.retain(|s| &s.obligation_id != id);
            let detail = match transitive_blocked.get(id) {
                Some(parent) => {
                    format!("source obligation '{parent}' affected by unverified assumption")
                }
                None => "affected by unverified assumption".into(),
            };
            unresolved.push(UnresolvedGoal {
                obligation_id: id.clone(),
                blocking: true,
                reason: UnresolvedReason::BlockedByAssumption,
                detail,
            });
        }
    }
    for affected_parent in &unverified_affected {
        if let Some(deps) = nonblocking_log_dependents.get(affected_parent) {
            for dep in deps {
                if !existing_unresolved.contains(dep) {
                    satisfied.retain(|s| &s.obligation_id != dep);
                    unresolved.push(UnresolvedGoal {
                        obligation_id: dep.clone(),
                        blocking: false,
                        reason: UnresolvedReason::BlockedByAssumption,
                        detail: format!(
                            "source obligation '{affected_parent}' affected by unverified assumption"
                        ),
                    });
                }
            }
        }
    }

    satisfied.sort_by(|a, b| a.obligation_id.cmp(&b.obligation_id));
    unresolved.sort_by(|a, b| {
        (&a.obligation_id, a.blocking, a.reason, &a.detail).cmp(&(
            &b.obligation_id,
            b.blocking,
            b.reason,
            &b.detail,
        ))
    });
    unresolved.dedup();
    contradictions.sort_by(|a, b| {
        (a.kind, &a.obligation_id, &a.detail).cmp(&(b.kind, &b.obligation_id, &b.detail))
    });
    contradictions.dedup();

    let has_blocking_rejection = unresolved
        .iter()
        .any(|u| u.blocking && u.reason.is_hard_rejection())
        || contradictions.iter().any(|c| c.blocking);
    let has_blocking_assumption = !blocking_assumptions.is_empty();
    let satisfied_ids: BTreeSet<GoalId> =
        satisfied.iter().map(|s| s.obligation_id.clone()).collect();
    let all_blocking_satisfied = blocking_ids.iter().all(|id| satisfied_ids.contains(id));
    let has_blocking_unresolved = unresolved.iter().any(|u| u.blocking);

    let proof_status = if has_blocking_rejection {
        ProofStatus::Rejected
    } else if has_blocking_assumption {
        ProofStatus::Blocked
    } else if has_blocking_unresolved || !all_blocking_satisfied {
        ProofStatus::Incomplete
    } else {
        ProofStatus::Accepted
    };

    let status = match proof_status {
        ProofStatus::Accepted => AcceptanceStatus::Accepted,
        ProofStatus::Incomplete => AcceptanceStatus::Incomplete,
        ProofStatus::Rejected => AcceptanceStatus::Rejected,
        ProofStatus::Blocked => AcceptanceStatus::Blocked,
    };

    AcceptanceVerdict {
        status,
        proof_status,
        report_status,
        satisfied,
        unresolved,
        contradictions,
        assumptions,
    }
}
