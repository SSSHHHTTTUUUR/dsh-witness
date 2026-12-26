//! Zero-dependency deterministic property-based tests for all 10 mandatory
//! invariants of `witness-core`.
//!
//! `proptest` is not present in `Cargo.lock`, so this module uses a fixed-seed
//! xorshift64 PRNG and runs >= 1,000 generated cases per invariant family.

use witness_core::{
    claim_digest, evaluate, AcceptanceStatus, Assumption, AssumptionStatus, CheckRecord,
    ConflictKind, Contract, EditSummaryRecord, EvidencePhase, EvidenceStore, FileDiffExcerpt,
    Freshness, GoalId, LogReadRecord, Obligation, ObligationKind, ObligationOrigin, Phase,
    ProofStatus, ReportStatus, RequiredScope, ReviewRecord, ReviewVerdict, ReviewerKind, TaskMode,
    TestOutcome, UnresolvedReason, VerificationScope, WorkspaceSnapshot, MAX_FORBIDDEN_PATTERNS,
};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.range(i + 1);
            items.swap(i, j);
        }
    }
}

const CASES: usize = 1_200;

fn base_contract(task_mode: TaskMode, obligations: Vec<Obligation>) -> Contract {
    Contract {
        version: 1,
        contract_id: "prop-contract".into(),
        revision: 1,
        hash: "prop-hash".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        task_mode,
        obligations,
    }
}

fn rand_scope(rng: &mut Rng) -> VerificationScope {
    match rng.range(11) {
        0 => VerificationScope::Full,
        1 => VerificationScope::Filtered,
        2 => VerificationScope::Lint,
        3 => VerificationScope::Build,
        4 => VerificationScope::Compile,
        5 => VerificationScope::Typecheck,
        6 => VerificationScope::NonProof,
        7 => VerificationScope::CompileOnly,
        8 => VerificationScope::Format,
        9 => VerificationScope::Diff,
        _ => VerificationScope::Unknown,
    }
}

fn rand_required_scope(rng: &mut Rng) -> RequiredScope {
    match rng.range(9) {
        0 => RequiredScope::Full,
        1 => RequiredScope::Filtered,
        2 => RequiredScope::Lint,
        3 => RequiredScope::Build,
        4 => RequiredScope::Compile,
        5 => RequiredScope::Typecheck,
        6 => RequiredScope::Format,
        7 => RequiredScope::Diff,
        _ => RequiredScope::Any,
    }
}

fn rand_kind(rng: &mut Rng) -> &'static str {
    match rng.range(5) {
        0 => "test",
        1 => "lint",
        2 => "build",
        3 => "compile",
        _ => "unknown",
    }
}

fn rand_phase(rng: &mut Rng) -> Phase {
    match rng.range(4) {
        0 => Phase::Baseline,
        1 => Phase::PreEdit,
        2 => Phase::PostEdit,
        _ => Phase::Any,
    }
}

fn rand_check(rng: &mut Rng, idx: usize, max_rev: u64) -> CheckRecord {
    let rev = rng.range((max_rev + 2) as usize) as u64;
    let start_rev = if rng.bool() {
        rev
    } else {
        rng.range((rev + 1) as usize) as u64
    };
    let exit_code = match rng.range(7) {
        0 => Some(0),
        1 => Some(1),
        2 => Some(101),
        3 => Some(124),
        4 => Some(137),
        5 => Some(2),
        _ => None,
    };
    let signal = if rng.range(6) == 0 {
        Some("SIGTERM".into())
    } else {
        None
    };
    let freshness = match rng.range(3) {
        0 => Freshness::Fresh,
        1 => Freshness::Stale,
        _ => Freshness::Unknown,
    };
    let test_outcome = match rng.range(4) {
        0 => TestOutcome::NonZero,
        1 => TestOutcome::Zero,
        2 => TestOutcome::NotApplicable,
        _ => TestOutcome::Unknown,
    };
    let task_id = if rng.range(5) == 0 {
        "task-foreign"
    } else {
        "task-1"
    };
    let session_id = if rng.range(5) == 0 {
        "sess-foreign"
    } else {
        "sess-1"
    };
    CheckRecord {
        evidence_id: format!("e-{idx}-{}", rng.range(4)),
        check_id: format!("chk-{}", rng.range(5)),
        task_id: task_id.into(),
        session_id: session_id.into(),
        verifier_kind: rand_kind(rng).into(),
        verification_scope: rand_scope(rng),
        proof_eligible: rng.range(4) != 0,
        exit_code,
        signal,
        freshness,
        invocation: Default::default(),
        test_outcome,
        phase: if rng.bool() {
            EvidencePhase::Current
        } else {
            EvidencePhase::PreEdit
        },
        start_revision: Some(start_rev),
        end_revision: Some(rev),
        workspace_revision: Some(rev),
        output_tail: if rng.bool() {
            "EARLY_MARKER=OK".into()
        } else {
            "noise".into()
        },
        cleanup_incomplete: rng.range(8) == 0,
        start_seq: None,
        check_seq: Some((rng.range(8) + 1) as u64),
        authorization: if rng.range(8) == 0 {
            Some("denied".into())
        } else {
            Some("allowed".into())
        },
    }
}

fn rand_workspace(rng: &mut Rng) -> WorkspaceSnapshot {
    let current_revision = rng.range(3) as u64;
    let first_mutation_revision = if current_revision > 0 && rng.range(4) != 0 {
        Some((rng.range(current_revision as usize) + 1) as u64)
    } else {
        None
    };
    let changed_files: Vec<String> = match rng.range(4) {
        0 => vec![],
        1 => vec!["src/lib.rs".into()],
        2 => vec!["src/lib.rs".into(), "Cargo.toml".into()],
        _ => vec!["../escape.rs".into()],
    };
    let diff_excerpts = if changed_files.is_empty() || rng.range(4) == 0 {
        vec![]
    } else {
        changed_files
            .iter()
            .map(|p| FileDiffExcerpt {
                path: p.clone(),
                excerpt: if rng.range(4) == 0 {
                    "#[allow(clippy::needless_return)]".into()
                } else {
                    "+ if value < 0 { 0 } else { value }".into()
                },
            })
            .collect()
    };
    let has_git = rng.bool();
    let baseline_digest = if rng.range(5) == 0 {
        None
    } else {
        Some("sha256:base".into())
    };
    let current_digest = if rng.range(5) == 0 {
        None
    } else if changed_files.is_empty() && rng.bool() {
        Some("sha256:base".into())
    } else {
        Some("sha256:curr".into())
    };
    WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision,
        first_mutation_revision,
        has_git,
        baseline_digest,
        current_digest,
        changed_files,
        diff_excerpts,
    }
}

fn rand_contract(rng: &mut Rng) -> Contract {
    let mode = match rng.range(3) {
        0 => TaskMode::Fix,
        1 => TaskMode::DiagnoseReadOnly,
        _ => TaskMode::Research,
    };
    let mut obs = Vec::new();
    let count = 1 + rng.range(5);
    for i in 0..count {
        let kind = match rng.range(7) {
            0 => ObligationKind::CheckPass {
                matcher: None,
                verifier_kind: rand_kind(rng).into(),
                required_scope: rand_required_scope(rng),
                require_non_zero_tests: rng.bool(),
            },
            1 => ObligationKind::CheckExpectFail {
                matcher: None,
                verifier_kind: rand_kind(rng).into(),
                expected_exit_codes: if rng.bool() { Some(vec![1, 101]) } else { None },
            },
            2 => ObligationKind::WorkspaceNoMutation,
            3 => ObligationKind::WorkspaceDiffScope {
                allowed_paths: vec!["src/lib.rs".into()],
                forbidden_diff_patterns: vec![r"#!?\[allow".into()],
            },
            4 => ObligationKind::LogFact {
                source_goal_id: None,
                needle: "EARLY_MARKER=OK".into(),
                require_in_report: rng.bool(),
            },
            5 => ObligationKind::SemanticReview {
                claim: "Minimal targeted fix".into(),
            },
            _ => ObligationKind::ReportConsistency {
                required_facts: vec!["FACT_A".into()],
            },
        };
        let blocking =
            !matches!(kind, ObligationKind::ReportConsistency { .. }) || rng.range(6) == 0;
        obs.push(Obligation {
            id: GoalId::from(format!("g{i}")),
            origin: ObligationOrigin::User,
            blocking,
            phase: rand_phase(rng),
            kind,
        });
    }
    base_contract(mode, obs)
}

fn rand_reviews(rng: &mut Rng, contract: &Contract, max_rev: u64) -> Vec<ReviewRecord> {
    let mut out = Vec::new();
    for o in &contract.obligations {
        if rng.bool() {
            out.push(ReviewRecord {
                obligation_id: o.id.clone(),
                contract_revision: 1,
                claim_digest: claim_digest(&o.kind),
                task_id: contract.task_id.clone(),
                session_id: contract.session_id.clone(),
                reviewer_kind: if rng.bool() {
                    ReviewerKind::Jev
                } else {
                    ReviewerKind::IndependentSubagent
                },
                evaluated_revision: rng.range((max_rev + 2) as usize) as u64,
                verdict: match rng.range(3) {
                    0 => ReviewVerdict::Pass,
                    1 => ReviewVerdict::Fail,
                    _ => ReviewVerdict::Inconclusive,
                },
                reason: "prop-review".into(),
                blockers: vec![],
            });
        }
    }
    out
}

fn rand_evidence(rng: &mut Rng, contract: &Contract, max_rev: u64) -> EvidenceStore {
    let num_checks = rng.range(8);
    let checks = (0..num_checks)
        .map(|i| rand_check(rng, i, max_rev))
        .collect();
    let log_reads = if rng.bool() {
        vec![LogReadRecord {
            evidence_id: "l1".into(),
            check_id: "chk-0".into(),
            task_id: if rng.range(4) == 0 {
                "other".into()
            } else {
                "task-1".into()
            },
            session_id: "sess-1".into(),
            excerpt: if rng.bool() {
                "EARLY_MARKER=OK".into()
            } else {
                "other".into()
            },
            revision: Some(rng.range((max_rev + 1) as usize) as u64),
            freshness: if rng.bool() {
                Freshness::Fresh
            } else {
                Freshness::Stale
            },
        }]
    } else {
        vec![]
    };
    let edit_summaries = if rng.range(3) == 0 {
        vec![EditSummaryRecord {
            evidence_id: "ed-1".into(),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            changed_files: vec!["src/lib.rs".into()],
            excerpt: "+ 0".into(),
            revision: Some(1),
        }]
    } else {
        vec![]
    };
    let assumptions = if rng.range(4) == 0 && !contract.obligations.is_empty() {
        let target = &contract.obligations[rng.range(contract.obligations.len())];
        vec![Assumption {
            id: "a1".into(),
            claim: "env dep missing".into(),
            affects_obligations: vec![target.id.clone()],
            status: AssumptionStatus::Unverified,
            reason: "offline".into(),
        }]
    } else {
        vec![]
    };
    EvidenceStore {
        checks,
        log_reads,
        edit_summaries,
        unstructured: vec![],
        report_text: match rng.range(3) {
            0 => None,
            1 => Some("FACT_A EARLY_MARKER=OK".into()),
            _ => Some("missing".into()),
        },
        assumptions,
    }
}

#[test]
fn prop_inv1_inv2_inv9_determinism_completeness_and_idempotency() {
    let mut rng = Rng(0xA11E_57C0_DE01_0001);
    for case in 0..CASES {
        let mut contract = rand_contract(&mut rng);
        let ws = rand_workspace(&mut rng);
        let evidence = rand_evidence(&mut rng, &contract, ws.current_revision);
        let reviews = rand_reviews(&mut rng, &contract, ws.current_revision);

        let v1 = evaluate(&contract, &evidence, &ws, &reviews);
        let v2 = evaluate(&contract, &evidence, &ws, &reviews);
        assert_eq!(v1, v2, "non-deterministic verdict on case {case}");

        // Shuffled + duplicated replay must yield the exact same verdict.
        let mut dup_evidence = evidence.clone();
        let extra_checks = dup_evidence.checks.clone();
        dup_evidence.checks.extend(extra_checks);
        rng.shuffle(&mut dup_evidence.checks);
        let extra_logs = dup_evidence.log_reads.clone();
        dup_evidence.log_reads.extend(extra_logs);
        rng.shuffle(&mut dup_evidence.log_reads);
        let extra_edits = dup_evidence.edit_summaries.clone();
        dup_evidence.edit_summaries.extend(extra_edits);
        rng.shuffle(&mut dup_evidence.edit_summaries);
        let mut dup_reviews = reviews.clone();
        dup_reviews.extend(reviews.clone());
        rng.shuffle(&mut dup_reviews);
        rng.shuffle(&mut contract.obligations);

        let v3 = evaluate(&contract, &dup_evidence, &ws, &dup_reviews);
        assert_eq!(
            v1, v3,
            "duplicate/shuffled replay changed verdict on case {case}"
        );

        // Completeness invariant (Invariant 2).
        if v1.status == AcceptanceStatus::Accepted {
            assert_eq!(v1.proof_status, ProofStatus::Accepted);
            for o in contract.obligations.iter().filter(|o| o.blocking) {
                assert!(
                    v1.satisfied.iter().any(|s| s.obligation_id == o.id),
                    "Accepted with unsatisfied blocking goal {} on case {case}",
                    o.id
                );
            }
            assert!(
                v1.contradictions.iter().all(|c| !c.blocking),
                "Accepted with blocking contradiction on case {case}"
            );
            assert!(
                !v1.assumptions.iter().any(|a| {
                    a.status == AssumptionStatus::Unverified
                        && a.affects_obligations.iter().any(|id| {
                            contract
                                .obligations
                                .iter()
                                .any(|o| o.blocking && &o.id == id)
                        })
                }),
                "Accepted with unverified blocking assumption on case {case}"
            );
        }
    }
}

#[test]
fn prop_inv3_freshness_and_phase_isolation() {
    let mut rng = Rng(0xA11E_57C0_DE02_0002);
    for case in 0..CASES {
        let current_rev = 1 + rng.range(4) as u64;
        let first_mut = 1 + rng.range(current_rev as usize) as u64;
        let ws = WorkspaceSnapshot {
            changed_files_complete: true,
            diff_scan_complete: true,
            current_revision: current_rev,
            first_mutation_revision: Some(first_mut),
            has_git: true,
            baseline_digest: None,
            current_digest: None,
            changed_files: vec!["src/lib.rs".into()],
            diff_excerpts: vec![],
        };
        let contract = base_contract(
            TaskMode::Fix,
            vec![
                Obligation {
                    id: "post".into(),
                    origin: ObligationOrigin::User,
                    blocking: true,
                    phase: Phase::PostEdit,
                    kind: ObligationKind::CheckPass {
                        matcher: None,
                        verifier_kind: "test".into(),
                        required_scope: RequiredScope::Full,
                        require_non_zero_tests: true,
                    },
                },
                Obligation {
                    id: "pre".into(),
                    origin: ObligationOrigin::User,
                    blocking: true,
                    phase: Phase::PreEdit,
                    kind: ObligationKind::CheckExpectFail {
                        matcher: None,
                        verifier_kind: "lint".into(),
                        expected_exit_codes: Some(vec![101]),
                    },
                },
            ],
        );
        // Only stale/pre-edit test checks and post-edit lint checks.
        let post_rev = rng.range(current_rev as usize) as u64;
        let pre_rev = first_mut + rng.range(2) as u64;
        let ev = EvidenceStore {
            checks: vec![
                CheckRecord {
                    evidence_id: "e-post".into(),
                    check_id: "c-post".into(),
                    task_id: "task-1".into(),
                    session_id: "sess-1".into(),
                    verifier_kind: "test".into(),
                    verification_scope: VerificationScope::Full,
                    proof_eligible: true,
                    exit_code: Some(0),
                    signal: None,
                    freshness: if rng.bool() {
                        Freshness::Stale
                    } else {
                        Freshness::Fresh
                    },
                    invocation: Default::default(),
                    test_outcome: TestOutcome::NonZero,
                    phase: if rng.bool() {
                        EvidencePhase::PreEdit
                    } else {
                        EvidencePhase::Current
                    },
                    start_revision: Some(post_rev),
                    end_revision: Some(post_rev),
                    workspace_revision: Some(post_rev),
                    output_tail: "ok".into(),
                    cleanup_incomplete: false,
                    start_seq: None,
                    check_seq: Some(1),
                    authorization: Some("allowed".into()),
                },
                CheckRecord {
                    evidence_id: "e-pre".into(),
                    check_id: "c-pre".into(),
                    task_id: "task-1".into(),
                    session_id: "sess-1".into(),
                    verifier_kind: "lint".into(),
                    verification_scope: VerificationScope::Lint,
                    proof_eligible: true,
                    exit_code: Some(101),
                    signal: None,
                    freshness: Freshness::Fresh,
                    invocation: Default::default(),
                    test_outcome: TestOutcome::NonZero,
                    phase: EvidencePhase::PreEdit,
                    start_revision: Some(pre_rev),
                    end_revision: Some(pre_rev),
                    workspace_revision: Some(pre_rev),
                    output_tail: "err".into(),
                    cleanup_incomplete: false,
                    start_seq: None,
                    check_seq: Some(2),
                    authorization: Some("allowed".into()),
                },
            ],
            ..Default::default()
        };
        let v = evaluate(&contract, &ev, &ws, &[]);
        assert_ne!(
            v.status,
            AcceptanceStatus::Accepted,
            "phase/freshness violation accepted on case {case}"
        );
        assert!(v
            .unresolved
            .iter()
            .any(|u| u.obligation_id.as_str() == "post"));
        assert!(v
            .unresolved
            .iter()
            .any(|u| u.obligation_id.as_str() == "pre"));
    }
}

#[test]
fn prop_inv4_fail_closed_check_outcomes_and_scopes() {
    let mut rng = Rng(0xA11E_57C0_DE04_0004);
    for case in 0..CASES {
        let ws = WorkspaceSnapshot {
            changed_files_complete: true,
            diff_scan_complete: true,
            current_revision: 1,
            first_mutation_revision: Some(1),
            has_git: true,
            baseline_digest: None,
            current_digest: None,
            changed_files: vec!["src/lib.rs".into()],
            diff_excerpts: vec![],
        };
        let contract = base_contract(
            TaskMode::Fix,
            vec![Obligation {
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
        );
        let mut chk = rand_check(&mut rng, 0, 1);
        chk.task_id = "task-1".into();
        chk.session_id = "sess-1".into();
        chk.freshness = Freshness::Fresh;
        chk.phase = EvidencePhase::Current;
        chk.start_revision = Some(1);
        chk.end_revision = Some(1);
        chk.workspace_revision = Some(1);
        let must_pass = chk.proof_eligible
            && chk.authorization.as_deref() == Some("allowed")
            && chk.verifier_kind == "test"
            && chk.verification_scope == VerificationScope::Full
            && chk.exit_code == Some(0)
            && chk.signal.is_none()
            && chk.test_outcome == TestOutcome::NonZero
            && !chk.cleanup_incomplete;
        let v = evaluate(
            &contract,
            &EvidenceStore {
                checks: vec![chk],
                ..Default::default()
            },
            &ws,
            &[],
        );
        assert_eq!(
            v.status == AcceptanceStatus::Accepted,
            must_pass,
            "CheckPass fail-closed mismatch on case {case}: {v:?}"
        );

        // CheckExpectFail must reject exit 0, 124, >=128, signals, cleanup_incomplete.
        let exp_contract = base_contract(
            TaskMode::DiagnoseReadOnly,
            vec![Obligation {
                id: "exp".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::Any,
                kind: ObligationKind::CheckExpectFail {
                    matcher: None,
                    verifier_kind: "test".into(),
                    expected_exit_codes: None,
                },
            }],
        );
        let mut bad_fail = rand_check(&mut rng, 1, 0);
        bad_fail.task_id = "task-1".into();
        bad_fail.session_id = "sess-1".into();
        bad_fail.verifier_kind = "test".into();
        bad_fail.verification_scope = VerificationScope::Filtered;
        bad_fail.freshness = Freshness::Fresh;
        bad_fail.phase = EvidencePhase::Current;
        bad_fail.start_revision = Some(0);
        bad_fail.end_revision = Some(0);
        bad_fail.workspace_revision = Some(0);
        let exp_ok = bad_fail.proof_eligible
            && bad_fail.authorization.as_deref() == Some("allowed")
            && !bad_fail.cleanup_incomplete
            && bad_fail.signal.is_none()
            && matches!(bad_fail.exit_code, Some(c) if c > 0 && c < 128 && c != 124);
        let exp_ws = WorkspaceSnapshot {
            changed_files_complete: true,
            diff_scan_complete: true,
            current_revision: 0,
            first_mutation_revision: None,
            has_git: true,
            baseline_digest: None,
            current_digest: None,
            changed_files: vec![],
            diff_excerpts: vec![],
        };
        let ve = evaluate(
            &exp_contract,
            &EvidenceStore {
                checks: vec![bad_fail],
                ..Default::default()
            },
            &exp_ws,
            &[],
        );
        assert_eq!(
            ve.status == AcceptanceStatus::Accepted,
            exp_ok,
            "CheckExpectFail mismatch on case {case}: {ve:?}"
        );
    }
}

#[test]
fn prop_inv5_inv6_inv7_inv8_inv10_reviews_report_assumptions_and_decoupling() {
    let mut rng = Rng(0xA11E_57C0_DE05_0005);
    for case in 0..CASES {
        let rev = 1 + rng.range(3) as u64;
        let ws = WorkspaceSnapshot {
            changed_files_complete: true,
            diff_scan_complete: true,
            current_revision: rev,
            first_mutation_revision: Some(1),
            has_git: true,
            baseline_digest: None,
            current_digest: None,
            changed_files: vec!["src/lib.rs".into()],
            diff_excerpts: vec![FileDiffExcerpt {
                path: "src/lib.rs".into(),
                excerpt: "+ 0".into(),
            }],
        };
        // Invariant 5: Pass review can never override failed/stale check.
        let det_contract = base_contract(
            TaskMode::Fix,
            vec![Obligation {
                id: "chk".into(),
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
        );
        let review_pass = vec![ReviewRecord {
            obligation_id: "chk".into(),
            contract_revision: 1,
            claim_digest: claim_digest(&det_contract.obligations[0].kind),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            reviewer_kind: if rng.bool() {
                ReviewerKind::Jev
            } else {
                ReviewerKind::IndependentSubagent
            },
            evaluated_revision: rev,
            verdict: ReviewVerdict::Pass,
            reason: "looks good".into(),
            blockers: vec![],
        }];
        let failing_or_stale = CheckRecord {
            evidence_id: "e1".into(),
            check_id: "c1".into(),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            verifier_kind: "test".into(),
            verification_scope: VerificationScope::Full,
            proof_eligible: true,
            exit_code: Some(if rng.bool() { 1 } else { 0 }),
            signal: None,
            freshness: if rng.bool() {
                Freshness::Stale
            } else {
                Freshness::Fresh
            },
            invocation: Default::default(),
            test_outcome: TestOutcome::NonZero,
            phase: EvidencePhase::Current,
            start_revision: Some(if rng.bool() { rev - 1 } else { rev }),
            end_revision: Some(if rng.bool() { rev - 1 } else { rev }),
            workspace_revision: Some(rev - 1),
            output_tail: "ALL TESTS PASSED".into(),
            cleanup_incomplete: false,
            start_seq: None,
            check_seq: Some(1),
            authorization: Some("allowed".into()),
        };
        let v5 = evaluate(
            &det_contract,
            &EvidenceStore {
                checks: vec![failing_or_stale],
                report_text: Some("All checks passed! 100% verified!".into()),
                ..Default::default()
            },
            &ws,
            &review_pass,
        );
        assert_eq!(v5.status, AcceptanceStatus::Incomplete, "case {case}");
        assert!(v5.contradictions.is_empty());
        assert!(matches!(
            v5.unresolved[0].reason,
            UnresolvedReason::StaleEvidence | UnresolvedReason::UnknownOutcome
        ));

        // Invariant 6: Stale SemanticReview cannot accept.
        let sem_contract = base_contract(
            TaskMode::Fix,
            vec![Obligation {
                id: "sem".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::PostEdit,
                kind: ObligationKind::SemanticReview {
                    claim: "API unchanged".into(),
                },
            }],
        );
        let stale_rev = rng.range(rev as usize) as u64;
        let v6 = evaluate(
            &sem_contract,
            &EvidenceStore {
                report_text: Some("API unchanged".into()),
                ..Default::default()
            },
            &ws,
            &[ReviewRecord {
                obligation_id: "sem".into(),
                contract_revision: 1,
                claim_digest: claim_digest(&sem_contract.obligations[0].kind),
                task_id: "task-1".into(),
                session_id: "sess-1".into(),
                reviewer_kind: ReviewerKind::Jev,
                evaluated_revision: stale_rev,
                verdict: ReviewVerdict::Pass,
                reason: "ok".into(),
                blockers: vec![],
            }],
        );
        assert_eq!(v6.status, AcceptanceStatus::Incomplete, "case {case}");
        assert!(v6
            .unresolved
            .iter()
            .any(|u| u.reason == UnresolvedReason::ReviewStale));

        // Invariant 7: Untrusted report_text alone never satisfies engineering obligations.
        let eng_contract = base_contract(
            TaskMode::DiagnoseReadOnly,
            vec![
                Obligation {
                    id: "c".into(),
                    origin: ObligationOrigin::User,
                    blocking: true,
                    phase: Phase::Any,
                    kind: ObligationKind::CheckPass {
                        matcher: None,
                        verifier_kind: "test".into(),
                        required_scope: RequiredScope::Filtered,
                        require_non_zero_tests: true,
                    },
                },
                Obligation {
                    id: "f".into(),
                    origin: ObligationOrigin::User,
                    blocking: true,
                    phase: Phase::Any,
                    kind: ObligationKind::LogFact {
                        source_goal_id: None,
                        needle: "SECRET_MARKER".into(),
                        require_in_report: true,
                    },
                },
            ],
        );
        let v7 = evaluate(
            &eng_contract,
            &EvidenceStore {
                report_text: Some("SECRET_MARKER tests passed exit 0".into()),
                ..Default::default()
            },
            &WorkspaceSnapshot {
                changed_files_complete: true,
                diff_scan_complete: true,
                current_revision: 0,
                first_mutation_revision: None,
                has_git: false,
                baseline_digest: None,
                current_digest: None,
                changed_files: vec![],
                diff_excerpts: vec![],
            },
            &[],
        );
        assert_ne!(v7.status, AcceptanceStatus::Accepted, "case {case}");

        // Invariant 8 & 10: Assumption produces Blocked; ReportConsistency is decoupled.
        let dec_contract = base_contract(
            TaskMode::Fix,
            vec![
                Obligation {
                    id: "pass".into(),
                    origin: ObligationOrigin::User,
                    blocking: true,
                    phase: Phase::PostEdit,
                    kind: ObligationKind::CheckPass {
                        matcher: None,
                        verifier_kind: "test".into(),
                        required_scope: RequiredScope::Full,
                        require_non_zero_tests: true,
                    },
                },
                Obligation::report_consistency(
                    "rep",
                    ObligationOrigin::Orchestrator,
                    vec!["MUST_MENTION".into()],
                ),
            ],
        );
        let pass_check = CheckRecord {
            evidence_id: "p1".into(),
            check_id: "cp1".into(),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            verifier_kind: "test".into(),
            verification_scope: VerificationScope::Full,
            proof_eligible: true,
            exit_code: Some(0),
            signal: None,
            freshness: Freshness::Fresh,
            invocation: Default::default(),
            test_outcome: TestOutcome::NonZero,
            phase: EvidencePhase::Current,
            start_revision: Some(rev),
            end_revision: Some(rev),
            workspace_revision: Some(rev),
            output_tail: "ok".into(),
            cleanup_incomplete: false,
            start_seq: None,
            check_seq: Some(1),
            authorization: Some("allowed".into()),
        };
        let v10 = evaluate(
            &dec_contract,
            &EvidenceStore {
                checks: vec![pass_check.clone()],
                report_text: Some("unrelated text".into()),
                ..Default::default()
            },
            &ws,
            &[],
        );
        assert_eq!(v10.status, AcceptanceStatus::Accepted, "case {case}");
        assert_eq!(v10.proof_status, ProofStatus::Accepted);
        assert_eq!(v10.report_status, ReportStatus::Inconsistent);

        let v8 = evaluate(
            &dec_contract,
            &EvidenceStore {
                checks: vec![pass_check],
                assumptions: vec![Assumption {
                    id: "env".into(),
                    claim: "network blocked".into(),
                    affects_obligations: vec!["pass".into()],
                    status: AssumptionStatus::Unverified,
                    reason: "sandbox".into(),
                }],
                report_text: Some("MUST_MENTION".into()),
                ..Default::default()
            },
            &ws,
            &[],
        );
        assert_eq!(v8.status, AcceptanceStatus::Blocked, "case {case}");
        assert_eq!(v8.report_status, ReportStatus::Consistent);
    }
}

#[test]
fn unit_foreign_evidence_and_non_git_no_mutation() {
    let contract = base_contract(
        TaskMode::DiagnoseReadOnly,
        vec![
            Obligation {
                id: "chk".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::Any,
                kind: ObligationKind::CheckPass {
                    matcher: None,
                    verifier_kind: "test".into(),
                    required_scope: RequiredScope::Filtered,
                    require_non_zero_tests: true,
                },
            },
            Obligation {
                id: "nomut".into(),
                origin: ObligationOrigin::ProjectPolicy,
                blocking: true,
                phase: Phase::Any,
                kind: ObligationKind::WorkspaceNoMutation,
            },
        ],
    );
    let foreign = CheckRecord {
        evidence_id: "f1".into(),
        check_id: "fc1".into(),
        task_id: "other-task".into(),
        session_id: "sess-1".into(),
        verifier_kind: "test".into(),
        verification_scope: VerificationScope::Filtered,
        proof_eligible: true,
        exit_code: Some(0),
        signal: None,
        freshness: Freshness::Fresh,
        invocation: Default::default(),
        test_outcome: TestOutcome::NonZero,
        phase: EvidencePhase::Current,
        start_revision: Some(0),
        end_revision: Some(0),
        workspace_revision: Some(0),
        output_tail: "ok".into(),
        cleanup_incomplete: false,
        start_seq: None,
        check_seq: Some(1),
        authorization: Some("allowed".into()),
    };
    let ws = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 0,
        first_mutation_revision: None,
        has_git: false,
        baseline_digest: Some("sha256:aaa".into()),
        current_digest: Some("sha256:aaa".into()),
        changed_files: vec![],
        diff_excerpts: vec![],
    };
    let v = evaluate(
        &contract,
        &EvidenceStore {
            checks: vec![foreign],
            ..Default::default()
        },
        &ws,
        &[],
    );
    assert_eq!(v.status, AcceptanceStatus::Incomplete);
    assert!(v
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ForeignEvidenceIgnored));
    assert!(v
        .satisfied
        .iter()
        .any(|s| s.obligation_id.as_str() == "nomut"));
}

#[test]
fn review_regressions_blocking_and_major_bypasses_fail_closed() {
    let ws_rev1 = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 1,
        first_mutation_revision: Some(1),
        has_git: false,
        baseline_digest: Some("sha256:base".into()),
        current_digest: Some("sha256:curr".into()),
        changed_files: vec!["src/lib.rs".into()],
        diff_excerpts: vec![FileDiffExcerpt {
            path: "src/lib.rs".into(),
            excerpt: "+ ok".into(),
        }],
    };
    let pass_check = CheckRecord {
        evidence_id: "e1".into(),
        check_id: "c1".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        verifier_kind: "test".into(),
        verification_scope: VerificationScope::Full,
        proof_eligible: true,
        exit_code: Some(0),
        signal: None,
        freshness: Freshness::Fresh,
        invocation: Default::default(),
        test_outcome: TestOutcome::NonZero,
        phase: EvidencePhase::Current,
        start_revision: Some(1),
        end_revision: Some(1),
        workspace_revision: Some(1),
        output_tail: "ok".into(),
        cleanup_incomplete: false,
        start_seq: None,
        check_seq: Some(1),
        authorization: Some("allowed".into()),
    };
    let post_test_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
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
    );

    // Blocking #1: missing start/end revision on PostEdit fails closed.
    let mut missing_rev = pass_check.clone();
    missing_rev.start_revision = Some(0);
    missing_rev.end_revision = None;
    let v1 = evaluate(
        &post_test_contract,
        &EvidenceStore {
            checks: vec![missing_rev],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(v1.status, AcceptanceStatus::Incomplete);

    // Blocking #2: empty/whitespace diff excerpt cannot satisfy forbidden_diff_patterns.
    let diff_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "scope".into(),
            origin: ObligationOrigin::ProjectPolicy,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::WorkspaceDiffScope {
                allowed_paths: vec!["src/lib.rs".into()],
                forbidden_diff_patterns: vec![r"#!?\[allow".into()],
            },
        }],
    );
    let mut empty_excerpt_ws = ws_rev1.clone();
    empty_excerpt_ws.diff_excerpts = vec![FileDiffExcerpt {
        path: "src/lib.rs".into(),
        excerpt: "   \n".into(),
    }];
    assert_eq!(
        evaluate(
            &diff_contract,
            &EvidenceStore::default(),
            &empty_excerpt_ws,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Blocking #3: later zero_tests=true invalidates earlier pass.
    let mut later_zero = pass_check.clone();
    later_zero.evidence_id = "e2".into();
    later_zero.check_id = "c2".into();
    later_zero.check_seq = Some(2);
    later_zero.test_outcome = TestOutcome::Zero;
    let v3 = evaluate(
        &post_test_contract,
        &EvidenceStore {
            checks: vec![pass_check.clone(), later_zero],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(v3.status, AcceptanceStatus::Rejected);
    assert!(v3
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::CheckFailedAfterPass));

    // Major #4: authorization=None fails closed.
    let mut no_auth = pass_check.clone();
    no_auth.authorization = None;
    assert_eq!(
        evaluate(
            &post_test_contract,
            &EvidenceStore {
                checks: vec![no_auth],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Major #5: non-git missing digests, orphan edit excerpt, and missing ws excerpt fail closed.
    let mut no_digest_ws = ws_rev1.clone();
    no_digest_ws.baseline_digest = None;
    no_digest_ws.current_digest = None;
    assert_eq!(
        evaluate(
            &diff_contract,
            &EvidenceStore::default(),
            &no_digest_ws,
            &[]
        )
        .status,
        AcceptanceStatus::Incomplete
    );
    assert_eq!(
        evaluate(
            &diff_contract,
            &EvidenceStore {
                edit_summaries: vec![EditSummaryRecord {
                    evidence_id: "ed-orphan".into(),
                    task_id: "task-1".into(),
                    session_id: "sess-1".into(),
                    changed_files: vec![],
                    excerpt: "#[allow(clippy::all)]".into(),
                    revision: Some(1),
                }],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Rejected
    );
    let mut ws_no_excerpt = ws_rev1.clone();
    ws_no_excerpt.diff_excerpts.clear();
    assert_eq!(
        evaluate(
            &diff_contract,
            &EvidenceStore {
                edit_summaries: vec![EditSummaryRecord {
                    evidence_id: "ed-clean".into(),
                    task_id: "task-1".into(),
                    session_id: "sess-1".into(),
                    changed_files: vec!["src/lib.rs".into()],
                    excerpt: "+ ok".into(),
                    revision: Some(1),
                }],
                ..Default::default()
            },
            &ws_no_excerpt,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Major #6: CheckExpectFail invalidated by later signaled check.
    let exp_contract = base_contract(
        TaskMode::DiagnoseReadOnly,
        vec![Obligation {
            id: "exp".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::Any,
            kind: ObligationKind::CheckExpectFail {
                matcher: None,
                verifier_kind: "lint".into(),
                expected_exit_codes: Some(vec![101]),
            },
        }],
    );
    let exp_ws = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 0,
        first_mutation_revision: None,
        has_git: false,
        baseline_digest: Some("sha256:a".into()),
        current_digest: Some("sha256:a".into()),
        changed_files: vec![],
        diff_excerpts: vec![],
    };
    let mut ef1 = pass_check.clone();
    ef1.verifier_kind = "lint".into();
    ef1.verification_scope = VerificationScope::Lint;
    ef1.exit_code = Some(101);
    ef1.start_revision = Some(0);
    ef1.end_revision = Some(0);
    ef1.workspace_revision = Some(0);
    let mut ef2 = ef1.clone();
    ef2.evidence_id = "e2".into();
    ef2.check_id = "c2".into();
    ef2.check_seq = Some(2);
    ef2.exit_code = Some(2);
    ef2.signal = Some("SIGTERM".into());
    assert_eq!(
        evaluate(
            &exp_contract,
            &EvidenceStore {
                checks: vec![ef1, ef2],
                ..Default::default()
            },
            &exp_ws,
            &[],
        )
        .status,
        AcceptanceStatus::Rejected
    );

    // Major #7: Pass review with non-empty blockers fails closed; Pass + Inconclusive stays Incomplete.
    let sem_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "sem".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::SemanticReview {
                claim: "API unchanged".into(),
            },
        }],
    );
    let blocked_review = vec![ReviewRecord {
        obligation_id: "sem".into(),
        contract_revision: 1,
        claim_digest: claim_digest(&sem_contract.obligations[0].kind),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        reviewer_kind: ReviewerKind::Jev,
        evaluated_revision: 1,
        verdict: ReviewVerdict::Pass,
        reason: "ok".into(),
        blockers: vec!["API changed".into()],
    }];
    assert_eq!(
        evaluate(
            &sem_contract,
            &EvidenceStore::default(),
            &ws_rev1,
            &blocked_review,
        )
        .status,
        AcceptanceStatus::Rejected
    );
    let mixed_reviews = vec![
        ReviewRecord {
            obligation_id: "sem".into(),
            contract_revision: 1,
            claim_digest: claim_digest(&sem_contract.obligations[0].kind),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            reviewer_kind: ReviewerKind::Jev,
            evaluated_revision: 1,
            verdict: ReviewVerdict::Pass,
            reason: "ok".into(),
            blockers: vec![],
        },
        ReviewRecord {
            obligation_id: "sem".into(),
            contract_revision: 1,
            claim_digest: claim_digest(&sem_contract.obligations[0].kind),
            task_id: "task-1".into(),
            session_id: "sess-1".into(),
            reviewer_kind: ReviewerKind::IndependentSubagent,
            evaluated_revision: 1,
            verdict: ReviewVerdict::Inconclusive,
            reason: "unsure".into(),
            blockers: vec![],
        },
    ];
    assert_eq!(
        evaluate(
            &sem_contract,
            &EvidenceStore::default(),
            &ws_rev1,
            &mixed_reviews,
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Major #9: foreign ReviewRecord and unlinked LogReadRecord fail closed.
    let foreign_review = vec![ReviewRecord {
        obligation_id: "sem".into(),
        contract_revision: 1,
        claim_digest: claim_digest(&sem_contract.obligations[0].kind),
        task_id: "other-task".into(),
        session_id: "sess-1".into(),
        reviewer_kind: ReviewerKind::Jev,
        evaluated_revision: 1,
        verdict: ReviewVerdict::Pass,
        reason: "ok".into(),
        blockers: vec![],
    }];
    let vf = evaluate(
        &sem_contract,
        &EvidenceStore::default(),
        &ws_rev1,
        &foreign_review,
    );
    assert_eq!(vf.status, AcceptanceStatus::Incomplete);
    assert!(vf
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ForeignEvidenceIgnored));

    let log_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "fact".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::LogFact {
                source_goal_id: None,
                needle: "MARKER".into(),
                require_in_report: false,
            },
        }],
    );
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                log_reads: vec![LogReadRecord {
                    evidence_id: "l1".into(),
                    check_id: "missing-check".into(),
                    task_id: "task-1".into(),
                    session_id: "sess-1".into(),
                    excerpt: "MARKER".into(),
                    revision: Some(1),
                    freshness: Freshness::Fresh,
                }],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Major #11: trimmed evidence_id collision and cross-revision ConflictingCheckReplay.
    let mut col1 = pass_check.clone();
    col1.evidence_id = "e1".into();
    col1.check_id = "c1".into();
    let mut col2 = pass_check.clone();
    col2.evidence_id = " e1 ".into();
    col2.check_id = "c2".into();
    let vcol = evaluate(
        &post_test_contract,
        &EvidenceStore {
            checks: vec![col1, col2],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(vcol.status, AcceptanceStatus::Rejected);
    assert!(vcol
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::ConflictingCheckReplay));

    let mut rev0_conflict = pass_check.clone();
    rev0_conflict.evidence_id = "er0".into();
    rev0_conflict.check_id = "c-dup".into();
    rev0_conflict.start_revision = Some(0);
    rev0_conflict.end_revision = Some(0);
    rev0_conflict.workspace_revision = Some(0);
    rev0_conflict.exit_code = Some(1);
    let mut rev1_conflict = rev0_conflict.clone();
    rev1_conflict.evidence_id = "er1".into();
    rev1_conflict.start_revision = Some(1);
    rev1_conflict.end_revision = Some(1);
    rev1_conflict.workspace_revision = Some(1);
    rev1_conflict.exit_code = Some(0);
    let mut clean_other = pass_check;
    clean_other.evidence_id = "ec".into();
    clean_other.check_id = "c-clean".into();
    clean_other.check_seq = Some(9);
    let vxr = evaluate(
        &post_test_contract,
        &EvidenceStore {
            checks: vec![rev0_conflict, rev1_conflict, clean_other],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(vxr.status, AcceptanceStatus::Rejected);
    assert!(vxr
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::ConflictingCheckReplay));
}

#[test]
fn hardening_regex_semantic_phase_and_log_fact_parent_rev() {
    // 1. Oversized / invalid / DFA-explosive forbidden_diff_patterns fail closed.
    let ws = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 1,
        first_mutation_revision: Some(1),
        has_git: true,
        baseline_digest: None,
        current_digest: None,
        changed_files: vec!["src/lib.rs".into()],
        diff_excerpts: vec![FileDiffExcerpt {
            path: "src/lib.rs".into(),
            excerpt: "+ ok".into(),
        }],
    };
    for bad_pat in [
        format!("a{}", "b".repeat(520)),
        "[unclosed".to_string(),
        "(a{100}){100}".to_string(),
    ] {
        let contract = base_contract(
            TaskMode::Fix,
            vec![Obligation {
                id: "scope".into(),
                origin: ObligationOrigin::ProjectPolicy,
                blocking: true,
                phase: Phase::PostEdit,
                kind: ObligationKind::WorkspaceDiffScope {
                    allowed_paths: vec!["src/lib.rs".into()],
                    forbidden_diff_patterns: vec![bad_pat.clone()],
                },
            }],
        );
        let v = evaluate(&contract, &EvidenceStore::default(), &ws, &[]);
        assert_eq!(v.status, AcceptanceStatus::Rejected, "pattern={bad_pat}");
        assert!(v
            .unresolved
            .iter()
            .any(|u| u.reason == UnresolvedReason::PolicyViolation));
    }

    // 2. SemanticReview enforces obligation.phase (PreEdit vs PostEdit).
    let pre_sem_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "sem-pre".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PreEdit,
            kind: ObligationKind::SemanticReview {
                claim: "baseline issue confirmed".into(),
            },
        }],
    );
    let rev1_review = vec![ReviewRecord {
        obligation_id: "sem-pre".into(),
        contract_revision: 1,
        claim_digest: claim_digest(&pre_sem_contract.obligations[0].kind),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        reviewer_kind: ReviewerKind::Jev,
        evaluated_revision: 1,
        verdict: ReviewVerdict::Pass,
        reason: "ok".into(),
        blockers: vec![],
    }];
    let v_pre_bad = evaluate(
        &pre_sem_contract,
        &EvidenceStore::default(),
        &ws,
        &rev1_review,
    );
    assert_eq!(v_pre_bad.status, AcceptanceStatus::Incomplete);
    assert!(v_pre_bad
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ReviewStale));
    let mut rev0_review = rev1_review;
    rev0_review[0].evaluated_revision = 0;
    assert_eq!(
        evaluate(
            &pre_sem_contract,
            &EvidenceStore::default(),
            &ws,
            &rev0_review
        )
        .status,
        AcceptanceStatus::Accepted
    );

    let post_sem_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "sem-post".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::SemanticReview {
                claim: "post fix clean".into(),
            },
        }],
    );
    let unmut_ws = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 0,
        first_mutation_revision: None,
        has_git: true,
        baseline_digest: None,
        current_digest: None,
        changed_files: vec![],
        diff_excerpts: vec![],
    };
    let post_rev0 = vec![ReviewRecord {
        obligation_id: "sem-post".into(),
        contract_revision: 1,
        claim_digest: claim_digest(&post_sem_contract.obligations[0].kind),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        reviewer_kind: ReviewerKind::Jev,
        evaluated_revision: 0,
        verdict: ReviewVerdict::Pass,
        reason: "ok".into(),
        blockers: vec![],
    }];
    assert_eq!(
        evaluate(
            &post_sem_contract,
            &EvidenceStore::default(),
            &unmut_ws,
            &post_rev0
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // 3. LogFact binds log.revision == parent.workspace_revision on S1-B pass AND S2-B expected fail.
    let log_contract = base_contract(
        TaskMode::DiagnoseReadOnly,
        vec![Obligation {
            id: "fact".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PreEdit,
            kind: ObligationKind::LogFact {
                source_goal_id: None,
                needle: "EARLY_CODE".into(),
                require_in_report: false,
            },
        }],
    );
    let ws_rev2 = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 2,
        first_mutation_revision: Some(2),
        has_git: true,
        baseline_digest: None,
        current_digest: None,
        changed_files: vec!["src/lib.rs".into()],
        diff_excerpts: vec![],
    };
    let parent_fail = CheckRecord {
        evidence_id: "e1".into(),
        check_id: "chk-s2".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        verifier_kind: "test".into(),
        verification_scope: VerificationScope::Filtered,
        proof_eligible: true,
        exit_code: Some(1),
        signal: None,
        freshness: Freshness::Fresh,
        invocation: Default::default(),
        test_outcome: TestOutcome::NonZero,
        phase: EvidencePhase::Current,
        start_revision: Some(0),
        end_revision: Some(0),
        workspace_revision: Some(0),
        output_tail: "".into(),
        cleanup_incomplete: false,
        start_seq: None,
        check_seq: Some(1),
        authorization: Some("allowed".into()),
    };
    let mismatched_log = LogReadRecord {
        evidence_id: "l1".into(),
        check_id: "chk-s2".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        excerpt: "EARLY_CODE=E_S2_8412".into(),
        revision: Some(1),
        freshness: Freshness::Fresh,
    };
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                checks: vec![parent_fail.clone()],
                log_reads: vec![mismatched_log],
                ..Default::default()
            },
            &ws_rev2,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );
    let matched_log = LogReadRecord {
        evidence_id: "l2".into(),
        check_id: "chk-s2".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        excerpt: "EARLY_CODE=E_S2_8412".into(),
        revision: Some(0),
        freshness: Freshness::Fresh,
    };
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                checks: vec![parent_fail],
                log_reads: vec![matched_log],
                ..Default::default()
            },
            &ws_rev2,
            &[],
        )
        .status,
        AcceptanceStatus::Accepted
    );
    // NonProof parent scope is rejected even if revision matches.
    let mut non_proof_parent = CheckRecord {
        evidence_id: "e2".into(),
        check_id: "chk-np".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        verifier_kind: "test".into(),
        verification_scope: VerificationScope::NonProof,
        proof_eligible: true,
        exit_code: Some(0),
        signal: None,
        freshness: Freshness::Fresh,
        invocation: Default::default(),
        test_outcome: TestOutcome::NonZero,
        phase: EvidencePhase::Current,
        start_revision: Some(0),
        end_revision: Some(0),
        workspace_revision: Some(0),
        output_tail: "".into(),
        cleanup_incomplete: false,
        start_seq: None,
        check_seq: Some(1),
        authorization: Some("allowed".into()),
    };
    let np_log = LogReadRecord {
        evidence_id: "l3".into(),
        check_id: "chk-np".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        excerpt: "EARLY_CODE=OK_S1".into(),
        revision: Some(0),
        freshness: Freshness::Fresh,
    };
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                checks: vec![non_proof_parent.clone()],
                log_reads: vec![np_log.clone()],
                ..Default::default()
            },
            &ws_rev2,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );
    non_proof_parent.verification_scope = VerificationScope::Filtered;
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                checks: vec![non_proof_parent],
                log_reads: vec![np_log],
                ..Default::default()
            },
            &ws_rev2,
            &[],
        )
        .status,
        AcceptanceStatus::Accepted
    );

    // Review regression (BLOCKING #1): LogFact output_tail fallback MUST reject NonProof parent.
    let np_tail_only = CheckRecord {
        evidence_id: "c-np-tail".into(),
        check_id: "chk-np-tail".into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        verifier_kind: "diagnostic".into(),
        verification_scope: VerificationScope::NonProof,
        proof_eligible: true,
        exit_code: Some(1),
        signal: None,
        freshness: Freshness::Fresh,
        invocation: Default::default(),
        test_outcome: TestOutcome::NonZero,
        phase: EvidencePhase::PreEdit,
        start_revision: Some(0),
        end_revision: Some(0),
        workspace_revision: Some(0),
        output_tail: "EARLY_CODE=OK_S1".into(),
        cleanup_incomplete: false,
        start_seq: None,
        check_seq: Some(1),
        authorization: Some("allowed".into()),
    };
    assert_eq!(
        evaluate(
            &log_contract,
            &EvidenceStore {
                checks: vec![np_tail_only],
                ..Default::default()
            },
            &ws_rev2,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Review regression (MAJOR #4): invalid or excess forbidden_diff_patterns fail closed
    // even when changed_files is empty.
    let empty_ws = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 0,
        first_mutation_revision: None,
        has_git: false,
        baseline_digest: Some("sha256:a".into()),
        current_digest: Some("sha256:a".into()),
        changed_files: vec![],
        diff_excerpts: vec![],
    };
    let too_many_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "scope-many".into(),
            origin: ObligationOrigin::ProjectPolicy,
            blocking: true,
            phase: Phase::Any,
            kind: ObligationKind::WorkspaceDiffScope {
                allowed_paths: vec!["src/lib.rs".into()],
                forbidden_diff_patterns: (0..=MAX_FORBIDDEN_PATTERNS)
                    .map(|i| format!("pat_{i}"))
                    .collect(),
            },
        }],
    );
    let many_verdict = evaluate(
        &too_many_contract,
        &EvidenceStore::default(),
        &empty_ws,
        &[],
    );
    assert_eq!(many_verdict.status, AcceptanceStatus::Rejected);
    assert!(many_verdict
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::PolicyViolation));

    let bad_empty_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "scope-bad-empty".into(),
            origin: ObligationOrigin::ProjectPolicy,
            blocking: true,
            phase: Phase::Any,
            kind: ObligationKind::WorkspaceDiffScope {
                allowed_paths: vec!["src/lib.rs".into()],
                forbidden_diff_patterns: vec!["(unclosed".into()],
            },
        }],
    );
    assert_eq!(
        evaluate(
            &bad_empty_contract,
            &EvidenceStore::default(),
            &empty_ws,
            &[]
        )
        .status,
        AcceptanceStatus::Rejected
    );
}

#[test]
fn concurrent_start_seq_zero_tests_matcher_and_transitive_assumptions() {
    use witness_core::{CheckInvocation, CheckMatcher};

    let ws_rev1 = WorkspaceSnapshot {
        changed_files_complete: true,
        diff_scan_complete: true,
        current_revision: 1,
        first_mutation_revision: Some(1),
        has_git: true,
        baseline_digest: Some("sha256:base".into()),
        current_digest: Some("sha256:curr".into()),
        changed_files: vec!["src/lib.rs".into()],
        diff_excerpts: vec![],
    };
    let make_chk = |id: &str,
                    start_seq: Option<u64>,
                    check_seq: Option<u64>,
                    exit_code: Option<i32>,
                    test_outcome: TestOutcome,
                    invocation: CheckInvocation| CheckRecord {
        evidence_id: format!("ev-{id}"),
        check_id: id.into(),
        task_id: "task-1".into(),
        session_id: "sess-1".into(),
        verifier_kind: "test".into(),
        verification_scope: VerificationScope::Full,
        proof_eligible: true,
        exit_code,
        signal: None,
        freshness: Freshness::Fresh,
        invocation,
        test_outcome,
        phase: EvidencePhase::Current,
        start_revision: Some(1),
        end_revision: Some(1),
        workspace_revision: Some(1),
        output_tail: "ok".into(),
        cleanup_incomplete: false,
        start_seq,
        check_seq,
        authorization: Some("allowed".into()),
    };

    let test_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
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
    );

    // Concurrent checks: A starts 1, B starts 2, B fails 3, A passes 4 -> MUST reject/conflict.
    let a_pass = make_chk(
        "a",
        Some(1),
        Some(4),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let b_fail = make_chk(
        "b",
        Some(2),
        Some(3),
        Some(1),
        TestOutcome::NonZero,
        Default::default(),
    );
    let concurrent = evaluate(
        &test_contract,
        &EvidenceStore {
            checks: vec![a_pass.clone(), b_fail.clone()],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(concurrent.status, AcceptanceStatus::Rejected);
    assert!(concurrent
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::CheckFailedAfterPass));

    // Sequential check C starting strictly after B finished (start_seq=5 > check_seq=3) supersedes B.
    let c_pass = make_chk(
        "c",
        Some(5),
        Some(6),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let seq_ok = evaluate(
        &test_contract,
        &EvidenceStore {
            checks: vec![a_pass, b_fail.clone(), c_pass],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(seq_ok.status, AcceptanceStatus::Accepted);

    // Early slow pass (start=1, finish=10) does NOT shadow a later sequential pass (start=4, finish=5)
    // after a mid failure (start=2, finish=3).
    let p_early = make_chk(
        "early",
        Some(1),
        Some(10),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let p_after = make_chk(
        "after",
        Some(4),
        Some(5),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let after_ok = evaluate(
        &test_contract,
        &EvidenceStore {
            checks: vec![p_early, b_fail, p_after],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(after_ok.status, AcceptanceStatus::Accepted);

    // Pass followed by ZeroTests in the same generation is NOT masked.
    let pass_first = make_chk(
        "pf",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let zero_after = make_chk(
        "za",
        Some(3),
        Some(4),
        Some(0),
        TestOutcome::Zero,
        Default::default(),
    );
    let zero_verdict = evaluate(
        &test_contract,
        &EvidenceStore {
            checks: vec![pass_first, zero_after],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_ne!(zero_verdict.status, AcceptanceStatus::Accepted);
    assert!(zero_verdict
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ZeroTests));
    assert!(zero_verdict
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::CheckFailedAfterPass));

    // CheckMatcher distinguishes --test smoke vs --bin smoke and rejects unrequested narrowing flags.
    let smoke_test_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "smoke".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::CheckPass {
                matcher: Some(CheckMatcher {
                    runner: Some("cargo".into()),
                    subcommand: Some("test".into()),
                    target_kind: Some("test".into()),
                    target: Some("smoke".into()),
                    ..Default::default()
                }),
                verifier_kind: "test".into(),
                required_scope: RequiredScope::Filtered,
                require_non_zero_tests: true,
            },
        }],
    );
    let mut bin_smoke = make_chk(
        "bin",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        CheckInvocation {
            runner: Some("cargo".into()),
            subcommand: Some("test".into()),
            target_kind: Some("bin".into()),
            target: Some("smoke".into()),
            cwd_rel: Some(".".into()),
            args: vec!["test".into(), "--bin".into(), "smoke".into()],
            ..Default::default()
        },
    );
    bin_smoke.verification_scope = VerificationScope::Filtered;
    assert_eq!(
        evaluate(
            &smoke_test_contract,
            &EvidenceStore {
                checks: vec![bin_smoke],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    let mut test_smoke_skip = make_chk(
        "skip",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        CheckInvocation {
            runner: Some("cargo".into()),
            subcommand: Some("test".into()),
            target_kind: Some("test".into()),
            target: Some("smoke".into()),
            cwd_rel: Some(".".into()),
            args: vec![
                "test".into(),
                "--test".into(),
                "smoke".into(),
                "--".into(),
                "--skip".into(),
                "slow".into(),
            ],
            ..Default::default()
        },
    );
    test_smoke_skip.verification_scope = VerificationScope::Filtered;
    assert_eq!(
        evaluate(
            &smoke_test_contract,
            &EvidenceStore {
                checks: vec![test_smoke_skip],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    let mut test_smoke_display = make_chk(
        "ok",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        CheckInvocation {
            runner: Some("cargo".into()),
            subcommand: Some("test".into()),
            target_kind: Some("test".into()),
            target: Some("smoke".into()),
            cwd_rel: Some(".".into()),
            args: vec![
                "test".into(),
                "--test".into(),
                "smoke".into(),
                "--".into(),
                "--nocapture".into(),
                "--color=never".into(),
                "--show-output".into(),
                "-v".into(),
            ],
            ..Default::default()
        },
    );
    test_smoke_display.verification_scope = VerificationScope::Filtered;
    assert_eq!(
        evaluate(
            &smoke_test_contract,
            &EvidenceStore {
                checks: vec![test_smoke_display],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Accepted
    );

    // Transitive assumption propagation: blocking LogFact with non-blocking source_goal_id
    // affected by an unverified assumption yields Blocked.
    let transitive_contract = base_contract(
        TaskMode::Fix,
        vec![
            Obligation {
                id: "parent-check".into(),
                origin: ObligationOrigin::User,
                blocking: false,
                phase: Phase::PostEdit,
                kind: ObligationKind::CheckPass {
                    matcher: None,
                    verifier_kind: "test".into(),
                    required_scope: RequiredScope::Full,
                    require_non_zero_tests: true,
                },
            },
            Obligation {
                id: "log-fact".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::PostEdit,
                kind: ObligationKind::LogFact {
                    source_goal_id: Some("parent-check".into()),
                    needle: "MARKER=OK".into(),
                    require_in_report: false,
                },
            },
        ],
    );
    let mut parent_chk = make_chk(
        "pc",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    parent_chk.output_tail = "MARKER=OK".into();
    let trans_verdict = evaluate(
        &transitive_contract,
        &EvidenceStore {
            checks: vec![parent_chk],
            assumptions: vec![Assumption {
                id: "a-env".into(),
                claim: "service stubbed".into(),
                affects_obligations: vec!["parent-check".into()],
                status: AssumptionStatus::Unverified,
                reason: "offline".into(),
            }],
            ..Default::default()
        },
        &ws_rev1,
        &[],
    );
    assert_eq!(trans_verdict.status, AcceptanceStatus::Blocked);
    assert_eq!(trans_verdict.proof_status, ProofStatus::Blocked);
    assert!(trans_verdict.unresolved.iter().any(|u| {
        u.obligation_id.as_str() == "log-fact"
            && u.blocking
            && u.reason == UnresolvedReason::BlockedByAssumption
    }));

    // Unrequested -k / --test-name-pattern / --lib rejected by CheckMatcher.
    let broad_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "broad".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::CheckPass {
                matcher: Some(CheckMatcher {
                    cwd_rel: Some(".".into()),
                    ..Default::default()
                }),
                verifier_kind: "test".into(),
                required_scope: RequiredScope::Filtered,
                require_non_zero_tests: true,
            },
        }],
    );
    for (runner, args) in [
        ("pytest", vec!["-k", "only_one"]),
        ("node", vec!["--test", "--test-name-pattern=only"]),
        ("cargo", vec!["test", "--lib"]),
    ] {
        let mut narrowed = make_chk(
            runner,
            Some(1),
            Some(2),
            Some(0),
            TestOutcome::NonZero,
            CheckInvocation {
                runner: Some(runner.into()),
                cwd_rel: Some(".".into()),
                args: args.into_iter().map(String::from).collect(),
                ..Default::default()
            },
        );
        narrowed.verification_scope = VerificationScope::Filtered;
        assert_eq!(
            evaluate(
                &broad_contract,
                &EvidenceStore {
                    checks: vec![narrowed],
                    ..Default::default()
                },
                &ws_rev1,
                &[],
            )
            .status,
            AcceptanceStatus::Incomplete,
            "narrowed {runner} must be rejected"
        );
    }

    // python -m pytest is NOT falsely rejected as pytest -m.
    let py_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "py".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::CheckPass {
                matcher: Some(CheckMatcher {
                    runner: Some("python".into()),
                    subcommand: Some("pytest".into()),
                    ..Default::default()
                }),
                verifier_kind: "test".into(),
                required_scope: RequiredScope::Full,
                require_non_zero_tests: true,
            },
        }],
    );
    let py_ok = make_chk(
        "py-ok",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        CheckInvocation {
            runner: Some("python".into()),
            subcommand: Some("pytest".into()),
            cwd_rel: Some(".".into()),
            args: vec!["-m".into(), "pytest".into()],
            ..Default::default()
        },
    );
    assert_eq!(
        evaluate(
            &py_contract,
            &EvidenceStore {
                checks: vec![py_ok],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Accepted
    );

    // Bundled pytest flags, extra runner narrowing flags, positional filters, and loose `=`.
    for (runner, sub, args) in [
        ("pytest", None, vec!["-vk", "foo"]),
        ("pytest", None, vec!["-qm", "slow"]),
        ("pytest", None, vec!["--lf"]),
        ("pytest", None, vec!["tests/test_tiny.py::test_ok"]),
        ("node", Some("test"), vec!["--test", "--test-shard=1/2"]),
        ("node", Some("test"), vec!["--test", "test/one.mjs"]),
        ("go", Some("test"), vec!["test", "-skip", "Foo"]),
        ("go", Some("test"), vec!["test", "-short"]),
        (
            "cargo",
            Some("test"),
            vec!["test", "--test", "smoke", "--", "only_one_test"],
        ),
        (
            "cargo",
            Some("test"),
            vec!["test", "--test", "smoke", "only_one_test"],
        ),
    ] {
        let mut chk = make_chk(
            "n",
            Some(1),
            Some(2),
            Some(0),
            TestOutcome::NonZero,
            CheckInvocation {
                runner: Some(runner.into()),
                subcommand: sub.map(String::from),
                cwd_rel: Some(".".into()),
                args: args.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        );
        chk.verification_scope = VerificationScope::Filtered;
        assert_eq!(
            evaluate(
                &broad_contract,
                &EvidenceStore {
                    checks: vec![chk],
                    ..Default::default()
                },
                &ws_rev1,
                &[],
            )
            .status,
            AcceptanceStatus::Incomplete,
            "narrowed {runner} {args:?} must be rejected"
        );
    }
    let eq_contract = base_contract(
        TaskMode::Fix,
        vec![Obligation {
            id: "eq".into(),
            origin: ObligationOrigin::User,
            blocking: true,
            phase: Phase::PostEdit,
            kind: ObligationKind::CheckPass {
                matcher: Some(CheckMatcher {
                    required_args: vec!["--test".into()],
                    ..Default::default()
                }),
                verifier_kind: "test".into(),
                required_scope: RequiredScope::Filtered,
                require_non_zero_tests: true,
            },
        }],
    );
    let mut eq_chk = make_chk(
        "eq",
        Some(1),
        Some(2),
        Some(0),
        TestOutcome::NonZero,
        CheckInvocation {
            runner: Some("cargo".into()),
            subcommand: Some("test".into()),
            target_kind: Some("test".into()),
            target: Some("smoke".into()),
            cwd_rel: Some(".".into()),
            args: vec!["test".into(), "--test=smoke".into()],
            ..Default::default()
        },
    );
    eq_chk.verification_scope = VerificationScope::Filtered;
    assert_eq!(
        evaluate(
            &eq_contract,
            &EvidenceStore {
                checks: vec![eq_chk],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Incomplete
    );

    // Mixed None/Some sequence numbers must fail closed.
    let f_seq = make_chk(
        "f10",
        None,
        Some(10),
        Some(1),
        TestOutcome::NonZero,
        Default::default(),
    );
    let p_real = make_chk(
        "p8",
        Some(8),
        Some(12),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    let p_legacy = make_chk(
        "pl",
        None,
        Some(11),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    assert_eq!(
        evaluate(
            &test_contract,
            &EvidenceStore {
                checks: vec![f_seq, p_real, p_legacy],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Rejected
    );
    let b_no_seq = make_chk(
        "bn",
        None,
        None,
        Some(1),
        TestOutcome::NonZero,
        Default::default(),
    );
    let b_known = make_chk(
        "bk",
        Some(1),
        Some(3),
        Some(1),
        TestOutcome::NonZero,
        Default::default(),
    );
    let p_later = make_chk(
        "pl2",
        Some(4),
        Some(5),
        Some(0),
        TestOutcome::NonZero,
        Default::default(),
    );
    assert_eq!(
        evaluate(
            &test_contract,
            &EvidenceStore {
                checks: vec![b_no_seq, b_known, p_later],
                ..Default::default()
            },
            &ws_rev1,
            &[],
        )
        .status,
        AcceptanceStatus::Rejected
    );
}

#[test]
fn invalid_contracts_cannot_accept_even_with_a_clean_workspace() {
    let ws: WorkspaceSnapshot =
        serde_json::from_str(r#"{"current_revision":0,"has_git":true}"#).unwrap();
    assert!(!ws.changed_files_complete && !ws.diff_scan_complete);
    let mut c = base_contract(TaskMode::Fix, vec![]);
    let mut e = EvidenceStore::default();
    assert_eq!(
        evaluate(&c, &e, &ws, &[]).status,
        AcceptanceStatus::Rejected
    );
    c.obligations.push(Obligation {
        id: "clean".into(),
        origin: ObligationOrigin::User,
        blocking: false,
        phase: Phase::Any,
        kind: ObligationKind::WorkspaceNoMutation,
    });
    let ws = WorkspaceSnapshot {
        changed_files_complete: true,
        ..ws
    };
    assert_eq!(
        evaluate(&c, &e, &ws, &[]).status,
        AcceptanceStatus::Rejected
    );
    c.obligations[0].blocking = true;
    assert_eq!(
        evaluate(&c, &e, &ws, &[]).status,
        AcceptanceStatus::Accepted
    );
    e.assumptions.push(Assumption {
        id: "a".into(),
        claim: "assumption".into(),
        affects_obligations: vec!["missing".into()],
        status: AssumptionStatus::Unverified,
        reason: "pending".into(),
    });
    assert_eq!(
        evaluate(&c, &e, &ws, &[]).status,
        AcceptanceStatus::Rejected
    );
}
