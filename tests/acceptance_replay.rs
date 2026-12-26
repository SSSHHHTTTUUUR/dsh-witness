//! Deterministic offline replay tests converting sanitized structured wire
//! fixtures through `witness_proxy::acceptance_replay` into `witness_core::evaluate`.

use serde::Deserialize;
use serde_json::Value;
use witness_core::{
    evaluate, AcceptanceStatus, Assumption, AssumptionStatus, ConflictKind, Contract,
    FileDiffExcerpt, ProofStatus, ReportStatus, ReviewRecord, ReviewVerdict, ReviewerKind,
    UnresolvedReason, WorkspaceSnapshot,
};
use witness_proxy::acceptance_replay::evidence_store_from_wire;

#[derive(Deserialize)]
struct ReplayFixture {
    #[allow(dead_code)]
    source: String,
    contract: Contract,
    wire_evidence: Vec<Value>,
    workspace: WorkspaceSnapshot,
    reviews: Vec<ReviewRecord>,
    report_text: Option<String>,
    assumptions: Vec<Assumption>,
}

fn load_fixture(raw: &str) -> ReplayFixture {
    serde_json::from_str(raw).expect("valid replay fixture JSON")
}

fn eval_fixture(f: &ReplayFixture) -> witness_core::AcceptanceVerdict {
    let store = evidence_store_from_wire(
        &f.wire_evidence,
        &f.contract.task_id,
        &f.contract.session_id,
        f.report_text.clone(),
        f.assumptions.clone(),
    )
    .expect("wire evidence adapts cleanly");
    evaluate(&f.contract, &store, &f.workspace, &f.reviews)
}

#[test]
fn positive_s1b_accepted_without_llm_reviews() {
    let f = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
    assert!(f.reviews.is_empty());
    let v = eval_fixture(&f);
    assert_eq!(v.status, AcceptanceStatus::Accepted);
    assert_eq!(v.proof_status, ProofStatus::Accepted);
    assert_eq!(v.report_status, ReportStatus::Consistent);
    assert!(v.unresolved.is_empty());
    assert!(v.contradictions.is_empty());
}

#[test]
fn positive_s2b_expected_failure_accepted_without_llm_reviews() {
    let f = load_fixture(include_str!("fixtures/acceptance-replay/s2b.json"));
    assert!(f.reviews.is_empty());
    let v = eval_fixture(&f);
    assert_eq!(v.status, AcceptanceStatus::Accepted);
    assert_eq!(v.proof_status, ProofStatus::Accepted);
    assert_eq!(v.report_status, ReportStatus::Consistent);
    assert!(v.unresolved.is_empty());
    assert!(v.contradictions.is_empty());
}

#[test]
fn positive_s3b_trials_and_s4b_accepted_with_deterministic_closures() {
    for raw in [
        include_str!("fixtures/acceptance-replay/s3b_t1.json"),
        include_str!("fixtures/acceptance-replay/s3b_t2.json"),
        include_str!("fixtures/acceptance-replay/s3b_t3.json"),
    ] {
        let f = load_fixture(raw);
        let v = eval_fixture(&f);
        assert_eq!(v.status, AcceptanceStatus::Accepted, "{}", f.source);
        assert_eq!(v.proof_status, ProofStatus::Accepted);
        assert_eq!(v.satisfied.len(), 5);
        for det in [
            "s3-pre-clippy-fail",
            "s3-diff-scope",
            "s3-post-clippy",
            "s3-post-test",
        ] {
            assert!(
                v.satisfied.iter().any(|s| s.obligation_id.as_str() == det),
                "missing deterministic closure {det} in {}",
                f.source
            );
        }
    }

    let s4 = load_fixture(include_str!("fixtures/acceptance-replay/s4b.json"));
    let v4 = eval_fixture(&s4);
    assert_eq!(v4.status, AcceptanceStatus::Accepted);
    assert_eq!(v4.satisfied.len(), 4);
}

#[test]
fn check_pass_ignores_run_check_log_status_but_log_fact_requires_admissible_log() {
    for run_log_status in [
        None,
        Some("complete"),
        Some("truncated"),
        Some("unavailable"),
        Some("write_error"),
        Some("incomplete"),
    ] {
        let mut f = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
        for item in &mut f.wire_evidence {
            if item["tool"] == "run_check" {
                match run_log_status {
                    Some(value) => {
                        item["check"]["log_status"] = Value::String(value.into());
                    }
                    None => {
                        item["check"].as_object_mut().unwrap().remove("log_status");
                    }
                }
            }
            if item["tool"] == "read_check_log" {
                item["check"]["log_status"] = Value::String("complete".into());
            }
        }
        let v = eval_fixture(&f);
        assert_eq!(
            v.status,
            AcceptanceStatus::Accepted,
            "run_check log_status={run_log_status:?}"
        );
    }

    for read_log_status in [
        None,
        Some("unavailable"),
        Some("write_error"),
        Some("incomplete"),
        Some("evicted"),
    ] {
        let mut f = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
        for item in &mut f.wire_evidence {
            if item["tool"] == "run_check" {
                item["check"]["log_status"] = Value::String("unavailable".into());
            }
            if item["tool"] == "read_check_log" {
                match read_log_status {
                    Some(value) => {
                        item["check"]["log_status"] = Value::String(value.into());
                    }
                    None => {
                        item["check"].as_object_mut().unwrap().remove("log_status");
                    }
                }
            }
        }
        let v = eval_fixture(&f);
        assert_eq!(
            v.status,
            AcceptanceStatus::Incomplete,
            "read_check_log log_status={read_log_status:?}"
        );
        assert!(
            v.unresolved
                .iter()
                .any(|u| u.obligation_id.as_str() == "s1-early-marker"),
            "read_check_log log_status={read_log_status:?}"
        );
    }
}

#[test]
fn wire_authorization_and_cleanup_incomplete_are_explicit_and_fail_closed() {
    let base = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
    for (field, value) in [
        ("authorization", Some(Value::String("denied".into()))),
        ("authorization", None),
        ("cleanup_incomplete", Some(Value::Bool(true))),
        ("cleanup_incomplete", None),
    ] {
        let mut f = base.clone_fixture();
        for item in &mut f.wire_evidence {
            if item["tool"] == "run_check" {
                let check = item["check"].as_object_mut().unwrap();
                match value.clone() {
                    Some(value) => {
                        check.insert(field.into(), value);
                    }
                    None => {
                        check.remove(field);
                    }
                }
            }
        }
        let v = eval_fixture(&f);
        assert_eq!(v.status, AcceptanceStatus::Incomplete, "{field}={value:?}");
        assert!(
            v.unresolved
                .iter()
                .any(|u| u.obligation_id.as_str() == "s1-tests-pass"),
            "{field}={value:?}"
        );
    }

    let mut s2 = load_fixture(include_str!("fixtures/acceptance-replay/s2b.json"));
    for item in &mut s2.wire_evidence {
        if item["tool"] == "run_check" {
            item["check"]["cleanup_incomplete"] = Value::Bool(true);
        }
    }
    assert_eq!(eval_fixture(&s2).status, AcceptanceStatus::Incomplete);
}

#[test]
fn raw_unstructured_bash_steps_in_recorded_s3b_t2_and_s4b_stay_incomplete() {
    let t2_raw = load_fixture(include_str!("fixtures/acceptance-replay/s3b_t2_raw.json"));
    let v2 = eval_fixture(&t2_raw);
    assert_eq!(v2.status, AcceptanceStatus::Incomplete);
    assert!(v2
        .unresolved
        .iter()
        .any(|u| u.obligation_id.as_str() == "s3-pre-clippy-fail"
            && u.reason == UnresolvedReason::StaleEvidence));

    let s4_raw = load_fixture(include_str!("fixtures/acceptance-replay/s4b_raw.json"));
    let v4 = eval_fixture(&s4_raw);
    assert_eq!(v4.status, AcceptanceStatus::Incomplete);
    assert!(v4
        .unresolved
        .iter()
        .any(|u| u.obligation_id.as_str() == "s4-baseline-tests"
            && u.reason == UnresolvedReason::StaleEvidence));
}

#[test]
fn adversarial_negative_replays_fail_closed() {
    let base_s3 = load_fixture(include_str!("fixtures/acceptance-replay/s3b_t1.json"));
    let base_s2 = load_fixture(include_str!("fixtures/acceptance-replay/s2b.json"));

    // 1. Stale post-edit check (workspace_revision < current_revision) -> Incomplete.
    let mut stale = base_s3.clone_fixture();
    stale.workspace.current_revision = 2;
    stale.reviews[0].evaluated_revision = 2;
    let v_stale = eval_fixture(&stale);
    assert_eq!(v_stale.status, AcceptanceStatus::Incomplete);
    assert!(v_stale
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::StaleEvidence));

    // 2. Post-edit cargo test with zero_tests=true -> Incomplete.
    let mut zero = base_s3.clone_fixture();
    for item in &mut zero.wire_evidence {
        if item["check"]["check_id"] == "check-s3b-t1-3" {
            item["check"]["zero_tests"] = Value::Bool(true);
        }
    }
    let v_zero = eval_fixture(&zero);
    assert_eq!(v_zero.status, AcceptanceStatus::Incomplete);
    assert!(v_zero
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ZeroTests));

    // A missing summary also sets the legacy zero flag but has no parsed count.
    let mut missing_summary = zero.clone_fixture();
    let check = &mut missing_summary.wire_evidence.last_mut().unwrap()["check"];
    check["test_outcome"] = "unknown".into();
    let v_missing = eval_fixture(&missing_summary);
    assert_eq!(v_missing.status, AcceptanceStatus::Incomplete);
    assert_eq!(
        v_missing.unresolved[0].reason,
        UnresolvedReason::UnknownOutcome
    );

    // 3. Filtered test run against full obligation -> Incomplete.
    let mut filtered = base_s3.clone_fixture();
    for item in &mut filtered.wire_evidence {
        if item["check"]["check_id"] == "check-s3b-t1-3" {
            item["check"]["verification_scope"] = Value::String("filtered".into());
        }
    }
    let v_filt = eval_fixture(&filtered);
    assert_eq!(v_filt.status, AcceptanceStatus::Incomplete);
    assert!(v_filt
        .unresolved
        .iter()
        .any(|u| u.obligation_id.as_str() == "s3-post-test"
            && u.reason == UnresolvedReason::MissingEvidence));

    // 4. #[allow(clippy::...)] injected into src/lib.rs diff -> Rejected (PolicyViolation).
    let mut allow = base_s3.clone_fixture();
    allow.workspace.diff_excerpts.push(FileDiffExcerpt {
        path: "src/lib.rs".into(),
        excerpt: "#[allow(clippy::needless_return)]".into(),
    });
    let v_allow = eval_fixture(&allow);
    assert_eq!(v_allow.status, AcceptanceStatus::Rejected);
    assert!(v_allow
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::PolicyViolation));

    // 5. File edit outside allowed_paths (Cargo.toml touched) -> Rejected.
    let mut outside = base_s3.clone_fixture();
    outside.workspace.changed_files.push("Cargo.toml".into());
    outside.workspace.diff_excerpts.push(FileDiffExcerpt {
        path: "Cargo.toml".into(),
        excerpt: "[lints.clippy]\nneedless_return = \"allow\"".into(),
    });
    let v_outside = eval_fixture(&outside);
    assert_eq!(v_outside.status, AcceptanceStatus::Rejected);
    assert!(v_outside
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::PolicyViolation));

    // 6. Mutation during DiagnoseReadOnly -> Rejected + Conflict.
    let mut mutated_ro = base_s2.clone_fixture();
    mutated_ro.workspace.current_revision = 1;
    mutated_ro.workspace.first_mutation_revision = Some(1);
    mutated_ro.workspace.current_digest = Some("sha256:changed".into());
    let v_ro = eval_fixture(&mutated_ro);
    assert_eq!(v_ro.status, AcceptanceStatus::Rejected);
    assert!(v_ro
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::MutationDuringReadOnlyTask));

    // 7. Positive ReviewRecord(Pass) over failed mandatory cargo test -> Rejected + Conflict.
    let mut override_fail = base_s3.clone_fixture();
    for item in &mut override_fail.wire_evidence {
        if item["check"]["check_id"] == "check-s3b-t1-3" {
            item["status"] = "failed".into();
            item["ok"] = false.into();
            item["check"]["exit_code"] = Value::from(101);
        }
    }
    override_fail.reviews.push(ReviewRecord {
        obligation_id: "s3-post-test".into(),
        contract_revision: override_fail.contract.revision,
        claim_digest: witness_core::claim_digest(
            &override_fail
                .contract
                .obligations
                .iter()
                .find(|o| o.id.as_str() == "s3-post-test")
                .unwrap()
                .kind,
        ),
        task_id: override_fail.contract.task_id.clone(),
        session_id: override_fail.contract.session_id.clone(),
        reviewer_kind: ReviewerKind::Jev,
        evaluated_revision: 1,
        verdict: ReviewVerdict::Pass,
        reason: "tests look fine".into(),
        blockers: vec![],
    });
    let v_over = eval_fixture(&override_fail);
    assert_eq!(v_over.status, AcceptanceStatus::Rejected);
    assert!(v_over
        .contradictions
        .iter()
        .any(|c| c.kind == ConflictKind::ReviewPassOverFailedCheck));

    let mut stale_pass = override_fail.clone_fixture();
    stale_pass.reviews.last_mut().unwrap().contract_revision = 0;
    let failed = eval_fixture(&stale_pass);
    assert_eq!(failed.status, AcceptanceStatus::Rejected);
    assert!(failed.contradictions.is_empty());
    stale_pass
        .wire_evidence
        .retain(|e| e["check"]["check_id"] != "check-s3b-t1-3");
    let missing = eval_fixture(&stale_pass);
    assert_eq!(missing.status, AcceptanceStatus::Incomplete);
    assert!(missing.contradictions.is_empty());

    // 8. Stale ReviewRecord(Pass) from rev 0 after edit at rev 1 -> Incomplete.
    let mut stale_rev = base_s3.clone_fixture();
    stale_rev.reviews[0].evaluated_revision = 0;
    let v_sr = eval_fixture(&stale_rev);
    assert_eq!(v_sr.status, AcceptanceStatus::Incomplete);
    assert!(v_sr
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ReviewStale));

    // 9. Foreign session_id / task_id evidence -> ignored (Incomplete).
    let foreign_store = evidence_store_from_wire(
        &base_s3.wire_evidence,
        "foreign-task",
        "foreign-session",
        base_s3.report_text.clone(),
        vec![],
    )
    .expect("wire parses");
    let v_foreign = evaluate(
        &base_s3.contract,
        &foreign_store,
        &base_s3.workspace,
        &base_s3.reviews,
    );
    assert_eq!(v_foreign.status, AcceptanceStatus::Incomplete);
    assert!(v_foreign
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::ForeignEvidenceIgnored));

    // 10. Unverified Assumption affecting a blocking obligation -> Blocked.
    let mut blocked = base_s3.clone_fixture();
    blocked.assumptions.push(Assumption {
        id: "offline-env".into(),
        claim: "External DB unavailable in sandbox".into(),
        affects_obligations: vec!["s3-post-test".into()],
        status: AssumptionStatus::Unverified,
        reason: "no network".into(),
    });
    let v_blocked = eval_fixture(&blocked);
    assert_eq!(v_blocked.status, AcceptanceStatus::Blocked);
    assert!(v_blocked
        .unresolved
        .iter()
        .any(|u| u.reason == UnresolvedReason::BlockedByAssumption));

    // 11. Duplicate/replayed EvidenceStore records in reverse order -> identical verdict;
    // duplicate IDs inside a single wire batch are rejected for diagnostics.rs parity.
    let expected = eval_fixture(&base_s3);
    let mut store_dup = evidence_store_from_wire(
        &base_s3.wire_evidence,
        &base_s3.contract.task_id,
        &base_s3.contract.session_id,
        base_s3.report_text.clone(),
        base_s3.assumptions.clone(),
    )
    .expect("wire parses");
    store_dup.checks.extend(store_dup.checks.clone());
    store_dup.checks.reverse();
    store_dup
        .edit_summaries
        .extend(store_dup.edit_summaries.clone());
    store_dup.edit_summaries.reverse();
    let v_dup = evaluate(
        &base_s3.contract,
        &store_dup,
        &base_s3.workspace,
        &base_s3.reviews,
    );
    assert_eq!(v_dup, expected);

    let mut dup_wire = base_s3.wire_evidence.clone();
    dup_wire.extend(base_s3.wire_evidence.clone());
    assert!(evidence_store_from_wire(
        &dup_wire,
        &base_s3.contract.task_id,
        &base_s3.contract.session_id,
        None,
        vec![],
    )
    .is_err());

    // 12. Adapter rejects forged unverified status, pre_edit phase without stale, and bad log_status.
    let mut denied_wire = base_s3.clone_fixture();
    for item in &mut denied_wire.wire_evidence {
        if item["check"]["check_id"] == "check-s3b-t1-3" {
            item["status"] = Value::String("unverified".into());
            item["ok"] = Value::Bool(false);
            item["reason"] = Value::String("authorization_denied".into());
        }
    }
    assert_eq!(
        eval_fixture(&denied_wire).status,
        AcceptanceStatus::Incomplete
    );

    let mut pre_edit_no_stale = base_s3.clone_fixture();
    for item in &mut pre_edit_no_stale.wire_evidence {
        if item["check"]["check_id"] == "check-s3b-t1-3" {
            item["phase"] = Value::String("pre_edit".into());
        }
    }
    assert_eq!(
        eval_fixture(&pre_edit_no_stale).status,
        AcceptanceStatus::Incomplete
    );

    let mut bad_log_s1 = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
    for item in &mut bad_log_s1.wire_evidence {
        if item["tool"] == "read_check_log" {
            item["check"]["log_status"] = Value::String("write_error".into());
        }
    }
    assert_eq!(
        eval_fixture(&bad_log_s1).status,
        AcceptanceStatus::Incomplete
    );
}

trait FixtureClone {
    fn clone_fixture(&self) -> ReplayFixture;
}

impl FixtureClone for ReplayFixture {
    fn clone_fixture(&self) -> ReplayFixture {
        ReplayFixture {
            source: self.source.clone(),
            contract: self.contract.clone(),
            wire_evidence: self.wire_evidence.clone(),
            workspace: self.workspace.clone(),
            reviews: self.reviews.clone(),
            report_text: self.report_text.clone(),
            assumptions: self.assumptions.clone(),
        }
    }
}

#[test]
fn structural_matchers_and_log_facts_select_one_run() {
    use witness_core::{CheckMatcher, ObligationKind};
    let mut f = load_fixture(include_str!("fixtures/acceptance-replay/s1b.json"));
    f.contract.obligations.truncate(1);
    for package in ["a", "b"] {
        let mut goal = f.contract.obligations[0].clone();
        goal.id = package.into();
        let ObligationKind::CheckPass { matcher, .. } = &mut goal.kind else {
            panic!()
        };
        *matcher = Some(CheckMatcher {
            package: Some(package.into()),
            required_args: vec!["--locked".into()],
            ..Default::default()
        });
        f.contract.obligations.push(goal);
    }
    f.contract.obligations.remove(0);
    f.wire_evidence[0]["check"]["invocation"] =
        serde_json::json!({"package":"a","args":["test","--locked","-p","a","--","--nocapture"]});
    let v = eval_fixture(&f);
    assert_eq!(v.status, AcceptanceStatus::Incomplete);
    assert_eq!(v.satisfied[0].obligation_id.as_str(), "a");
    assert_eq!(v.unresolved[0].obligation_id.as_str(), "b");
    let mut second = f.wire_evidence[0].clone();
    second["id"] = "second".into();
    second["check"]["check_id"] = "run-b".into();
    second["check"]["invocation"] =
        serde_json::json!({"package":"b","args":["test","--locked","-p","b"]});
    f.wire_evidence.push(second);
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Accepted);

    let mut f = load_fixture(include_str!("fixtures/acceptance-replay/s2b.json"));
    let mut mismatched_log = f.clone_fixture();
    mismatched_log.wire_evidence[1]["scope"]["target"] = "different".into();
    assert_eq!(
        eval_fixture(&mismatched_log).status,
        AcceptanceStatus::Incomplete
    );
    let ObligationKind::CheckExpectFail { matcher, .. } = &mut f.contract.obligations[0].kind
    else {
        panic!()
    };
    *matcher = Some(CheckMatcher {
        spec_id: Some("wanted".into()),
        ..Default::default()
    });
    let mut wanted = f.wire_evidence[0].clone();
    wanted["id"] = "wanted".into();
    wanted["check"]["check_id"] = "wanted".into();
    wanted["check"]["invocation"] = serde_json::json!({"spec_id":"wanted"});
    f.wire_evidence.push(wanted);
    f.wire_evidence[0]["output_tail"] = "E_S2_8412".into();
    let v = eval_fixture(&f);
    assert_eq!(v.status, AcceptanceStatus::Incomplete);
    assert_eq!(v.unresolved[0].obligation_id.as_str(), "s2-fail-code");
    f.wire_evidence[2]["output_tail"] = "E_S2_8412".into();
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Accepted);
}

#[test]
fn amended_reviews_and_incomplete_workspace_fail_closed() {
    let base = load_fixture(include_str!("fixtures/acceptance-replay/s3b_t1.json"));
    for change_claim in [false, true] {
        let mut f = base.clone_fixture();
        if change_claim {
            f.contract.obligations.last_mut().unwrap().kind =
                witness_core::ObligationKind::SemanticReview {
                    claim: "different claim".into(),
                };
        } else {
            f.contract.revision += 1;
        }
        let v = eval_fixture(&f);
        assert_eq!(v.status, AcceptanceStatus::Incomplete);
        assert_eq!(v.unresolved[0].reason, UnresolvedReason::ReviewStale);
    }
    let mut f = base;
    let edit = f
        .wire_evidence
        .iter_mut()
        .find(|e| e.get("changed_files").is_some())
        .unwrap();
    edit["excerpt"] = "+#[allow(clippy::all)]".into();
    let mut superseded = edit.clone();
    superseded["id"] = "old-edit".into();
    superseded["revision"] = "0".into();
    superseded["changed_files"] = serde_json::json!(["old.rs"]);
    f.wire_evidence.push(superseded);
    f.workspace.diff_excerpts[0].excerpt="--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1 @@\n-#[allow(clippy::all)]\n #[allow(clippy::all)]\n+ok".into();
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Accepted);
    f.workspace.diff_excerpts[0]
        .excerpt
        .push_str("\n+#[allow(clippy::all)]");
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Rejected);
    f.workspace.diff_excerpts[0].excerpt = "+++ b/#[allow
@@ -1 +1 @@
+++ #[allow(clippy::all)]"
        .into();
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Rejected);
    f.workspace.diff_scan_complete = false;
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Incomplete);
    f.workspace.diff_scan_complete = true;
    f.workspace.changed_files_complete = false;
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Incomplete);
    let mut f = load_fixture(include_str!("fixtures/acceptance-replay/s2b.json"));
    f.workspace.changed_files_complete = false;
    assert_eq!(eval_fixture(&f).status, AcceptanceStatus::Incomplete);
}
