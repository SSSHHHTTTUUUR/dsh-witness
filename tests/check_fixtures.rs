//! Shared structured check-classification parity fixtures.

use serde::Deserialize;
use std::path::PathBuf;
use witness_proxy::check::{classify_check_invocation, CheckClassification};

#[derive(Deserialize)]
struct Case {
    id: String,
    program: String,
    args: Vec<String>,
    workdir: String,
    workspace: String,
    verifier_kind: String,
    verification_scope: String,
    proof_eligible: bool,
    eligibility_reason: String,
    may_mutate: bool,
    test_runner: Option<String>,
}

#[derive(Deserialize)]
struct Fixtures {
    schema: String,
    cases: Vec<Case>,
}

fn load() -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/check-fixtures.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let fixtures: Fixtures = serde_json::from_str(&text).expect("parse check fixtures");
    assert_eq!(fixtures.schema, "witness-check-fixtures/1");
    assert!(
        fixtures.cases.len() >= 50,
        "expected at least 50 check fixtures, got {}",
        fixtures.cases.len()
    );
    let mut ids = std::collections::HashSet::new();
    for case in &fixtures.cases {
        assert!(
            ids.insert(case.id.as_str()),
            "duplicate check fixture id: {}",
            case.id
        );
    }
    fixtures
}

#[test]
fn check_classification_matches_shared_fixtures() {
    let fixtures = load();
    let mut failures = Vec::new();
    for case in &fixtures.cases {
        let actual =
            classify_check_invocation(&case.program, &case.args, &case.workdir, &case.workspace);
        let expected = CheckClassification {
            verifier_kind: Box::leak(case.verifier_kind.clone().into_boxed_str()),
            verification_scope: Box::leak(case.verification_scope.clone().into_boxed_str()),
            proof_eligible: case.proof_eligible,
            eligibility_reason: Box::leak(case.eligibility_reason.clone().into_boxed_str()),
            may_mutate: case.may_mutate,
            test_runner: case
                .test_runner
                .as_ref()
                .map(|runner| Box::leak(runner.clone().into_boxed_str()) as &'static str),
        };
        if actual != expected {
            failures.push(format!(
                "{}: expected {expected:?}, got {actual:?}",
                case.id
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "check classification mismatches:\n{}",
        failures.join("\n")
    );
}

#[test]
fn classification_through_bridge_wire_and_acceptance() {
    use serde_json::Value;
    use witness_core::{
        evaluate, AcceptanceStatus, Contract, ObligationKind, RequiredScope, TestOutcome,
        VerificationScope, WorkspaceSnapshot,
    };
    use witness_proxy::acceptance_replay::evidence_store_from_wire;

    // Exercise the real wire serializer with simulated successful processes.
    // Only runners with parsers have a parsed count.
    let output = std::process::Command::new("node").args(["--input-type=module","-e",r#"
        import { readFileSync } from "node:fs";
        import { classifyCheckInvocation, checkInvocationMetadata, shadowTestOutcome } from "./bridge/witness-verifier.mjs";
        import { serializeWireEvidence } from "./bridge/witness-evidence.mjs";
        const cases = JSON.parse(readFileSync("tests/check-fixtures.json")).cases;
        console.log(JSON.stringify(cases.map(c => {
            const cls = classifyCheckInvocation(c);
            const result = {zero_tests:false, tests_passed:cls.test_runner ? 1 : null};
            return serializeWireEvidence([{id:c.id,tool:"run_check",text:c.id,status:"verified",ok:true,
                phase:"current",revision:"0",check:{...cls,...result,status:"passed",check_id:c.id,
                invocation:checkInvocationMetadata(c,c.workspace),test_outcome:shadowTestOutcome(cls,result),
                authorization:"allowed",cleanup_incomplete:false,exit_code:0,freshness:"fresh",
                start_revision:0,end_revision:0,workspace_revision:0}}]);
        })));
    "#]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let wire: Vec<Vec<Value>> = serde_json::from_slice(&output.stdout).unwrap();
    let cases = load().cases;
    assert_eq!(wire.len(), cases.len());
    assert_eq!(cases.len(), 165);
    let base: Value =
        serde_json::from_str(include_str!("fixtures/acceptance-replay/s1b.json")).unwrap();
    let mut contract: Contract = serde_json::from_value(base["contract"].clone()).unwrap();
    contract.obligations.truncate(1);
    let workspace: WorkspaceSnapshot = serde_json::from_value(base["workspace"].clone()).unwrap();
    let mut eligible = 0;
    for (case, entries) in cases.iter().zip(wire) {
        let class =
            classify_check_invocation(&case.program, &case.args, &case.workdir, &case.workspace);
        let store = evidence_store_from_wire(
            &entries,
            &contract.task_id,
            &contract.session_id,
            None,
            vec![],
        )
        .unwrap();
        let check = &store.checks[0];
        assert_eq!(check.verification_scope, class.scope(), "{}", case.id);
        assert_eq!(check.proof_eligible, case.proof_eligible, "{}", case.id);
        if case.proof_eligible {
            eligible += 1;
            assert_ne!(check.verification_scope, VerificationScope::Unknown);
            assert_eq!(
                check.test_outcome,
                if case.verifier_kind != "test" {
                    TestOutcome::NotApplicable
                } else if case.test_runner.is_some() {
                    TestOutcome::NonZero
                } else {
                    TestOutcome::Unknown
                }
            );
        }
        for scope in [
            RequiredScope::Compile,
            RequiredScope::Format,
            RequiredScope::Diff,
            RequiredScope::Lint,
            RequiredScope::Filtered,
            RequiredScope::Full,
            RequiredScope::Any,
        ] {
            let matches = match scope {
                RequiredScope::Compile => case.verification_scope == "compile_only",
                RequiredScope::Format => case.verification_scope == "format",
                RequiredScope::Diff => case.verification_scope == "diff",
                RequiredScope::Lint => case.verification_scope == "lint",
                RequiredScope::Full => case.verification_scope == "full",
                RequiredScope::Filtered => {
                    matches!(case.verification_scope.as_str(), "full" | "filtered")
                }
                RequiredScope::Any => true,
                _ => unreachable!(),
            };
            for require in [true, false] {
                contract.obligations[0].kind = ObligationKind::CheckPass {
                    matcher: None,
                    verifier_kind: if case.proof_eligible {
                        case.verifier_kind.clone()
                    } else {
                        "test".into()
                    },
                    required_scope: scope,
                    require_non_zero_tests: require,
                };
                let verdict = evaluate(&contract, &store, &workspace, &[]);
                assert_eq!(
                    verdict.status == AcceptanceStatus::Accepted,
                    case.proof_eligible && matches && (!require || case.test_runner.is_some()),
                    "{} {scope:?} require={require}",
                    case.id
                );
            }
        }
    }
    assert_eq!(eligible, 60);
}
