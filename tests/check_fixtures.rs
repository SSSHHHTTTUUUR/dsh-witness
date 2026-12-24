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
