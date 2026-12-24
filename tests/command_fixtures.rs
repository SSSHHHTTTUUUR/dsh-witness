//! Shared mutation/verifier fixtures consumed by both Rust and the bridge.

use serde::Deserialize;
use std::path::PathBuf;
use witness_proxy::{is_mutating, is_verifier};

#[derive(Deserialize)]
struct Case {
    id: String,
    command: String,
    mutating: bool,
    verifier: bool,
}

#[derive(Deserialize)]
struct Fixtures {
    schema: String,
    cases: Vec<Case>,
}

fn load() -> Fixtures {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/command-fixtures.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let fixtures: Fixtures = serde_json::from_str(&text).expect("parse command fixtures");
    assert_eq!(fixtures.schema, "witness-command-fixtures/1");
    fixtures
}

#[test]
fn shared_command_fixtures_match_rust() {
    let fixtures = load();
    assert!(fixtures.cases.len() >= 30);
    for case in &fixtures.cases {
        assert_eq!(
            is_mutating("bash", &case.command),
            case.mutating,
            "case {} mutation: {}",
            case.id,
            case.command
        );
        assert_eq!(
            is_verifier(&case.command),
            case.verifier,
            "case {} verifier: {}",
            case.id,
            case.command
        );
    }
}
