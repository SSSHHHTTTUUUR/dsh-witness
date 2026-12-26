//! Integration tests for `acceptance_mode`, `POST /witness/accept`,
//! targeted batched `SemanticReview`, digest caching, CAS commit, continuation
//! cap, `required_checks[]`, and orchestrator-only `GET /witness/receipt`.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use reqwest::Client;
use serde_json::{json, Value};
use witness_proxy::{
    parse_cli, AcceptanceMode, Cli, CliParse, DecisionsRoute, FileConfig, ProxyApp, Settings,
    WorkflowMode,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "witness-enforce-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Clone)]
struct MockJudge {
    calls: Arc<AtomicUsize>,
    payloads: Arc<Mutex<Vec<Value>>>,
    mode: Arc<Mutex<MockMode>>,
}

#[derive(Clone)]
enum MockMode {
    PassAll,
    PassWithBlockers,
    PassWithMalformedBlockers(Value),
    Malformed,
    Http500,
    SleepMs(u64),
    MutateWorkspaceThenPass(PathBuf),
    LegacyDiagnostic,
    BarrierThenChoice {
        choice: &'static str,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    },
}

impl MockJudge {
    fn new(mode: MockMode) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            payloads: Arc::new(Mutex::new(Vec::new())),
            mode: Arc::new(Mutex::new(mode)),
        }
    }

    fn set_mode(&self, mode: MockMode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn last_payload(&self) -> Option<Value> {
        self.payloads.lock().unwrap().last().cloned()
    }
}

async fn spawn_mock_judge(judge: MockJudge) -> SocketAddr {
    let app = Router::new().fallback(post(move |Json(payload): Json<Value>| {
        let judge = judge.clone();
        async move {
            judge.calls.fetch_add(1, Ordering::SeqCst);
            judge.payloads.lock().unwrap().push(payload.clone());
            let mode = judge.mode.lock().unwrap().clone();
            match mode {
                MockMode::Http500 => (StatusCode::INTERNAL_SERVER_ERROR, "boom".to_string()),
                MockMode::Malformed => (StatusCode::OK, "not-json{".to_string()),
                MockMode::SleepMs(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    (StatusCode::OK, json!({ "answers": {} }).to_string())
                }
                MockMode::MutateWorkspaceThenPass(path) => {
                    fs::write(&path, "mutated-mid-judge\n").unwrap();
                    let answers = build_pass_answers(&payload, false);
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
                MockMode::PassWithBlockers => {
                    let answers = build_pass_answers(&payload, true);
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
                MockMode::PassWithMalformedBlockers(bad) => {
                    let mut answers = build_pass_answers(&payload, false);
                    for val in answers.values_mut() {
                        val["blockers"] = bad.clone();
                    }
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
                MockMode::BarrierThenChoice {
                    choice,
                    entered,
                    release,
                } => {
                    entered.notify_one();
                    release.notified().await;
                    let mut answers = serde_json::Map::new();
                    if let Some(questions) = payload.get("questions").and_then(Value::as_object) {
                        for key in questions.keys() {
                            answers.insert(
                                key.clone(),
                                json!({ "type": "choice", "choice": choice, "reason": "barrier" }),
                            );
                        }
                    }
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
                MockMode::PassAll => {
                    let answers = build_pass_answers(&payload, false);
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
                MockMode::LegacyDiagnostic => {
                    let mut answers = serde_json::Map::new();
                    if let Some(questions) = payload.get("questions").and_then(Value::as_object) {
                        for key in questions.keys() {
                            let choice = if key == "coverage" { "complete" } else { "e0" };
                            answers.insert(
                                key.clone(),
                                json!({ "type": "choice", "choice": choice, "confidence": 0.95 }),
                            );
                        }
                    }
                    (StatusCode::OK, json!({ "answers": answers }).to_string())
                }
            }
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn build_pass_answers(payload: &Value, with_blockers: bool) -> serde_json::Map<String, Value> {
    let mut answers = serde_json::Map::new();
    if let Some(questions) = payload.get("questions").and_then(Value::as_object) {
        for key in questions.keys() {
            let mut item = json!({
                "type": "choice",
                "choice": "pass",
                "reason": "supported by diff and checks",
            });
            if with_blockers {
                item["blockers"] = json!(["unresolved edge case"]);
            }
            answers.insert(key.clone(), item);
        }
    }
    answers
}

async fn spawn_proxy(
    tag: &str,
    acceptance_mode: AcceptanceMode,
    judge: MockJudge,
    judge_timeout_secs: u64,
) -> (SocketAddr, PathBuf, PathBuf, PathBuf) {
    let upstream_addr = spawn_mock_judge(judge).await;
    let dir = temp_dir(tag);
    let verdicts_path = dir.join("verdicts.jsonl");
    let token_path = dir.join("control-token");
    let workspace = dir.join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(&token_path, "worker-token\n").unwrap();
    let file = FileConfig {
        upstream_proxy: format!("http://{upstream_addr}"),
        worker_origin: format!("http://{upstream_addr}/inference/go/"),
        verdicts_path: Some(verdicts_path.clone()),
        workflow_mode: WorkflowMode::Advisory,
        experimental_review: true,
        automatic_diagnostics: true,
        acceptance_mode,
        judge_timeout_secs,
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(token_path),
        acceptance_mode: None,
        run_id: None,
    };
    let mut settings = Settings::from_file(file, &cli, "go-key".into(), String::new()).unwrap();
    settings.orchestrator_token = Some("orch-token".into());
    settings.workspace_root = workspace.clone();
    let app = ProxyApp::new(settings).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.router()).await.unwrap();
    });
    (addr, verdicts_path, workspace, dir)
}

fn start_check_event(task_id: &str, event_id: &str, check_id: &str) -> Value {
    json!({
        "task_id": task_id,
        "event_id": event_id,
        "type": "check_started",
        "check_id": check_id,
        "program": "cargo",
        "argv": ["cargo", "test"],
        "cwd_rel": "."
    })
}

fn pass_check_event(task_id: &str, check_id: &str, verifier_kind: &str, scope: &str) -> Value {
    json!({
        "task_id": task_id,
        "event_id": format!("cf-{check_id}"),
        "type": "check_finished",
        "check_id": check_id,
        "status": "passed",
        "output_tail": format!("{verifier_kind} ok: 3 passed; 0 failed"),
        "check": {
            "verifier_kind": verifier_kind,
            "verification_scope": scope,
            "proof_eligible": true,
            "authorization": "allowed",
            "cleanup_incomplete": false,
            "exit_code": 0,
            "freshness": "fresh",
            "zero_tests": false,
            "test_outcome": "non_zero",
            "invocation": {
                "runner": "cargo",
                "subcommand": "test",
                "cwd_rel": ".",
                "args": ["test"]
            }
        }
    })
}

fn fail_check_event(task_id: &str, check_id: &str, verifier_kind: &str, scope: &str) -> Value {
    json!({
        "task_id": task_id,
        "event_id": format!("cf-{check_id}"),
        "type": "check_finished",
        "check_id": check_id,
        "status": "failed",
        "output_tail": "test failed",
        "check": {
            "verifier_kind": verifier_kind,
            "verification_scope": scope,
            "proof_eligible": true,
            "authorization": "allowed",
            "cleanup_incomplete": false,
            "exit_code": 1,
            "freshness": "fresh",
            "zero_tests": false,
            "test_outcome": "non_zero",
            "invocation": {
                "runner": "cargo",
                "subcommand": "test",
                "cwd_rel": ".",
                "args": ["test"]
            }
        }
    })
}

fn zero_tests_check_event(task_id: &str, check_id: &str) -> Value {
    json!({
        "task_id": task_id,
        "event_id": format!("cf-{check_id}"),
        "type": "check_finished",
        "check_id": check_id,
        "status": "zero_tests",
        "output_tail": "running 0 tests",
        "check": {
            "verifier_kind": "test",
            "verification_scope": "full",
            "proof_eligible": true,
            "authorization": "allowed",
            "cleanup_incomplete": false,
            "exit_code": 0,
            "freshness": "fresh",
            "zero_tests": true,
            "test_outcome": "zero",
            "invocation": {
                "runner": "cargo",
                "subcommand": "test",
                "cwd_rel": ".",
                "args": ["test"]
            }
        }
    })
}

#[test]
fn acceptance_mode_cli_parses_and_rejects_invalid() {
    let parsed = parse_cli(["witness-proxy", "--acceptance-mode", "enforce_explicit"]).unwrap();
    let CliParse::Run(cli) = parsed else {
        panic!("expected CliParse::Run");
    };
    assert_eq!(cli.acceptance_mode, Some(AcceptanceMode::EnforceExplicit));
    assert!(parse_cli(["witness-proxy", "--acceptance-mode=off"]).is_ok());
    assert!(parse_cli(["witness-proxy", "--acceptance-mode", "bogus"]).is_err());
    // Existing policy `--mode` flag remains rejected.
    assert!(parse_cli(["witness-proxy", "--mode", "enforce"]).is_err());
}

#[tokio::test]
async fn shadow_and_off_modes_never_enforce_and_config_exposes_mode() {
    let judge = MockJudge::new(MockMode::LegacyDiagnostic);
    let (addr, _logs, _ws, dir) =
        spawn_proxy("shadow-mode", AcceptanceMode::Shadow, judge.clone(), 5).await;
    let client = Client::new();
    let base = format!("http://{addr}");

    let cfg: Value = client
        .get(format!("{base}/witness/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg["acceptance_mode"], "shadow");

    // Register an explicit contract; in shadow mode POST /witness/accept still returns enforced=false.
    let res = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "orch-token")
        .json(&json!({
            "expected_revision": 0,
            "task_id": "t-shadow",
            "task_mode": "fix",
            "obligations": [{
                "id": "sem",
                "origin": "user",
                "blocking": true,
                "phase": "any",
                "kind": { "type": "semantic_review", "claim": "Safe change" }
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    let accept: Value = client
        .post(format!("{base}/witness/accept"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": "t-shadow", "goal": "Safe change" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(accept["enforced"], false);
    assert_eq!(accept["acceptance_mode"], "shadow");
    assert_eq!(accept["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 0);
    fs::remove_dir_all(&dir).unwrap();

    // `off` mode disables witness-core evaluation on /witness/accept and /witness/evaluate.
    let judge_off = MockJudge::new(MockMode::PassAll);
    let (addr_off, _logs_off, _ws_off, dir_off) =
        spawn_proxy("off-mode", AcceptanceMode::Off, judge_off.clone(), 5).await;
    let base_off = format!("http://{addr_off}");
    let eval_off: Value = client
        .post(format!("{base_off}/witness/evaluate"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": "t-off", "evaluation_source": "turn_stop" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(eval_off["status"], "disabled");
    let accept_off: Value = client
        .post(format!("{base_off}/witness/accept"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": "t-off" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(accept_off["enforced"], false);
    assert_eq!(accept_off["acceptance_mode"], "off");
    assert_eq!(judge_off.call_count(), 0);
    fs::remove_dir_all(&dir_off).unwrap();
}

#[tokio::test]
async fn enforce_explicit_skips_heuristic_and_enforces_deterministic_with_continuation_cap() {
    let judge = MockJudge::new(MockMode::PassAll);
    let (addr, verdicts_path, ws, dir) = spawn_proxy(
        "det-only",
        AcceptanceMode::EnforceExplicit,
        judge.clone(),
        5,
    )
    .await;
    let client = Client::new();
    let base = format!("http://{addr}");

    let post = |path: &str, token: &str| {
        client
            .post(format!("{base}/witness/{path}"))
            .header("x-witness-session", "s-det")
            .header("x-witness-agent", "a-det")
            .header("x-witness-control-token", token)
    };

    // No explicit contract -> enforced=false, 0 judge calls.
    let no_contract: Value = post("accept", "worker-token")
        .json(&json!({
            "task_id": "t-heur",
            "goal": "Fix bug and run cargo test",
            "requirements": ["Run cargo test"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(no_contract["enforced"], false);
    assert_eq!(no_contract["reason"], "no_explicit_contract");
    assert_eq!(judge.call_count(), 0);

    // Invalid whitespace task_id -> 400.
    assert_eq!(
        post("accept", "worker-token")
            .json(&json!({ "task_id": " bad " }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    // Oversized body (> 64 KiB) -> 413.
    let huge = format!(
        r#"{{"task_id":"t-big","report_text":"{}"}}"#,
        "x".repeat(70 * 1024)
    );
    assert_eq!(
        post("accept", "worker-token")
            .header("content-type", "application/json")
            .body(huge)
            .send()
            .await
            .unwrap()
            .status(),
        413
    );

    // Receipt before any explicit accept -> 404 for orchestrator, 403 for worker.
    assert_eq!(
        client
            .get(format!("{base}/witness/receipt"))
            .header("x-witness-control-token", "worker-token")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .get(format!("{base}/witness/receipt"))
            .header("x-witness-control-token", "orch-token")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // Register deterministic-only explicit contract.
    assert_eq!(
        post("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-det",
                "contract_id": "det-contract",
                "task_mode": "fix",
                "obligations": [{
                    "id": "unit-tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": {
                        "type": "check_pass",
                        "verifier_kind": "test",
                        "required_scope": "full",
                        "require_non_zero_tests": true
                    }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 1st accept with missing check -> incomplete, required_checks populated, continuation_allowed=true.
    let first: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-det" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(first["enforced"], true);
    assert_eq!(first["status"], "incomplete");
    assert_eq!(first["semantic_calls"], 0);
    assert_eq!(first["continuations_used"], 1);
    assert_eq!(first["continuation_allowed"], true);
    assert_eq!(first["required_checks"][0]["goal_id"], "unit-tests");
    assert_eq!(first["required_checks"][0]["verifier_kind"], "test");
    assert_eq!(first["required_checks"][0]["required_scope"], "full");
    assert_eq!(first["required_checks"][0]["require_non_zero_tests"], true);
    assert_eq!(first["required_checks"][0]["phase"], "post_edit");
    assert_eq!(judge.call_count(), 0);

    // 2nd incomplete -> continuation_allowed=false (MAX_AUTO_CONTINUATIONS=1).
    let second: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-det" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(second["status"], "incomplete");
    assert_eq!(second["continuations_used"], 1);
    assert_eq!(second["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 0);

    // Edit file + pass post-edit check -> Accepted with 0 judge calls.
    fs::write(ws.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    for ev in [
        json!({ "task_id": "t-det", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        json!({ "task_id": "t-det", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["lib.rs"] }),
        start_check_event("t-det", "cs-1", "chk-1"),
        pass_check_event("t-det", "chk-1", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    let accepted: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-det" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(accepted["enforced"], true);
    assert_eq!(accepted["status"], "accepted");
    assert_eq!(accepted["blocking"]["total"], 1);
    assert_eq!(accepted["blocking"]["satisfied"], 1);
    assert_eq!(accepted["required_checks"].as_array().unwrap().len(), 0);
    assert_eq!(accepted["semantic_calls"], 0);
    assert_eq!(accepted["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 0);

    // Worker token denied on GET /witness/receipt; orchestrator gets complete receipt (unscoped too).
    assert_eq!(
        client
            .get(format!("{base}/witness/receipt?task_id=t-det"))
            .header("x-witness-session", "s-det")
            .header("x-witness-agent", "a-det")
            .header("x-witness-control-token", "worker-token")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let receipt: Value = client
        .get(format!("{base}/witness/receipt"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipt["schema_version"], 1);
    assert_eq!(receipt["task_id"], "t-det");
    assert_eq!(receipt["contract_id"], "det-contract");
    assert_eq!(receipt["contract_revision"], 1);
    assert_eq!(receipt["contract_source"], "explicit");
    assert_eq!(receipt["acceptance_mode"], "enforce_explicit");
    assert_eq!(receipt["enforced"], true);
    assert_eq!(receipt["status"], "accepted");
    assert_eq!(receipt["proof_status"], "accepted");
    assert_eq!(receipt["changed_files_complete"], true);
    assert_eq!(receipt["diff_scan_complete"], true);
    assert_eq!(receipt["blocking_total"], 1);
    assert_eq!(receipt["blocking_satisfied"], 1);
    assert_eq!(receipt["semantic_calls"], 0);
    assert_eq!(receipt["continuations_used"], 1);
    assert!(receipt["timestamp_ms"].as_u64().unwrap() > 0);
    assert!(receipt["baseline_digest"].as_str().is_some());
    assert!(receipt["current_digest"].as_str().is_some());

    // Verify verdicts.jsonl recorded compact entry with no secrets.
    let log_text = fs::read_to_string(&verdicts_path).unwrap();
    assert!(log_text.contains(r#""contract_id":"det-contract""#));
    assert!(!log_text.contains("worker-token"));
    assert!(!log_text.contains("orch-token"));

    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn hybrid_semantic_batch_cache_invalidation_inconclusive_cas_and_history_lost() {
    let judge = MockJudge::new(MockMode::PassAll);
    let (addr, _logs, ws, dir) =
        spawn_proxy("hybrid", AcceptanceMode::EnforceExplicit, judge.clone(), 1).await;
    let client = Client::new();
    let base = format!("http://{addr}");

    let post = |path: &str, token: &str| {
        client
            .post(format!("{base}/witness/{path}"))
            .header("x-witness-session", "s-hyb")
            .header("x-witness-agent", "a-hyb")
            .header("x-witness-control-token", token)
    };

    fs::write(ws.join("app.rs"), "pub fn v() -> i32 { 0 }\n").unwrap();
    let contract_v1 = json!({
        "expected_revision": 0,
        "task_id": "t-hyb",
        "contract_id": "hyb-contract",
        "task_mode": "fix",
        "obligations": [
            {
                "id": "det-test",
                "origin": "user",
                "blocking": true,
                "phase": "post_edit",
                "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
            },
            {
                "id": "sem-api",
                "origin": "user",
                "blocking": true,
                "phase": "post_edit",
                "kind": { "type": "semantic_review", "claim": "Public API stays backwards compatible" }
            },
            {
                "id": "sem-clean",
                "origin": "user",
                "blocking": true,
                "phase": "post_edit",
                "kind": { "type": "semantic_review", "claim": "Error handling is preserved" }
            }
        ]
    });
    assert_eq!(
        post("contracts", "orch-token")
            .json(&contract_v1)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 1. Deterministic check missing -> 0 judge calls!
    let r0: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r0["status"], "incomplete");
    assert_eq!(r0["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 0);

    // 2. Deterministic check fails -> Rejected, 0 judge calls, continuation_allowed=false.
    fs::write(
        ws.join("app.rs"),
        format!("pub fn v() -> i32 {{ 1 }}\n// {}\n", "a".repeat(10 * 1024)),
    )
    .unwrap();
    for ev in [
        json!({ "task_id": "t-hyb", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        json!({ "task_id": "t-hyb", "event_id": "mut1", "type": "mutation_observed", "source": "edit", "paths": ["app.rs"] }),
        start_check_event("t-hyb", "cs-fail", "chk-fail"),
        fail_check_event("t-hyb", "chk-fail", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let r_fail: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_fail["status"], "rejected");
    assert_eq!(r_fail["continuation_allowed"], false);
    assert_eq!(r_fail["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 0);

    // 3. Deterministic check passes on new rev -> 1 batched judge call with only pending semantic claims + scrubbed diff.
    fs::write(
        ws.join("app.rs"),
        format!(
            "pub fn v() -> i32 {{ 2 }}\n// sk-secret1234567890\n// {}\n",
            "b".repeat(2 * 1024)
        ),
    )
    .unwrap();
    for ev in [
        json!({ "task_id": "t-hyb", "event_id": "mut2", "type": "mutation_observed", "source": "edit", "paths": ["app.rs"] }),
        start_check_event("t-hyb", "cs-ok", "chk-ok"),
        pass_check_event("t-hyb", "chk-ok", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let r_ok: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ok["status"], "accepted", "{r_ok}");
    assert_eq!(r_ok["semantic_calls"], 1);
    assert_eq!(judge.call_count(), 1);
    let sent = judge.last_payload().unwrap();
    let q_keys: Vec<_> = sent["questions"].as_object().unwrap().keys().collect();
    assert_eq!(
        q_keys.len(),
        2,
        "expected 2 batched semantic questions: {q_keys:?}"
    );
    let diff_excerpt = sent["state"]["scrubbed_diff"][0]["excerpt"]
        .as_str()
        .unwrap();
    assert!(
        diff_excerpt.len() <= 8 * 1024,
        "excerpt exceeded 8 KiB: {}",
        diff_excerpt.len()
    );
    assert!(!diff_excerpt.contains("sk-secret1234567890"));
    assert_eq!(sent["state"]["workspace"]["diff_truncated"], false);
    assert_eq!(sent["state"]["workspace"]["changed_files_complete"], true);

    // 4. Repeat accept on unchanged snapshot -> cache hit, 0 extra judge calls.
    let r_cached: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_cached["status"], "accepted");
    assert_eq!(r_cached["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 1);

    // 5. Contract amendment invalidates cache and preserves continuations_used (1).
    let mut contract_v2 = contract_v1.clone();
    contract_v2["expected_revision"] = 1.into();
    contract_v2["allow_weaken"] = true.into();
    contract_v2["obligations"][1]["kind"]["claim"] = json!("Public API unchanged and documented");
    assert_eq!(
        post("contracts", "orch-token")
            .json(&contract_v2)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 5a. Judge returning "pass" with non-empty blockers -> Inconclusive, not cached, continuation_allowed=false.
    judge.set_mode(MockMode::PassWithBlockers);
    let r_blk: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_blk["status"], "incomplete", "{r_blk}");
    assert_eq!(r_blk["inconclusive"], true);
    assert_eq!(r_blk["continuation_allowed"], false);
    assert_eq!(r_blk["continuations_used"], 1);
    assert_eq!(judge.call_count(), 2);

    // 5b. Malformed JSON -> Inconclusive (proves 5a was not cached either).
    judge.set_mode(MockMode::Malformed);
    let r_bad: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_bad["status"], "incomplete");
    assert_eq!(r_bad["inconclusive"], true);
    assert_eq!(r_bad["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 3);

    // 5c. HTTP 500 -> Inconclusive.
    judge.set_mode(MockMode::Http500);
    let r_500: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_500["status"], "incomplete");
    assert_eq!(r_500["inconclusive"], true);
    assert_eq!(r_500["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 4);

    // 5d. Judge timeout -> Inconclusive (1s timeout).
    judge.set_mode(MockMode::SleepMs(1500));
    let r_to: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_to["status"], "incomplete");
    assert_eq!(r_to["inconclusive"], true);
    assert_eq!(r_to["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 5);

    // 6. Mid-judge workspace mutation -> CAS discards positive response with 409.
    judge.set_mode(MockMode::MutateWorkspaceThenPass(ws.join("app.rs")));
    let r_cas = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cas.status(), 409);
    let cas_body: Value = r_cas.json().await.unwrap();
    assert_eq!(cas_body["enforced"], true);
    assert_eq!(cas_body["continuation_allowed"], false);
    assert_eq!(judge.call_count(), 6);

    // Receipt must NOT have been overwritten with accepted.
    let receipt_after_cas: Value = client
        .get(format!("{base}/witness/receipt?task_id=t-hyb"))
        .header("x-witness-session", "s-hyb")
        .header("x-witness-agent", "a-hyb")
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(receipt_after_cas["status"], "accepted");

    // 7. After mid-judge edit, deterministic check is now stale -> 0 judge calls!
    judge.set_mode(MockMode::PassAll);
    let r_stale: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_stale["status"], "incomplete");
    assert_eq!(r_stale["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 6);

    // 8. Re-passing deterministic check on current revision -> 1 fresh judge call -> accepted.
    for ev in [
        start_check_event("t-hyb", "cs-ok-2", "chk-ok-2"),
        pass_check_event("t-hyb", "chk-ok-2", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let r_final: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_final["status"], "accepted");
    assert_eq!(r_final["semantic_calls"], 1);
    assert_eq!(judge.call_count(), 7);

    // 9. history_lost fails closed with 0 judge calls and continuation_allowed=false.
    assert_eq!(
        post("events", "worker-token")
            .json(&json!({
                "task_id": "t-hyb",
                "event_id": "lost-1",
                "type": "mutation_observed",
                "source": "edit",
                "paths": [],
                "history_lost": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let r_lost: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-hyb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_lost["enforced"], true);
    assert_eq!(r_lost["status"], "incomplete");
    assert_eq!(r_lost["continuation_allowed"], false);
    assert_eq!(r_lost["semantic_calls"], 0);
    assert_eq!(judge.call_count(), 7);

    // Wait briefly so any stray task is settled before deleting tempdir.
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn review_regressions_blockers_evidence_filter_and_concurrent_cas() {
    let judge = MockJudge::new(MockMode::PassAll);
    let (addr, _logs, ws, dir) = spawn_proxy(
        "regressions",
        AcceptanceMode::EnforceExplicit,
        judge.clone(),
        5,
    )
    .await;
    let client = Client::new();
    let base = format!("http://{addr}");
    let post = |path: &str, token: &str| {
        client
            .post(format!("{base}/witness/{path}"))
            .header("x-witness-session", "s-reg")
            .header("x-witness-agent", "a-reg")
            .header("x-witness-control-token", token)
    };

    fs::write(ws.join("main.rs"), "fn main() {}\n").unwrap();
    assert_eq!(
        post("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-reg",
                "task_mode": "fix",
                "obligations": [
                    {
                        "id": "test-ok",
                        "origin": "user",
                        "blocking": true,
                        "phase": "post_edit",
                        "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                    },
                    {
                        "id": "sem",
                        "origin": "user",
                        "blocking": true,
                        "phase": "post_edit",
                        "kind": { "type": "semantic_review", "claim": "Error paths handled cleanly" }
                    }
                ]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // consume_continuation=false must not burn the single continuation budget.
    let probe: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-reg", "consume_continuation": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(probe["status"], "incomplete");
    assert_eq!(probe["continuations_used"], 0);
    assert_eq!(probe["continuation_allowed"], false);

    // Seed stale rev-0 passing check + rev-1 failed check + rev-1 passing check.
    fs::write(ws.join("main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
    for ev in [
        json!({ "task_id": "t-reg", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        start_check_event("t-reg", "cs-old", "chk-old"),
        pass_check_event("t-reg", "chk-old", "test", "full"),
        json!({ "task_id": "t-reg", "event_id": "mut1", "type": "mutation_observed", "source": "edit", "paths": ["main.rs"] }),
        start_check_event("t-reg", "cs-refuted", "chk-refuted"),
        pass_check_event("t-reg", "chk-refuted", "test", "full"),
        start_check_event("t-reg", "cs-fail", "chk-fail"),
        fail_check_event("t-reg", "chk-fail", "test", "full"),
        start_check_event("t-reg", "cs-ok", "chk-ok"),
        pass_check_event("t-reg", "chk-ok", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }

    // 1. Non-array string and non-string array blockers with choice="pass" must fail closed (Inconclusive, uncached).
    for bad in [json!("missing error handling"), json!([123])] {
        judge.set_mode(MockMode::PassWithMalformedBlockers(bad));
        let resp: Value = post("accept", "worker-token")
            .json(&json!({ "task_id": "t-reg" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp["status"], "incomplete", "{resp}");
        assert_eq!(resp["inconclusive"], true, "{resp}");
        assert_eq!(resp["continuation_allowed"], false, "{resp}");
    }

    // 2. verified_evidence.checks sent to the judge must ONLY contain current surviving chk-ok
    // (never stale chk-old, same-generation refuted chk-refuted, or failed chk-fail).
    let sent = judge.last_payload().unwrap();
    let check_ids: Vec<&str> = sent["state"]["verified_evidence"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["check_id"].as_str().unwrap())
        .collect();
    assert_eq!(check_ids, vec!["chk-ok"], "{sent}");

    // 3. Concurrent POST /witness/accept race: Fail commits first, racing Pass must fail CAS with 409 and preserve Fail + rejected receipt.
    let entered_a = Arc::new(tokio::sync::Notify::new());
    let release_a = Arc::new(tokio::sync::Notify::new());
    judge.set_mode(MockMode::BarrierThenChoice {
        choice: "fail",
        entered: entered_a.clone(),
        release: release_a.clone(),
    });
    let client_a = client.clone();
    let base_a = base.clone();
    let fut_a = tokio::spawn(async move {
        client_a
            .post(format!("{base_a}/witness/accept"))
            .header("x-witness-session", "s-reg")
            .header("x-witness-agent", "a-reg")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "task_id": "t-reg" }))
            .send()
            .await
            .unwrap()
    });
    entered_a.notified().await;

    let entered_b = Arc::new(tokio::sync::Notify::new());
    let release_b = Arc::new(tokio::sync::Notify::new());
    judge.set_mode(MockMode::BarrierThenChoice {
        choice: "pass",
        entered: entered_b.clone(),
        release: release_b.clone(),
    });
    let client_b = client.clone();
    let base_b = base.clone();
    let fut_b = tokio::spawn(async move {
        client_b
            .post(format!("{base_b}/witness/accept"))
            .header("x-witness-session", "s-reg")
            .header("x-witness-agent", "a-reg")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "task_id": "t-reg" }))
            .send()
            .await
            .unwrap()
    });
    entered_b.notified().await;

    // Release A (Fail) first and wait for it to finish committing.
    release_a.notify_one();
    let resp_a = fut_a.await.unwrap();
    assert_eq!(resp_a.status(), 200);
    let body_a: Value = resp_a.json().await.unwrap();
    assert_eq!(body_a["status"], "rejected");

    // Release B (Pass) after A committed -> must be rejected with 409 via review_commit_epoch.
    release_b.notify_one();
    let resp_b = fut_b.await.unwrap();
    assert_eq!(resp_b.status(), 409);

    let receipt: Value = client
        .get(format!("{base}/witness/receipt?task_id=t-reg"))
        .header("x-witness-session", "s-reg")
        .header("x-witness-agent", "a-reg")
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipt["status"], "rejected");

    // Repeat accept hits cached Fail with 0 judge calls.
    let calls_before = judge.call_count();
    let cached_fail: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-reg" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cached_fail["status"], "rejected");
    assert_eq!(cached_fail["semantic_calls"], 0);
    assert_eq!(judge.call_count(), calls_before);

    // 4. history_lost=true on POST /witness/accept fails closed with event_history_lost.
    let lost: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-reg", "history_lost": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lost["enforced"], true);
    assert_ne!(lost["status"], "accepted");
    assert_eq!(lost["continuation_allowed"], false);
    assert_eq!(lost["reason"], "event_history_lost");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn receipt_terminality_freshness_concurrent_zero_tests_invocation_and_semantic_hygiene() {
    let judge = MockJudge::new(MockMode::PassAll);
    let (addr, _logs, ws, dir) = spawn_proxy(
        "pass1-e2e",
        AcceptanceMode::EnforceExplicit,
        judge.clone(),
        5,
    )
    .await;
    let client = Client::new();
    let base = format!("http://{addr}");
    let post = |path: &str, token: &str| {
        client
            .post(format!("{base}/witness/{path}"))
            .header("x-witness-session", "s-p1")
            .header("x-witness-agent", "a-p1")
            .header("x-witness-control-token", token)
    };
    let get_receipt = |task_id: &str| {
        client
            .get(format!("{base}/witness/receipt?task_id={task_id}"))
            .header("x-witness-session", "s-p1")
            .header("x-witness-agent", "a-p1")
            .header("x-witness-control-token", "orch-token")
    };

    // 1. Accepted receipt is preserved across preview (consume_continuation=false),
    // invalidated by new ledger events, and returns 409 receipt_stale on on-disk drift.
    assert_eq!(
        post("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-rcpt",
                "task_mode": "fix",
                "obligations": [{
                    "id": "tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    fs::write(ws.join("f.rs"), "pub fn a() {}\n").unwrap();
    for ev in [
        json!({ "task_id": "t-rcpt", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        json!({ "task_id": "t-rcpt", "event_id": "mut1", "type": "mutation_observed", "source": "edit", "paths": ["f.rs"] }),
        start_check_event("t-rcpt", "cs-1", "chk-1"),
        pass_check_event("t-rcpt", "chk-1", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let acc: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-rcpt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acc["status"], "accepted");

    // Preview does NOT overwrite latest_receipt.
    let preview: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-rcpt", "consume_continuation": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview["status"], "accepted");
    let rcpt_ok = get_receipt("t-rcpt").send().await.unwrap();
    assert_eq!(rcpt_ok.status(), 200);
    let rcpt_body: Value = rcpt_ok.json().await.unwrap();
    assert_eq!(rcpt_body["status"], "accepted");

    // On-disk mutation after acceptance -> GET /witness/receipt returns 409 receipt_stale.
    fs::write(ws.join("f.rs"), "pub fn drifted() {}\n").unwrap();
    let stale_res = get_receipt("t-rcpt").send().await.unwrap();
    assert_eq!(stale_res.status(), 409);
    let stale_body: Value = stale_res.json().await.unwrap();
    assert_eq!(stale_body["error"], "receipt_stale");

    // Subsequent ledger event invalidates latest_receipt -> 404 not_finalized.
    assert_eq!(
        post("events", "worker-token")
            .json(&json!({ "task_id": "t-rcpt", "event_id": "mut2", "type": "mutation_observed", "source": "edit", "paths": ["f.rs"] }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let after_ev = get_receipt("t-rcpt").send().await.unwrap();
    assert_eq!(after_ev.status(), 404);
    let after_ev_body: Value = after_ev.json().await.unwrap();
    assert_eq!(after_ev_body["error"], "not_finalized");

    // 2. Concurrent checks (start A -> start B -> finish B fail -> finish A pass) stay rejected.
    assert_eq!(
        post("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-conc",
                "task_mode": "fix",
                "obligations": [{
                    "id": "tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for ev in [
        json!({ "task_id": "t-conc", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        json!({ "task_id": "t-conc", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["f.rs"] }),
        start_check_event("t-conc", "cs-a", "chk-a"),
        start_check_event("t-conc", "cs-b", "chk-b"),
        fail_check_event("t-conc", "chk-b", "test", "full"),
        pass_check_event("t-conc", "chk-a", "test", "full"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let conc: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-conc" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conc["status"], "rejected", "{conc}");

    // 3. Pass followed by zero_tests in the same generation does NOT accept.
    assert_eq!(
        post("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-zero",
                "task_mode": "fix",
                "obligations": [{
                    "id": "tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for ev in [
        json!({ "task_id": "t-zero", "event_id": "ts", "type": "task_started", "workspace_root": ws }),
        json!({ "task_id": "t-zero", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["f.rs"] }),
        start_check_event("t-zero", "cs-p", "chk-p"),
        pass_check_event("t-zero", "chk-p", "test", "full"),
        start_check_event("t-zero", "cs-z", "chk-z"),
        zero_tests_check_event("t-zero", "chk-z"),
    ] {
        assert_eq!(
            post("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let zero_resp: Value = post("accept", "worker-token")
        .json(&json!({ "task_id": "t-zero" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(zero_resp["status"], "accepted", "{zero_resp}");
    assert_eq!(zero_resp["remaining"][0]["reason"], "zero_tests");

    // 4. Mismatched check_finished vs check_started and missing invocation on proof-eligible check fail closed (409).
    assert_eq!(
        post("events", "worker-token")
            .json(&start_check_event("t-zero", "cs-mis", "chk-mis"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let mismatch = post("events", "worker-token")
        .json(&json!({
            "task_id": "t-zero",
            "event_id": "cf-mis",
            "type": "check_finished",
            "check_id": "chk-mis",
            "status": "passed",
            "check": {
                "verifier_kind": "test",
                "verification_scope": "full",
                "proof_eligible": true,
                "authorization": "allowed",
                "cleanup_incomplete": false,
                "exit_code": 0,
                "freshness": "fresh",
                "invocation": { "runner": "cargo", "subcommand": "test", "cwd_rel": ".", "args": ["test", "--lib"] }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status(), 409);

    assert_eq!(
        post("events", "worker-token")
            .json(&json!({ "task_id": "t-zero", "event_id": "cs-noinv", "type": "check_started", "check_id": "chk-noinv" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let no_inv = post("events", "worker-token")
        .json(&json!({
            "task_id": "t-zero",
            "event_id": "cf-noinv",
            "type": "check_finished",
            "check_id": "chk-noinv",
            "status": "passed",
            "check": {
                "verifier_kind": "test",
                "verification_scope": "full",
                "proof_eligible": true,
                "authorization": "allowed",
                "cleanup_incomplete": false,
                "exit_code": 0
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_inv.status(), 409);

    // Worker cannot spoof spec_id in check_finished.
    assert_eq!(
        post("events", "worker-token")
            .json(&start_check_event("t-zero", "cs-spec", "chk-spec"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let spoof_spec = post("events", "worker-token")
        .json(&json!({
            "task_id": "t-zero",
            "event_id": "cf-spec",
            "type": "check_finished",
            "check_id": "chk-spec",
            "status": "passed",
            "check": {
                "verifier_kind": "test",
                "verification_scope": "full",
                "proof_eligible": true,
                "authorization": "allowed",
                "cleanup_incomplete": false,
                "exit_code": 0,
                "freshness": "fresh",
                "invocation": { "spec_id": "forged", "runner": "cargo", "subcommand": "test", "cwd_rel": ".", "args": ["test"] }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_spec.status(), 409);

    // 5. Semantic hygiene: refuted check excluded from verified_evidence, report_text separated & excluded from cache digest,
    //    rewording report_text preserves Fail with 0 extra judge calls, and diff_truncated=true fails closed to Inconclusive.
    let (addr_s, _logs_s, ws_s, dir_s) = spawn_proxy(
        "pass1-sem",
        AcceptanceMode::EnforceExplicit,
        judge.clone(),
        5,
    )
    .await;
    let base_s = format!("http://{addr_s}");
    let post_s = |path: &str, token: &str| {
        client
            .post(format!("{base_s}/witness/{path}"))
            .header("x-witness-session", "s-sem")
            .header("x-witness-agent", "a-sem")
            .header("x-witness-control-token", token)
    };
    assert_eq!(
        post_s("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-sem",
                "task_mode": "fix",
                "obligations": [
                    {
                        "id": "fact",
                        "origin": "user",
                        "blocking": true,
                        "phase": "any",
                        "kind": { "type": "log_fact", "needle": "FAIL_MARKER" }
                    },
                    {
                        "id": "sem",
                        "origin": "user",
                        "blocking": true,
                        "phase": "post_edit",
                        "kind": { "type": "semantic_review", "claim": "Code is correct" }
                    }
                ]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    fs::write(ws_s.join("big.rs"), "pub fn v() -> i32 { 0 }\n").unwrap();
    for ev in [
        json!({ "task_id": "t-sem", "event_id": "ts", "type": "task_started", "workspace_root": ws_s }),
        json!({ "task_id": "t-sem", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["big.rs"] }),
        start_check_event("t-sem", "cs-p1", "chk-p1"),
        pass_check_event("t-sem", "chk-p1", "test", "full"),
    ] {
        assert_eq!(
            post_s("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    fs::write(
        ws_s.join("big.rs"),
        format!("pub fn v() -> i32 {{ 1 }}\n// {}\n", "z".repeat(10 * 1024)),
    )
    .unwrap();
    // Re-sync ledger on the new bytes with a clean edit event, plus an unbound failing check
    // matching the log_fact needle; it must NOT leak into verified_evidence.checks.
    for ev in [
        json!({ "task_id": "t-sem", "event_id": "mut2", "type": "mutation_observed", "source": "edit", "paths": ["big.rs"] }),
        start_check_event("t-sem", "cs-f-log", "chk-f-log"),
        json!({
            "task_id": "t-sem",
            "event_id": "cf-f-log",
            "type": "check_finished",
            "check_id": "chk-f-log",
            "status": "failed",
            "output_tail": "FAIL_MARKER",
            "check": {
                "verifier_kind": "test",
                "verification_scope": "full",
                "proof_eligible": true,
                "authorization": "allowed",
                "cleanup_incomplete": false,
                "exit_code": 1,
                "freshness": "fresh",
                "zero_tests": false,
                "test_outcome": "non_zero",
                "invocation": { "runner": "cargo", "subcommand": "test", "cwd_rel": ".", "args": ["test"] }
            }
        }),
    ] {
        assert_eq!(
            post_s("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let calls_before_trunc = judge.call_count();
    let trunc_resp: Value = post_s("accept", "worker-token")
        .json(&json!({ "task_id": "t-sem", "report_text": "looks great" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trunc_resp["status"], "incomplete", "{trunc_resp}");
    assert_eq!(trunc_resp["inconclusive"], true);
    let trunc_payload = judge.last_payload().unwrap();
    assert_eq!(trunc_payload["state"]["workspace"]["diff_truncated"], true);
    assert!(trunc_payload["state"]["verified_evidence"]
        .get("report_excerpt")
        .is_none());
    assert_eq!(
        trunc_payload["state"]["untrusted_report_text"],
        "looks great"
    );
    assert_eq!(
        trunc_payload["state"]["verified_evidence"]["checks"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(judge.call_count(), calls_before_trunc + 1);

    // Shrink file below 8 KiB, add fresh FAIL_MARKER check, trigger Fail, then reword report_text -> cache hit preserves Fail!
    fs::write(ws_s.join("big.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
    for ev in [
        json!({ "task_id": "t-sem", "event_id": "mut3", "type": "mutation_observed", "source": "edit", "paths": ["big.rs"] }),
        start_check_event("t-sem", "cs-f-log-2", "chk-f-log-2"),
        json!({
            "task_id": "t-sem",
            "event_id": "cf-f-log-2",
            "type": "check_finished",
            "check_id": "chk-f-log-2",
            "status": "failed",
            "output_tail": "FAIL_MARKER",
            "check": {
                "verifier_kind": "test",
                "verification_scope": "full",
                "proof_eligible": true,
                "authorization": "allowed",
                "cleanup_incomplete": false,
                "exit_code": 1,
                "freshness": "fresh",
                "zero_tests": false,
                "test_outcome": "non_zero",
                "invocation": { "runner": "cargo", "subcommand": "test", "cwd_rel": ".", "args": ["test"] }
            }
        }),
    ] {
        assert_eq!(
            post_s("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    judge.set_mode(MockMode::BarrierThenChoice {
        choice: "fail",
        entered: entered.clone(),
        release: release.clone(),
    });
    let c_fail = client.clone();
    let b_fail = base_s.clone();
    let fail_fut = tokio::spawn(async move {
        c_fail
            .post(format!("{b_fail}/witness/accept"))
            .header("x-witness-session", "s-sem")
            .header("x-witness-agent", "a-sem")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "task_id": "t-sem", "report_text": "draft 1" }))
            .send()
            .await
            .unwrap()
    });
    entered.notified().await;
    release.notify_one();
    let fail_body: Value = fail_fut.await.unwrap().json().await.unwrap();
    assert_eq!(fail_body["status"], "rejected");
    let calls_after_fail = judge.call_count();

    judge.set_mode(MockMode::PassAll);
    let reworded: Value = post_s("accept", "worker-token")
        .json(&json!({ "task_id": "t-sem", "report_text": "completely reworded prose" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reworded["status"], "rejected");
    assert_eq!(reworded["semantic_calls"], 0);
    assert_eq!(judge.call_count(), calls_after_fail);

    // 6. Accepted receipt -> new finalization attempt returning 409 clears previous accepted receipt.
    let (addr_c, _logs_c, ws_c, dir_c) = spawn_proxy(
        "pass1-409",
        AcceptanceMode::EnforceExplicit,
        judge.clone(),
        5,
    )
    .await;
    let base_c = format!("http://{addr_c}");
    let post_c = |path: &str, token: &str| {
        client
            .post(format!("{base_c}/witness/{path}"))
            .header("x-witness-session", "s-c")
            .header("x-witness-agent", "a-c")
            .header("x-witness-control-token", token)
    };
    assert_eq!(
        post_c("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-409",
                "task_mode": "fix",
                "obligations": [{
                    "id": "sem",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "semantic_review", "claim": "Safe" }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    fs::write(ws_c.join("x.rs"), "pub fn x() {}\n").unwrap();
    for ev in [
        json!({ "task_id": "t-409", "event_id": "ts", "type": "task_started", "workspace_root": ws_c }),
        json!({ "task_id": "t-409", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["x.rs"] }),
    ] {
        assert_eq!(
            post_c("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let ok_409: Value = post_c("accept", "worker-token")
        .json(&json!({ "task_id": "t-409" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_409["status"], "accepted");

    // Amend to force new judge call, mutate workspace mid-judge -> 409, receipt cleared (404).
    assert_eq!(
        post_c("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 1,
                "allow_weaken": true,
                "task_id": "t-409",
                "task_mode": "fix",
                "obligations": [{
                    "id": "sem",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "semantic_review", "claim": "Safe v2" }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    judge.set_mode(MockMode::MutateWorkspaceThenPass(ws_c.join("x.rs")));
    let cas_409 = post_c("accept", "worker-token")
        .json(&json!({ "task_id": "t-409" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cas_409.status(), 409);
    let rcpt_after_409 = client
        .get(format!("{base_c}/witness/receipt?task_id=t-409"))
        .header("x-witness-session", "s-c")
        .header("x-witness-agent", "a-c")
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(rcpt_after_409.status(), 404);
    let rcpt_after_409_body: Value = rcpt_after_409.json().await.unwrap();
    assert_eq!(rcpt_after_409_body["error"], "not_finalized");

    // 7. blocked_paths file inside workspace is never read or sent to judge.
    let judge_blk = MockJudge::new(MockMode::PassAll);
    let upstream_blk = spawn_mock_judge(judge_blk.clone()).await;
    let dir_blk = temp_dir("pass1-blocked");
    let ws_blk = dir_blk.join("workspace");
    fs::create_dir(&ws_blk).unwrap();
    let secret_file = ws_blk.join("secret.env");
    fs::write(&secret_file, "SECRET_TOKEN_SHOULD_NOT_LEAK").unwrap();
    let token_blk = dir_blk.join("control-token");
    fs::write(&token_blk, "worker-token\n").unwrap();
    let file_blk = FileConfig {
        upstream_proxy: format!("http://{upstream_blk}"),
        worker_origin: format!("http://{upstream_blk}/inference/go/"),
        verdicts_path: Some(dir_blk.join("verdicts.jsonl")),
        blocked_paths: vec![secret_file.to_string_lossy().into_owned()],
        workflow_mode: WorkflowMode::Advisory,
        experimental_review: true,
        automatic_diagnostics: true,
        acceptance_mode: AcceptanceMode::EnforceExplicit,
        judge_timeout_secs: 5,
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli_blk = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(token_blk),
        acceptance_mode: None,
        run_id: None,
    };
    let mut settings_blk =
        Settings::from_file(file_blk, &cli_blk, "go-key".into(), String::new()).unwrap();
    settings_blk.orchestrator_token = Some("orch-token".into());
    settings_blk.workspace_root = ws_blk.clone();
    let app_blk = ProxyApp::new(settings_blk).unwrap();
    let listener_blk = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_blk = listener_blk.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener_blk, app_blk.router()).await.unwrap();
    });
    let base_blk = format!("http://{addr_blk}");
    let post_blk = |path: &str, token: &str| {
        client
            .post(format!("{base_blk}/witness/{path}"))
            .header("x-witness-session", "s-b")
            .header("x-witness-agent", "a-b")
            .header("x-witness-control-token", token)
    };
    assert_eq!(
        post_blk("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-blk",
                "task_mode": "fix",
                "obligations": [{
                    "id": "sem",
                    "origin": "user",
                    "blocking": true,
                    "phase": "any",
                    "kind": { "type": "semantic_review", "claim": "Safe" }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let blk_resp: Value = post_blk("accept", "worker-token")
        .json(&json!({ "task_id": "t-blk" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blk_resp["status"], "incomplete", "{blk_resp}");
    assert_eq!(blk_resp["reason"], "incomplete_diff_or_snapshot");
    assert_eq!(judge_blk.call_count(), 0);

    // 8. accepted -> edit -> cancel/reset invalidates receipt (404 no_explicit_contract).
    let (addr_r, _logs_r, ws_r, dir_r) = spawn_proxy(
        "pass1-reset",
        AcceptanceMode::EnforceExplicit,
        judge_blk.clone(),
        5,
    )
    .await;
    let base_r = format!("http://{addr_r}");
    let post_r = |path: &str, token: &str| {
        client
            .post(format!("{base_r}/witness/{path}"))
            .header("x-witness-session", "s-r")
            .header("x-witness-agent", "a-r")
            .header("x-witness-control-token", token)
    };
    assert_eq!(
        post_r("contracts", "orch-token")
            .json(&json!({
                "expected_revision": 0,
                "task_id": "t-rst",
                "task_mode": "fix",
                "obligations": [{
                    "id": "tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    fs::write(ws_r.join("r.rs"), "pub fn r() {}\n").unwrap();
    for ev in [
        json!({ "task_id": "t-rst", "event_id": "ts", "type": "task_started", "workspace_root": ws_r }),
        json!({ "task_id": "t-rst", "event_id": "mut", "type": "mutation_observed", "source": "edit", "paths": ["r.rs"] }),
        start_check_event("t-rst", "cs-r", "chk-r"),
        pass_check_event("t-rst", "chk-r", "test", "full"),
    ] {
        assert_eq!(
            post_r("events", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let acc_r: Value = post_r("accept", "worker-token")
        .json(&json!({ "task_id": "t-rst" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acc_r["status"], "accepted");
    assert_eq!(
        post_r("events", "worker-token")
            .json(&json!({ "task_id": "t-rst", "event_id": "mut2", "type": "mutation_observed", "source": "edit", "paths": ["r.rs"] }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        post_r("control", "orch-token")
            .json(&json!({ "command": "reset" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let rcpt_r = client
        .get(format!("{base_r}/witness/receipt?task_id=t-rst"))
        .header("x-witness-session", "s-r")
        .header("x-witness-agent", "a-r")
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(rcpt_r.status(), 404);
    let rcpt_r_body: Value = rcpt_r.json().await.unwrap();
    assert_eq!(rcpt_r_body["error"], "no_explicit_contract");

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_s);
    let _ = fs::remove_dir_all(&dir_c);
    let _ = fs::remove_dir_all(&dir_blk);
    let _ = fs::remove_dir_all(&dir_r);
}

#[tokio::test]
async fn run_contract_bind_once_scope_isolation_and_receipt_states() {
    let judge = MockJudge::new(MockMode::PassAll);
    let upstream = spawn_mock_judge(judge.clone()).await;
    let dir = temp_dir("run-contract");
    let ws = dir.join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    let token_path = dir.join("control");
    fs::write(&token_path, "worker-token\n").unwrap();
    let file = FileConfig {
        mode: witness_proxy::Mode::Shadow,
        acceptance_mode: AcceptanceMode::EnforceExplicit,
        workflow_mode: WorkflowMode::Off,
        upstream_proxy: format!("http://{upstream}"),
        worker_origin: format!("http://{upstream}"),
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(token_path),
        acceptance_mode: None,
        run_id: Some("run-alpha-01".into()),
    };
    let mut settings = Settings::from_file(file, &cli, "go-key".into(), String::new()).unwrap();
    settings.orchestrator_token = Some("orch-token".into());
    settings.workspace_root = ws.clone();
    let app = ProxyApp::new(settings).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.router()).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = Client::builder().no_proxy().build().unwrap();

    // Unknown run_id -> 404 no_explicit_contract.
    let miss = client
        .get(format!("{base}/witness/receipt?run_id=does-not-exist"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status(), 404);
    assert_eq!(
        miss.json::<Value>().await.unwrap()["error"],
        "no_explicit_contract"
    );

    let contract_body = json!({
        "run_id": "run-alpha-01",
        "expected_revision": 0,
        "idempotency_key": "launch-run-alpha-01",
        "contract_id": "alpha-contract",
        "task_mode": "fix",
        "obligations": [{
            "id": "tests",
            "origin": "user",
            "blocking": true,
            "phase": "post_edit",
            "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
        }]
    });

    // Worker token refused on /witness/run-contract.
    assert_eq!(
        client
            .post(format!("{base}/witness/run-contract"))
            .header("x-witness-control-token", "worker-token")
            .json(&contract_body)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Non-zero expected_revision rejected.
    let mut bad_rev = contract_body.clone();
    bad_rev["expected_revision"] = json!(1);
    assert_eq!(
        client
            .post(format!("{base}/witness/run-contract"))
            .header("x-witness-control-token", "orch-token")
            .json(&bad_rev)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    // Register pending run contract before any worker session exists.
    let reg: Value = client
        .post(format!("{base}/witness/run-contract"))
        .header("x-witness-control-token", "orch-token")
        .json(&contract_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg["run_id"], "run-alpha-01");
    assert_eq!(reg["bound"], false);
    let task_alpha = reg["task_id"].as_str().unwrap().to_string();

    // Idempotent duplicate registration succeeds; conflicting payload returns 409.
    assert_eq!(
        client
            .post(format!("{base}/witness/run-contract"))
            .header("x-witness-control-token", "orch-token")
            .json(&contract_body)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let mut conflict_body = contract_body.clone();
    conflict_body["contract_id"] = json!("other-contract");
    assert_eq!(
        client
            .post(format!("{base}/witness/run-contract"))
            .header("x-witness-control-token", "orch-token")
            .json(&conflict_body)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    // /witness/config reports run_id and has_run_contract=true.
    let cfg: Value = client
        .get(format!("{base}/witness/config"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg["run_id"], "run-alpha-01");
    assert_eq!(cfg["has_run_contract"], true);

    // Registered but not yet bound -> 404 not_finalized.
    let pre_bind = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(pre_bind.status(), 404);
    assert_eq!(
        pre_bind.json::<Value>().await.unwrap()["error"],
        "not_finalized"
    );

    // Pre-bind POST /witness/events targeting pending task_alpha must be rejected (409).
    let pre_bind_ev = client
        .post(format!("{base}/witness/events"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": task_alpha, "event_id": "poison", "type": "task_started", "workspace_root": ws }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_bind_ev.status(), 409);

    // Bind once to (s1, a1); retry is idempotent; (s2, a2) theft rejected with 409.
    let bind1: Value = client
        .post(format!("{base}/witness/run-bind"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "run_id": "run-alpha-01" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bind1["task_id"], task_alpha);
    assert_eq!(bind1["bound"], true);
    assert_eq!(bind1["contract_revision"], 1);

    let bind1_retry = client
        .post(format!("{base}/witness/run-bind"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "run_id": "run-alpha-01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bind1_retry.status(), 200);

    let steal = client
        .post(format!("{base}/witness/run-bind"))
        .header("x-witness-session", "s2")
        .header("x-witness-agent", "a2")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "run_id": "run-alpha-01" }))
        .send()
        .await
        .unwrap();
    assert_eq!(steal.status(), 409);

    // Bound but not finalized -> 404 not_finalized.
    let pre_acc = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(pre_acc.status(), 404);
    assert_eq!(
        pre_acc.json::<Value>().await.unwrap()["error"],
        "not_finalized"
    );

    // Second concurrent run bound to (s2, a2) keeps receipts isolated.
    let beta_reg: Value = client
        .post(format!("{base}/witness/run-contract"))
        .header("x-witness-control-token", "orch-token")
        .json(&json!({
            "run_id": "run-beta-02",
            "expected_revision": 0,
            "contract_id": "beta-contract",
            "task_mode": "fix",
            "obligations": [{
                "id": "tests",
                "origin": "user",
                "blocking": true,
                "phase": "any",
                "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let task_beta = beta_reg["task_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base}/witness/run-bind"))
            .header("x-witness-session", "s2")
            .header("x-witness-agent", "a2")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "run_id": "run-beta-02" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Alpha edits + passes tests; beta stays unfinalized.
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
    for ev in [
        json!({ "task_id": task_alpha, "event_id": "mut-a", "type": "mutation_observed", "source": "edit", "paths": ["lib.rs"] }),
        start_check_event(&task_alpha, "cs-a", "chk-a"),
        pass_check_event(&task_alpha, "chk-a", "test", "full"),
    ] {
        assert_eq!(
            client
                .post(format!("{base}/witness/events"))
                .header("x-witness-session", "s1")
                .header("x-witness-agent", "a1")
                .header("x-witness-control-token", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let acc_a: Value = client
        .post(format!("{base}/witness/accept"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": task_alpha }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acc_a["status"], "accepted");

    let rcpt_a: Value = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rcpt_a["run_id"], "run-alpha-01");
    assert_eq!(rcpt_a["task_id"], task_alpha);
    assert_eq!(rcpt_a["status"], "accepted");

    // Wrong scope headers cannot read run-alpha-01 receipt.
    let cross_scope = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-session", "s2")
        .header("x-witness-agent", "a2")
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_scope.status(), 404);
    assert_eq!(
        cross_scope.json::<Value>().await.unwrap()["error"],
        "no_explicit_contract"
    );

    // Beta is still not_finalized even though alpha accepted.
    let rcpt_b = client
        .get(format!(
            "{base}/witness/receipt?run_id=run-beta-02&task_id={task_beta}"
        ))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(rcpt_b.status(), 404);
    assert_eq!(
        rcpt_b.json::<Value>().await.unwrap()["error"],
        "not_finalized"
    );

    // Amending alpha preserves run_id and clears receipt -> not_finalized.
    let amend = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "orch-token")
        .json(&json!({
            "expected_revision": 1,
            "task_id": task_alpha,
            "contract_id": "alpha-contract",
            "task_mode": "fix",
            "obligations": [
                {
                    "id": "tests",
                    "origin": "user",
                    "blocking": true,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
                },
                {
                    "id": "fmt",
                    "origin": "user",
                    "blocking": false,
                    "phase": "post_edit",
                    "kind": { "type": "check_pass", "verifier_kind": "format", "required_scope": "format", "require_non_zero_tests": false }
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(amend.status(), 200);
    let after_amend = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(after_amend.status(), 404);
    assert_eq!(
        after_amend.json::<Value>().await.unwrap()["error"],
        "not_finalized"
    );

    // Re-accept alpha and verify on-disk drift -> 409 receipt_stale.
    let acc_a2: Value = client
        .post(format!("{base}/witness/accept"))
        .header("x-witness-session", "s1")
        .header("x-witness-agent", "a1")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": task_alpha }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acc_a2["status"], "accepted");
    assert_eq!(acc_a2["contract_revision"], 2);
    fs::write(ws.join("lib.rs"), "pub fn v() -> i32 { 999 }\n").unwrap();
    let stale_a = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(stale_a.status(), 409);
    assert_eq!(
        stale_a.json::<Value>().await.unwrap()["error"],
        "receipt_stale"
    );

    // Orchestrator reset clears bound run_contracts entry -> 404 no_explicit_contract.
    assert_eq!(
        client
            .post(format!("{base}/witness/control"))
            .header("x-witness-session", "s1")
            .header("x-witness-agent", "a1")
            .header("x-witness-control-token", "orch-token")
            .json(&json!({ "command": "reset" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let after_rst = client
        .get(format!("{base}/witness/receipt?run_id=run-alpha-01"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(after_rst.status(), 404);
    assert_eq!(
        after_rst.json::<Value>().await.unwrap()["error"],
        "no_explicit_contract"
    );

    // Shadow mode refuses /witness/run-contract with 400.
    let dir_sh = temp_dir("run-contract-shadow");
    let tok_sh = dir_sh.join("control");
    fs::write(&tok_sh, "worker-token\n").unwrap();
    let file_sh = FileConfig {
        mode: witness_proxy::Mode::Shadow,
        acceptance_mode: AcceptanceMode::Shadow,
        workflow_mode: WorkflowMode::Off,
        upstream_proxy: format!("http://{upstream}"),
        worker_origin: format!("http://{upstream}"),
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli_sh = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(tok_sh),
        acceptance_mode: None,
        run_id: None,
    };
    let mut settings_sh =
        Settings::from_file(file_sh, &cli_sh, "go-key".into(), String::new()).unwrap();
    settings_sh.orchestrator_token = Some("orch-token".into());
    settings_sh.workspace_root = dir_sh.clone();
    let app_sh = ProxyApp::new(settings_sh).unwrap();
    let lis_sh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_sh = lis_sh.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(lis_sh, app_sh.router()).await.unwrap();
    });
    let sh_res = client
        .post(format!("http://{addr_sh}/witness/run-contract"))
        .header("x-witness-control-token", "orch-token")
        .json(&contract_body)
        .send()
        .await
        .unwrap();
    assert_eq!(sh_res.status(), 400);

    // Explicit contracts reject matcher.spec_id (server pins invocations and forbids client spec_id).
    let mut bad_spec = contract_body.clone();
    bad_spec["run_id"] = json!("run-spec-id");
    bad_spec["obligations"][0]["kind"]["matcher"] = json!({ "spec_id": "forged-spec" });
    let bad_spec_res = client
        .post(format!("{base}/witness/run-contract"))
        .header("x-witness-control-token", "orch-token")
        .json(&bad_spec)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_spec_res.status(), 400);
    let bad_spec_direct = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-session", "s-spec")
        .header("x-witness-agent", "a-spec")
        .header("x-witness-control-token", "orch-token")
        .json(&json!({
            "expected_revision": 0,
            "task_id": "t-spec-id",
            "task_mode": "fix",
            "obligations": [{
                "id": "tests",
                "origin": "user",
                "blocking": true,
                "phase": "any",
                "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "matcher": { "spec_id": "unmatched" } }
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_spec_direct.status(), 400);

    // Standalone proxy without worker control_token rejects POST /witness/run-bind with 403.
    let dir_nc = temp_dir("run-bind-no-token");
    let file_nc = FileConfig {
        mode: witness_proxy::Mode::Shadow,
        acceptance_mode: AcceptanceMode::EnforceExplicit,
        workflow_mode: WorkflowMode::Off,
        upstream_proxy: format!("http://{upstream}"),
        worker_origin: format!("http://{upstream}"),
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli_nc = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: None,
        acceptance_mode: None,
        run_id: None,
    };
    let mut settings_nc =
        Settings::from_file(file_nc, &cli_nc, "go-key".into(), String::new()).unwrap();
    settings_nc.orchestrator_token = Some("orch-token".into());
    settings_nc.workspace_root = dir_nc.clone();
    let app_nc = ProxyApp::new(settings_nc).unwrap();
    let lis_nc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_nc = lis_nc.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(lis_nc, app_nc.router()).await.unwrap();
    });
    let no_tok_bind = client
        .post(format!("http://{addr_nc}/witness/run-bind"))
        .header("x-witness-session", "s-nc")
        .header("x-witness-agent", "a-nc")
        .json(&json!({ "run_id": "run-nc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_tok_bind.status(), 403);

    // turn_started invalidates a previously accepted receipt without changing workspace_generation.
    let dir_t = temp_dir("turn-started-invalidates");
    let ws_t = dir_t.join("ws");
    fs::create_dir_all(&ws_t).unwrap();
    fs::write(ws_t.join("ok.rs"), "pub fn ok() {}\n").unwrap();
    let tok_t = dir_t.join("control");
    fs::write(&tok_t, "worker-token\n").unwrap();
    let file_t = FileConfig {
        mode: witness_proxy::Mode::Shadow,
        acceptance_mode: AcceptanceMode::EnforceExplicit,
        workflow_mode: WorkflowMode::Off,
        upstream_proxy: format!("http://{upstream}"),
        worker_origin: format!("http://{upstream}"),
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli_t = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(tok_t),
        acceptance_mode: None,
        run_id: Some("run-turn-1".into()),
    };
    let mut settings_t =
        Settings::from_file(file_t, &cli_t, "go-key".into(), String::new()).unwrap();
    settings_t.orchestrator_token = Some("orch-token".into());
    settings_t.workspace_root = ws_t.clone();
    let app_t = ProxyApp::new(settings_t).unwrap();
    let lis_t = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_t = lis_t.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(lis_t, app_t.router()).await.unwrap();
    });
    let base_t = format!("http://{addr_t}");
    let reg_t: Value = client
        .post(format!("{base_t}/witness/run-contract"))
        .header("x-witness-control-token", "orch-token")
        .json(&json!({
            "run_id": "run-turn-1",
            "expected_revision": 0,
            "contract_id": "turn-contract",
            "task_mode": "fix",
            "obligations": [{
                "id": "tests",
                "origin": "user",
                "blocking": true,
                "phase": "any",
                "kind": { "type": "check_pass", "verifier_kind": "test", "required_scope": "full", "require_non_zero_tests": true }
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tid_t = reg_t["task_id"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .post(format!("{base_t}/witness/run-bind"))
            .header("x-witness-session", "s-t")
            .header("x-witness-agent", "a-t")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "run_id": "run-turn-1" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for ev in [
        start_check_event(&tid_t, "cs-t", "chk-t"),
        pass_check_event(&tid_t, "chk-t", "test", "full"),
    ] {
        assert_eq!(
            client
                .post(format!("{base_t}/witness/events"))
                .header("x-witness-session", "s-t")
                .header("x-witness-agent", "a-t")
                .header("x-witness-control-token", "worker-token")
                .json(&ev)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let acc_t: Value = client
        .post(format!("{base_t}/witness/accept"))
        .header("x-witness-session", "s-t")
        .header("x-witness-agent", "a-t")
        .header("x-witness-control-token", "worker-token")
        .json(&json!({ "task_id": tid_t }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acc_t["status"], "accepted");
    assert_eq!(
        client
            .get(format!("{base_t}/witness/receipt?run_id=run-turn-1"))
            .header("x-witness-control-token", "orch-token")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Start next turn -> receipt invalidated (404 not_finalized).
    assert_eq!(
        client
            .post(format!("{base_t}/witness/events"))
            .header("x-witness-session", "s-t")
            .header("x-witness-agent", "a-t")
            .header("x-witness-control-token", "worker-token")
            .json(&json!({ "task_id": tid_t, "event_id": "turn-2", "type": "turn_started", "turn": 2 }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let after_turn = client
        .get(format!("{base_t}/witness/receipt?run_id=run-turn-1"))
        .header("x-witness-control-token", "orch-token")
        .send()
        .await
        .unwrap();
    assert_eq!(after_turn.status(), 404);
    assert_eq!(
        after_turn.json::<Value>().await.unwrap()["error"],
        "not_finalized"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_sh);
    let _ = fs::remove_dir_all(&dir_nc);
    let _ = fs::remove_dir_all(&dir_t);
}
