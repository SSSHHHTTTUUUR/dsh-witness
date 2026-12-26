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
            "test_outcome": "non_zero"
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
            "test_outcome": "non_zero"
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
        json!({ "task_id": "t-det", "event_id": "cs-1", "type": "check_started", "check_id": "chk-1" }),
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
        json!({ "task_id": "t-hyb", "event_id": "cs-fail", "type": "check_started", "check_id": "chk-fail" }),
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

    // 3. Deterministic check passes on new rev -> 1 batched judge call with only pending semantic claims + bounded diff (<= 8 KiB/file).
    fs::write(
        ws.join("app.rs"),
        format!(
            "pub fn v() -> i32 {{ 2 }}\n// sk-secret1234567890\n// {}\n",
            "b".repeat(10 * 1024)
        ),
    )
    .unwrap();
    for ev in [
        json!({ "task_id": "t-hyb", "event_id": "mut2", "type": "mutation_observed", "source": "edit", "paths": ["app.rs"] }),
        json!({ "task_id": "t-hyb", "event_id": "cs-ok", "type": "check_started", "check_id": "chk-ok" }),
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
    assert_eq!(sent["state"]["workspace"]["diff_truncated"], true);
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
        json!({ "task_id": "t-hyb", "event_id": "cs-ok-2", "type": "check_started", "check_id": "chk-ok-2" }),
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
        json!({ "task_id": "t-reg", "event_id": "cs-old", "type": "check_started", "check_id": "chk-old" }),
        pass_check_event("t-reg", "chk-old", "test", "full"),
        json!({ "task_id": "t-reg", "event_id": "mut1", "type": "mutation_observed", "source": "edit", "paths": ["main.rs"] }),
        json!({ "task_id": "t-reg", "event_id": "cs-fail", "type": "check_started", "check_id": "chk-fail" }),
        fail_check_event("t-reg", "chk-fail", "test", "full"),
        json!({ "task_id": "t-reg", "event_id": "cs-ok", "type": "check_started", "check_id": "chk-ok" }),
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

    // 2. verified_evidence.checks sent to the judge must ONLY contain current passing chk-ok (never stale chk-old or failed chk-fail).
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
