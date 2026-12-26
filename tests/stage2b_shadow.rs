//! Integration tests for Stage 2B: contract storage, worker immutability,
//! `/witness/goals` (full vs delta, 0 upstream LLM calls, isolation), and
//! `/witness/diagnose` shadow acceptance telemetry in `verdicts.jsonl`.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::routing::post;
use axum::{Json, Router};
use reqwest::Client;
use serde_json::{json, Value};
use witness_proxy::{Cli, DecisionsRoute, FileConfig, ProxyApp, Settings, WorkflowMode};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "witness-stage2b-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn spawn_mock_upstream(calls: Arc<AtomicUsize>) -> SocketAddr {
    let app = Router::new().fallback(post(move |Json(payload): Json<Value>| {
        let calls = calls.clone();
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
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
            Json(json!({ "answers": answers }))
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn spawn_proxy(tag: &str) -> (SocketAddr, PathBuf, PathBuf, Arc<AtomicUsize>) {
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let upstream_addr = spawn_mock_upstream(upstream_calls.clone()).await;
    let dir = temp_dir(tag);
    let verdicts_path = dir.join("verdicts.jsonl");
    let token_path = dir.join("control-token");
    fs::write(&token_path, "stage2b-secret-token\n").unwrap();
    let file = FileConfig {
        upstream_proxy: format!("http://{upstream_addr}"),
        worker_origin: format!("http://{upstream_addr}/inference/go/"),
        verdicts_path: Some(verdicts_path.clone()),
        workflow_mode: WorkflowMode::Advisory,
        experimental_review: true,
        automatic_diagnostics: true,
        decisions_route: Some(DecisionsRoute::OpencodeGo),
        ..FileConfig::default()
    };
    let cli = Cli {
        listen: None,
        upstream_proxy: None,
        config: None,
        port_file: None,
        control_token_file: Some(token_path),
    };
    let settings = Settings::from_file(file, &cli, "go-key".into(), String::new()).unwrap();
    let app = ProxyApp::new(settings).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.router()).await.unwrap();
    });
    (addr, verdicts_path, dir, upstream_calls)
}

#[tokio::test]
async fn contracts_immutability_goals_delta_and_isolation() {
    let (addr, _verdicts, dir, upstream_calls) = spawn_proxy("goals").await;
    let client = Client::new();
    let base = format!("http://{addr}");

    // Missing control token -> 403.
    let res = client
        .get(format!("{base}/witness/goals"))
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);

    // Worker role cannot register contract -> 403.
    let contract_body = json!({
        "task_id": "task-1",
        "task_mode": "fix",
        "obligations": [
            {
                "id": "g-tests",
                "origin": "user",
                "blocking": true,
                "phase": "post_edit",
                "kind": {
                    "type": "check_pass",
                    "verifier_kind": "test",
                    "required_scope": "full",
                    "require_non_zero_tests": true
                }
            }
        ],
        "assumptions": [
            {
                "id": "a-net",
                "claim": "offline sandbox",
                "affects_obligations": ["g-tests"],
                "status": "unverified",
                "reason": "no egress"
            }
        ]
    });
    let worker_try = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("x-witness-contract-role", "worker")
        .json(&contract_body)
        .send()
        .await
        .unwrap();
    assert_eq!(worker_try.status(), 403);

    for invalid in ["empty", "omitted", "optional", "dangling"] {
        let mut body = contract_body.clone();
        match invalid {
            "empty" => {
                body["obligations"] = json!([]);
                body["assumptions"] = json!([]);
            }
            "omitted" => {
                body["obligations"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("blocking");
            }
            "optional" => body["obligations"][0]["blocking"] = false.into(),
            _ => body["assumptions"][0]["affects_obligations"] = json!(["missing"]),
        }
        let response = client
            .post(format!("{base}/witness/contracts"))
            .header("x-witness-control-token", "stage2b-secret-token")
            .header("x-witness-session", "sess-a")
            .header("x-witness-agent", "agent-1")
            .header("x-witness-contract-role", "orchestrator")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{invalid}");
    }
    // Orchestrator registers explicit contract -> rev 1.
    let reg: Value = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("x-witness-contract-role", "orchestrator")
        .json(&contract_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg["contract_revision"], 1);
    assert_eq!(reg["contract_source"], "explicit");
    assert_eq!(reg["status"], "blocked");
    assert_eq!(reg["remaining"].as_array().unwrap().len(), 1);
    assert_eq!(reg["assumptions"].as_array().unwrap().len(), 1);

    // Missing or duplicate x-witness-contract-role headers fail closed -> 403.
    let missing_role = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .json(&contract_body)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_role.status(), 403);
    let dup_role = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("x-witness-contract-role", "orchestrator")
        .header("x-witness-contract-role", "worker")
        .json(&contract_body)
        .send()
        .await
        .unwrap();
    assert_eq!(dup_role.status(), 403);

    // Removing an assumption that affects a blocking obligation fails with 409.
    let mut weaken_body = contract_body.clone();
    weaken_body["assumptions"] = json!([]);
    let weaken_res = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("x-witness-contract-role", "orchestrator")
        .json(&weaken_body)
        .send()
        .await
        .unwrap();
    assert_eq!(weaken_res.status(), 409);

    // Explicit allow_weaken=true bumps contract revision to 2.
    let amend_body = json!({
        "task_id": "task-1",
        "task_mode": "fix",
        "allow_weaken": true,
        "obligations": [
            {
                "id": "g-tests",
                "origin": "user",
                "blocking": true,
                "phase": "post_edit",
                "kind": {
                    "type": "check_pass",
                    "verifier_kind": "test",
                    "required_scope": "filtered",
                    "require_non_zero_tests": true
                }
            }
        ]
    });
    let amended: Value = client
        .post(format!("{base}/witness/contracts"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("x-witness-contract-role", "orchestrator")
        .json(&amend_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(amended["contract_revision"], 2);
    assert_eq!(
        amended["remaining"][0]["invalidated_by"],
        "contract_amended"
    );
    let snap_hash = amended["snapshot_hash"].as_str().unwrap().to_string();

    // Repeated /witness/goals returns delta; full=true returns complete snapshot.
    let delta: Value = client
        .post(format!("{base}/witness/goals"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .json(&json!({ "task_id": "task-1", "since_revision": 2, "since_hash": snap_hash }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(delta["delta"], true);
    assert_eq!(delta["unchanged"], true);
    assert_eq!(delta["remaining"].as_array().unwrap().len(), 0);

    let full: Value = client
        .get(format!("{base}/witness/goals?task_id=task-1&full=true"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(full["delta"], false);
    assert_eq!(full["remaining"].as_array().unwrap().len(), 1);

    // Cross-session isolation: sess-b sees empty contract_source="none".
    let other: Value = client
        .get(format!("{base}/witness/goals?task_id=task-1&full=true"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-b")
        .header("x-witness-agent", "agent-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other["contract_source"], "none");
    assert_eq!(other["total"], 0);

    // Cross-agent isolation inside the same session.
    let other_agent: Value = client
        .get(format!("{base}/witness/goals?task_id=task-1&full=true"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-2")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other_agent["contract_source"], "none");
    assert_eq!(other_agent["total"], 0);

    // Oversized /witness/goals body is rejected with 413 (8 KiB limit).
    let huge_goals = client
        .post(format!("{base}/witness/goals"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .header("content-type", "application/json")
        .body(format!("{{\"task_id\":\"{}\"}}", "x".repeat(9 * 1024)))
        .send()
        .await
        .unwrap();
    assert_eq!(huge_goals.status(), 413);

    // Reset clears goal store.
    let _ = client
        .post(format!("{base}/witness/control"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .json(&json!({ "command": "reset" }))
        .send()
        .await
        .unwrap();
    let after_reset: Value = client
        .get(format!("{base}/witness/goals?task_id=task-1&full=true"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-a")
        .header("x-witness-agent", "agent-1")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_reset["contract_source"], "none");
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn diagnose_shadow_preserves_legacy_response_and_logs_verdicts() {
    let (addr, verdicts_path, dir, upstream_calls) = spawn_proxy("shadow").await;
    let client = Client::new();
    let base = format!("http://{addr}");

    let diagnose_body = json!({
        "kind": "acceptance",
        "diagnostic_id": "diag-shadow-1",
        "context": "Tests passed. API preserved.",
        "goal": "Fix src/lib.rs, preserve public API, and run cargo test",
        "requirements": [
            "Run cargo test",
            "Preserve public API",
            "Report the final test status"
        ],
        "metadata": { "task_id": "task-shadow-1" },
        "experimental_review": true,
        "evidence": [
            {
                "id": "r1-1",
                "tool": "run_check",
                "text": "cargo test [passed exit 0]\ntest result: ok. 3 passed; 0 failed",
                "ok": true,
                "status": "verified",
                "reason": "observed_success",
                "revision": "1",
                "phase": "current",
                "output_tail": "test result: ok. 3 passed; 0 failed",
                "check": {
                    "check_id": "chk-1",
                    "verifier_kind": "test",
                    "verification_scope": "full",
                    "proof_eligible": true,
                    "authorization": "allowed",
                    "cleanup_incomplete": false,
                    "exit_code": 0,
                    "freshness": "fresh",
                    "zero_tests": false,
                    "test_outcome":"non_zero",
                    "log_status": "complete",
                    "check_seq": 1,
                    "start_revision": 1,
                    "end_revision": 1,
                    "workspace_revision": 1
                }
            }
        ]
    });

    let resp: Value = client
        .post(format!("{base}/witness/diagnose"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-shadow")
        .header("x-witness-agent", "agent-1")
        .json(&diagnose_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Legacy response is completely preserved and never carries shadow fields.
    assert_eq!(resp["status"], "verified");
    assert_eq!(resp["diagnostic_id"], "diag-shadow-1");
    assert!(resp.get("shadow_acceptance").is_none());
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

    let log_text = fs::read_to_string(&verdicts_path).unwrap();
    let line: Value = serde_json::from_str(log_text.lines().last().unwrap()).unwrap();
    let shadow = &line["shadow_acceptance"];
    assert_eq!(shadow["contract_source"], "shadow_heuristic");
    assert_eq!(shadow["contract_revision"], 1);
    assert_eq!(shadow["total_obligations"], 3);
    assert_eq!(shadow["report_status"], "consistent");
    assert_eq!(shadow["satisfied_deterministic"], 1);
    assert_eq!(shadow["legacy_verdict"], "verified");
    assert!(shadow["agreement"].is_boolean());
    assert!(!log_text.contains("test result: ok. 3 passed"));
    assert!(!log_text.contains("stage2b-secret-token"));

    // Shadow state is immediately readable via /witness/goals with 0 extra LLM calls.
    let goals: Value = client
        .post(format!("{base}/witness/goals"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-shadow")
        .header("x-witness-agent", "agent-1")
        .json(&json!({ "task_id": "task-shadow-1", "full": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(goals["contract_source"], "shadow_heuristic");
    assert_eq!(goals["total"], 3);
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

    // A real report can confirm a log fact but cannot replace a missing format run.
    let scoped = |path: &str| {
        client
            .post(format!("{base}/witness/{path}"))
            .header("x-witness-control-token", "stage2b-secret-token")
            .header("x-witness-session", "sess-shadow")
            .header("x-witness-agent", "agent-1")
    };
    let registered=scoped("contracts").header("x-witness-contract-role","orchestrator").json(&json!({
        "task_id":"task-shadow-1","task_mode":"fix","obligations":[
            {"id":"tests","origin":"user","blocking":true,"phase":"any","kind":{"type":"check_pass","verifier_kind":"test","required_scope":"full","require_non_zero_tests":true}},
            {"id":"format","origin":"user","blocking":true,"phase":"any","kind":{"type":"check_pass","verifier_kind":"format","required_scope":"format"}},
            {"id":"log","origin":"user","blocking":true,"phase":"any","kind":{"type":"log_fact","needle":"3 passed","source_goal_id":"tests","require_in_report":true}},
            {"id":"report","origin":"user","blocking":false,"phase":"any","kind":{"type":"report_consistency","required_facts":["3 passed"]}}
        ]
    })).send().await.unwrap();
    assert_eq!(registered.status(), 200);
    let mut reported = diagnose_body.clone();
    reported["context"] = "3 passed. cargo fmt --check passed.".into();
    let legacy: Value = scoped("diagnose")
        .json(&reported)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(legacy, resp);
    let snapshot: Value = scoped("goals")
        .json(&json!({"task_id":"task-shadow-1","full":true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snapshot["report_status"], "consistent");
    assert_eq!(snapshot["proof_status"], "incomplete");
    assert_eq!(snapshot["satisfied"], 3);
    assert_eq!(snapshot["remaining"][0]["id"], "format");

    // Non-acceptance diagnose calls omit shadow_acceptance* fields completely.
    let triage_resp: Value = client
        .post(format!("{base}/witness/diagnose"))
        .header("x-witness-control-token", "stage2b-secret-token")
        .header("x-witness-session", "sess-shadow")
        .header("x-witness-agent", "agent-1")
        .json(&json!({
            "kind": "triage",
            "goal": "Read README",
            "evidence": []
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(triage_resp.get("shadow_acceptance").is_none());
    let log_after = fs::read_to_string(&verdicts_path).unwrap();
    let last_line: Value = serde_json::from_str(log_after.lines().last().unwrap()).unwrap();
    assert!(last_line.get("shadow_acceptance").is_none());
    assert!(last_line.get("shadow_acceptance_error").is_none());

    let _ = fs::remove_dir_all(&dir);
}
