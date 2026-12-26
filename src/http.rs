//! Accept loopback worker traffic and forward it through [`Egress`].
//!
//! Advisory notes are spliced at the tail of `messages`. The bytes in front
//! of that splice are the worker's cached prefix and are not rewritten.
//! Judge calls run beside the stream. One judge is in flight; a busy or
//! failed judge does not stall the worker. `enforce` can still answer from
//! the local checks and from the previous verdict.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Json;
use axum::Router;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Notify};

use crate::check;
use crate::config::{
    AcceptanceMode, ApprovalAssist, Mode, ModelPin, Settings, TuiField, TuiNotice,
};
use crate::egress::Egress;
use crate::enforce::local_enforce_with_policy;
use crate::judge::{self, AdvisoryGate, EffectiveAction, Verdict};
use crate::policy;
use crate::route::map_upstream;
use crate::splice::splice_note;
use crate::sse::{self, family, Family, Notice};
use crate::state::{redact, RollingState};
use crate::workflow;
use crate::MAX_BODY;

#[derive(Clone)]
pub struct ProxyApp {
    inner: Arc<Inner>,
}

// A scoped bridge supplies the same identity on worker requests and hooks.
type ScopeMap = HashMap<(String, String), ProxyApp>;

#[derive(Clone, PartialEq, Eq)]
enum RunBindState {
    Pending,
    Binding((String, String)),
    Bound((String, String)),
}

struct PendingBaseline {
    manifest: crate::workspace_observer::WorkspaceManifest,
    _permit: tokio::sync::SemaphorePermit<'static>,
}

struct PendingRunContract {
    run_id: String,
    task_id: String,
    contract_id: String,
    contract_req: crate::goals::ContractRequest,
    baseline: Option<PendingBaseline>,
    payload_hash: String,
    bind_state: RunBindState,
}

const MAX_RUN_CONTRACTS: usize = 64;

#[derive(Clone)]
struct Sessions {
    legacy: ProxyApp,
    scoped: Arc<Mutex<ScopeMap>>,
    run_contracts: Arc<Mutex<HashMap<String, PendingRunContract>>>,
}

fn scope_part<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<Option<&'a str>, (StatusCode, &'static str)> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && values.next().is_none()
        })
        .map(Some)
        .ok_or((StatusCode::BAD_REQUEST, "invalid Witness scope header"))
}

impl FromRequestParts<Sessions> for ProxyApp {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        sessions: &Sessions,
    ) -> Result<Self, Self::Rejection> {
        let session = scope_part(&parts.headers, "x-witness-session")?;
        let agent = scope_part(&parts.headers, "x-witness-agent")?;
        let Some(session) = session else {
            return if agent.is_none() {
                Ok(sessions.legacy.clone())
            } else {
                Err((
                    StatusCode::BAD_REQUEST,
                    "x-witness-agent requires x-witness-session",
                ))
            };
        };
        let key = (session.to_owned(), agent.unwrap_or_default().to_owned());
        let mut scoped = lock(&sessions.scoped);
        if let Some(app) = scoped.get(&key) {
            return Ok(app.clone());
        }
        // Eviction could silently discard pending verification or enforcement.
        if scoped.len() >= 256 {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "Witness scope capacity reached",
            ));
        }
        let base = &sessions.legacy.inner;
        let app = Self::session(
            base.settings.clone(),
            base.egress.clone(),
            base.log.clone(),
            format!("{}-{}", base.fallback_session, scoped.len() + 1),
            session.to_owned(),
            agent.unwrap_or("").to_owned(),
            base.diagnostic_meta.clone(),
            base.receipt_seq.clone(),
        );
        scoped.insert(key, app.clone());
        Ok(app)
    }
}

struct Inner {
    settings: Arc<Settings>,
    egress: Egress,
    state: Mutex<RollingState>,
    pending_note: Mutex<Option<String>>,
    pending_enforce: Mutex<Option<&'static str>>,
    advisory: Mutex<AdvisoryGate>,
    busy: AtomicBool,
    log: Arc<Mutex<Option<std::fs::File>>>,
    last_verdict: Mutex<Option<Verdict>>,
    request_meta: Mutex<RequestMeta>,
    /// Sanitized bridge/session metadata for the verdict log (version,
    /// model, compaction, active mode). Shared across scopes created from the
    /// same proxy so `/witness/config` metadata reaches every session. Never used
    /// for authorization.
    diagnostic_meta: Arc<Mutex<Option<Value>>>,
    /// Set once this request's upstream body has been inspected for `model`.
    model_ready: AtomicBool,
    model_notify: Notify,
    /// Worker models that already emitted a visual pin warning this session.
    pin_warned: Mutex<std::collections::HashSet<String>>,
    /// Last requested model that logged a pin warn (design E): identical
    /// repeats stay silent while the model stays the same.
    last_pin_warn: Mutex<Option<String>>,
    /// Bridge deny-log dedup (design A5): (session, agent, rule,
    /// fingerprint) -> ts_ms of the last accepted line.
    deny_log_seen: Mutex<std::collections::HashMap<DenyLogKey, u64>>,
    /// Last `x-opencode-session` seen on a worker request, and the ID used
    /// before the first worker turn reaches the proxy.
    worker_session: Mutex<Option<String>>,
    fallback_session: String,
    /// Out-of-context contract and shadow acceptance state.
    goals: tokio::sync::Mutex<crate::goals::GoalStore>,
    /// Process-wide monotonic sequence for ordering terminal receipts across scopes.
    receipt_seq: Arc<AtomicU64>,
    /// `x-witness-session` / `x-witness-agent` for this scope. Empty on the legacy app.
    session_id: String,
    agent_id: String,
}

/// Dedup identity of a bridge deny-log line (design A5). The argument
/// itself is never stored: only the sha-256 fingerprint and byte length
/// the bridge computed.
type DenyLogKey = (String, String, String, String);

#[derive(Debug, Clone, Default)]
struct RequestMeta {
    requested_model: String,
    upstream_model: String,
    reasoning_effort: String,
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl ProxyApp {
    pub fn new(settings: Settings) -> anyhow::Result<Self> {
        let egress = Egress::new(&settings.upstream_proxy)?;
        let log = open_log(&settings.verdicts_path);
        let fallback_session = format!(
            "witness-proxy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default()
        );
        Ok(Self::session(
            Arc::new(settings),
            egress,
            Arc::new(Mutex::new(log)),
            fallback_session,
            String::new(),
            String::new(),
            Arc::new(Mutex::new(None)),
            Arc::new(AtomicU64::new(0)),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn session(
        settings: Arc<Settings>,
        egress: Egress,
        log: Arc<Mutex<Option<std::fs::File>>>,
        fallback_session: String,
        session_id: String,
        agent_id: String,
        diagnostic_meta: Arc<Mutex<Option<Value>>>,
        receipt_seq: Arc<AtomicU64>,
    ) -> Self {
        let mut state = RollingState::default();
        state.set_read_only_streak_turns(settings.read_only_streak_turns);
        Self {
            inner: Arc::new(Inner {
                settings: settings.clone(),
                egress,
                state: Mutex::new(state),
                pending_note: Mutex::new(None),
                pending_enforce: Mutex::new(None),
                advisory: Mutex::new(AdvisoryGate::default()),
                busy: AtomicBool::new(false),
                log,
                last_verdict: Mutex::new(None),
                request_meta: Mutex::new(RequestMeta::default()),
                diagnostic_meta,
                model_ready: AtomicBool::new(false),
                model_notify: Notify::new(),
                pin_warned: Mutex::new(std::collections::HashSet::new()),
                last_pin_warn: Mutex::new(None),
                deny_log_seen: Mutex::new(std::collections::HashMap::new()),
                worker_session: Mutex::new(None),
                fallback_session,
                goals: tokio::sync::Mutex::new(crate::goals::GoalStore::with_blocked_paths(
                    settings.workspace_root.clone(),
                    settings.host_policy.blocked_paths.clone(),
                )),
                receipt_seq,
                session_id,
                agent_id,
            }),
        }
    }

    pub async fn ensure_upstream(&self) -> anyhow::Result<()> {
        self.inner.egress.probe().await
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/health", get(health))
            .route("/witness/config", get(witness_config))
            .route("/witness/pre-execute", post(witness_pre_execute))
            .route("/witness/triage", post(witness_triage))
            .route("/witness/requirements", post(witness_requirements))
            .route("/witness/plan", post(witness_plan))
            .route("/witness/plan-review", post(witness_plan))
            .route("/witness/course-check", post(witness_course_check))
            .route("/witness/reaim", post(witness_reaim))
            .route("/witness/consult", post(witness_consult))
            // The decoded schema cap is about 121 KiB. JSON escaping can
            // nearly double it, so keep a bounded guard above the schema.
            .route(
                "/witness/diagnose",
                post(witness_diagnose).layer(axum::extract::DefaultBodyLimit::max(256 * 1024)),
            )
            .route(
                "/witness/events",
                post(witness_events).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
            )
            .route(
                "/witness/evaluate",
                post(witness_evaluate).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
            )
            .route(
                "/witness/accept",
                post(witness_accept).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
            )
            .route("/witness/receipt", get(witness_receipt_get))
            .route("/witness/diagnostic-event", post(witness_diagnostic_event))
            .route(
                "/witness/contracts",
                post(witness_contracts).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
            )
            .route(
                "/witness/run-contract",
                post(witness_run_contract).layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
            )
            .route(
                "/witness/run-bind",
                post(witness_run_bind).layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
            )
            .route(
                "/witness/goals",
                get(witness_goals_get)
                    .post(witness_goals_post)
                    .layer(axum::extract::DefaultBodyLimit::max(8 * 1024)),
            )
            .route("/witness/text-review", post(witness_text_review))
            .route("/witness/anti-slop", post(witness_anti_slop))
            .route("/witness/post-execute", post(witness_post_execute))
            .route("/witness/control", post(witness_control))
            .route("/witness/release", post(witness_release))
            .route("/witness/deny-log", post(witness_deny_log))
            .route("/witness/approval-assess", post(witness_approval_assess))
            .fallback(proxy)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
            .with_state(Sessions {
                legacy: self.clone(),
                scoped: Default::default(),
                run_contracts: Default::default(),
            })
    }

    pub fn seed_note(&self, note: impl Into<String>) {
        // Same state-mutex ordering as the reset clear and the request take.
        let _state = lock(&self.inner.state);
        *lock(&self.inner.pending_note) = Some(note.into());
    }

    /// Session id for stateless worker-model calls. Prefer the inbound
    /// `x-opencode-session`; before the first worker turn, use a per-process
    /// fallback so the review endpoint always receives a non-empty id.
    fn worker_session(&self) -> String {
        lock(&self.inner.worker_session)
            .clone()
            .unwrap_or_else(|| self.inner.fallback_session.clone())
    }
}

async fn health(app: ProxyApp) -> impl IntoResponse {
    match app.ensure_upstream().await {
        Ok(()) => (StatusCode::OK, JsonBody(json!({"ok": true}).to_string())),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            JsonBody(json!({"ok": false, "error": err.to_string()}).to_string()),
        ),
    }
}

struct JsonBody(String);

impl IntoResponse for JsonBody {
    fn into_response(self) -> axum::response::Response {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            self.0,
        )
            .into_response()
    }
}

async fn proxy(app: ProxyApp, req: Request<Body>) -> axum::response::Response {
    let request_path = req.uri().path();
    if request_path == "/witness" || request_path.starts_with("/witness/") {
        return plain(StatusCode::NOT_FOUND, "unknown Witness endpoint");
    }
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers = req.headers().clone();
    if let Some(session) = headers
        .get("x-opencode-session")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|session| !session.is_empty())
    {
        *lock(&app.inner.worker_session) = Some(session.to_string());
    }
    let body = match axum::body::to_bytes(req.into_body(), MAX_BODY).await {
        Ok(body) => body,
        Err(_) => return plain(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 48MB"),
    };
    let checkpoint = is_checkpoint(&path, &body);
    if checkpoint {
        capture_request_meta(&app, &body);
    }
    let body_text = String::from_utf8_lossy(&body);
    let pin_warning = if checkpoint {
        match reject_unpinned_model(&app, &body) {
            Ok(notice) => notice,
            Err(response) => return *response,
        }
    } else {
        false
    };
    // Consume a pending enforcement atomically with the state read: exactly
    // one checkpoint request can carry a verdict, and a reset that bumps the
    // epoch/clears the slot serializes on the same state mutex.
    let pending = if checkpoint {
        let mut state = lock(&app.inner.state);
        state.observe(&body_text);
        if app.inner.settings.mode == Mode::Enforce {
            lock(&app.inner.pending_enforce).take()
        } else {
            None
        }
    } else {
        None
    };
    let hit = if checkpoint {
        local_enforce_with_policy(
            &body_text,
            app.inner.settings.loop_repeat,
            pending,
            &app.inner.settings.host_policy,
        )
    } else {
        None
    };
    if let Some(hit) = &hit {
        lock(&app.inner.state).push_signal(hit.kind);
    }
    if app.inner.settings.mode == Mode::Enforce {
        if let Some(hit) = hit {
            let detail = redact(&hit.detail);
            let (signals, tools) = {
                let state = lock(&app.inner.state);
                (state.signals(), state.recent_tools(2))
            };
            let tool = tools.first().cloned().unwrap_or_default();
            app.inner.log_verdict(VerdictLog {
                checkpoint: checkpoint_name(&body_text),
                raw_action: "local",
                dominant_signal: hit.kind,
                action: EffectiveAction::Enforce.as_str(),
                max_noul: 0.0,
                loop_noul: 0.0,
                drift_noul: 0.0,
                premature_noul: 0.0,
                source: "local",
                signals: &signals,
                tools: &tools,
                detail: &detail,
                hook: "turn",
                reason: &detail,
                target: "",
                tool: &tool,
                // A policy hit names its rule (design E); loop and
                // premature hits carry no policy field.
                policy: hit.rule,
                authorization_source: hit.rule.map(|_| "local"),
                fallback: None,
                diagnostic_id: None,
                shadow_acceptance: None,
                shadow_acceptance_error: None,
                acceptance: None,
            });
            let text_reason = format!("{}: {}", hit.kind, detail);
            let notice = Notice {
                action: "enforce",
                raw_action: "local".to_string(),
                loop_noul: 0.0,
                drift_noul: 0.0,
                premature_noul: 0.0,
                reason: Some(text_reason),
            };
            let header = notice.badge();
            let text = format!("{header}\n\n{}", sse::correction(hit.kind, &detail));
            // The correction belongs in the assistant content.
            return sse::synthetic(family(&path), &text, None, sse::wants_stream(&body));
        }
    }

    let mut forward = body.clone();
    if checkpoint && app.inner.settings.mode == Mode::Advisory {
        // Take and restore under the state mutex: reset clears the slot under
        // the same lock, so a pre-reset note cannot survive a reset.
        let (note, epoch) = {
            let state = lock(&app.inner.state);
            (lock(&app.inner.pending_note).take(), state.workflow.epoch)
        };
        if let Some(note) = note {
            match splice_note(&forward, &note) {
                Ok(next) => forward = Bytes::from(next),
                Err(_) => {
                    // The tail cannot take a user note yet. Keep it for the
                    // next turn so the cached prefix stays valid, but only if
                    // a reset has not replaced the session in the meantime.
                    let state = lock(&app.inner.state);
                    if state.workflow.epoch == epoch {
                        let mut slot = lock(&app.inner.pending_note);
                        if slot.is_none() {
                            *slot = Some(note);
                        }
                    }
                }
            }
        }
    }

    // The judge shares the worker's proxy and must not delay ordinary chunks.
    // A chat SSE response waits for it only at the finish/DONE boundary so the
    // badge can be inserted while the stream is still valid.
    // `per_turn_judge = false` (the default) skips the background judge
    // entirely: every turn, including a final stop after edits, streams
    // straight through with zero added latency. Deterministic enforcement
    // still runs on the request body before forwarding.
    let notice_rx = if checkpoint && app.inner.settings.per_turn_judge {
        let wants_badge = app.inner.settings.tui_field == TuiField::Content
            && sse::wants_stream(&body)
            && family(&path) == Family::Chat
            && app.inner.settings.tui_notice != TuiNotice::Off;
        spawn_judge(&app, checkpoint_name(&body_text), wants_badge)
    } else {
        None
    };
    match forward_request(
        &app,
        method,
        &path,
        &headers,
        forward,
        notice_rx,
        app.inner.settings.tui_field,
        checkpoint,
        pin_warning,
    )
    .await
    {
        Ok(response) => response,
        Err(err) => {
            if checkpoint {
                mark_model_ready(&app.inner);
            }
            plain(
                StatusCode::BAD_GATEWAY,
                &format!("refusing direct egress: {}", redact(&err.to_string())),
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_request(
    app: &ProxyApp,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    notice_rx: Option<oneshot::Receiver<Option<Notice>>>,
    tui_field: TuiField,
    checkpoint: bool,
    pin_warning: bool,
) -> anyhow::Result<axum::response::Response> {
    let (origin, key) =
        route_for(&app.inner.settings, &body).map_err(|reason| anyhow::anyhow!("{reason}"))?;
    let url = map_upstream(origin, path);
    let mut builder = app.inner.egress.client().request(method, &url);
    for (name, value) in headers.iter() {
        if forward_request_header(name) {
            builder = builder.header(name, value);
        }
    }
    // The client authenticates to us with a placeholder. The upstream key
    // replaces it and never goes back to dsh. Slash model ids use the router key.
    let auth = format!("Bearer {key}");
    builder = builder.header("authorization", auth);
    builder = builder.body(body);
    let upstream = builder.send().await?;
    let status = upstream.status();
    let upstream_headers = upstream.headers().clone();
    let mut upstream_stream = upstream.bytes_stream();
    let first_chunk = match upstream_stream.next().await {
        Some(Ok(chunk)) => {
            if checkpoint {
                note_upstream_model(&app.inner, &chunk);
            }
            Some(chunk)
        }
        Some(Err(err)) => return Err(err.into()),
        None => None,
    };
    if checkpoint {
        mark_model_ready(&app.inner);
    }
    let rest = upstream_stream.map(|chunk| {
        chunk.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
    });
    let head = first_chunk.map(Ok::<Bytes, Box<dyn std::error::Error + Send + Sync>>);
    let stream = futures_util::stream::iter(head).chain(rest);
    let body = match notice_rx {
        Some(receiver) => Body::from_stream(sse::with_notice(stream, receiver, tui_field)),
        None => Body::from_stream(stream),
    };
    let mut response = axum::response::Response::builder().status(status);
    if let Some(headers) = response.headers_mut() {
        for (name, value) in upstream_headers.iter() {
            if name != "x-witness-model-pin" && forward_response_header(name) {
                headers.append(name, value.clone());
            }
        }
    }
    if pin_warning {
        response = response.header("x-witness-model-pin", "warn");
    }
    Ok(response.body(body)?)
}

fn spawn_judge(
    app: &ProxyApp,
    checkpoint: &'static str,
    wants_badge: bool,
) -> Option<oneshot::Receiver<Option<Notice>>> {
    if app
        .inner
        .busy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return None;
    }
    let (snapshot, signals, tools, token) = {
        let state = lock(&app.inner.state);
        (
            state.render(app.inner.settings.state_cap_bytes),
            state.signals(),
            state.recent_tools(2),
            state.workflow.result_token(),
        )
    };
    let (badge_tx, badge_rx) = if wants_badge {
        let (tx, rx) = oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let inner = Arc::clone(&app.inner);
    let checkpoint = checkpoint.to_string();
    tokio::spawn(async move {
        let _guard = BusyGuard(&inner.busy);
        let verdict = judge::decide(&inner.egress, &inner.settings, &snapshot).await;
        // The verdict describes the workflow state at spawn time. Apply it
        // only while that state is still current: a reset or reaim that
        // landed in flight must not inherit a callback written for the old
        // goal. apply_verdict re-checks under the state mutex.
        let applied = apply_verdict(&inner, &verdict, token);
        let action = applied.unwrap_or(EffectiveAction::Continue);
        // `last_verdict` is written by apply_verdict while it still holds the
        // state mutex and the result token matches.
        // The first upstream chunk usually carries `model`. Wait until that
        // inspection, or a short bound, so the log line can record it.
        wait_model_seen(&inner).await;
        let stale_detail = "background verdict superseded by reset or reaim";
        let detail = if applied.is_some() {
            verdict.detail.as_str()
        } else {
            stale_detail
        };
        let reason = detail;
        let tool = tools.first().cloned().unwrap_or_default();
        inner.log_verdict(VerdictLog {
            checkpoint: &checkpoint,
            raw_action: &verdict.action,
            dominant_signal: verdict.dominant_signal,
            action: action.as_str(),
            max_noul: verdict.max_noul,
            loop_noul: verdict.loop_noul,
            drift_noul: verdict.drift_noul,
            premature_noul: verdict.premature_noul,
            source: "jev",
            signals: &signals,
            tools: &tools,
            detail,
            hook: "turn",
            reason,
            target: "",
            tool: &tool,
            policy: None,
            authorization_source: None,
            fallback: None,
            diagnostic_id: None,
            shadow_acceptance: None,
            shadow_acceptance_error: None,
            acceptance: None,
        });
        if let Some(tx) = badge_tx {
            let notice = applied.and_then(|action| notice_for(&inner.settings, &verdict, action));
            let _ = tx.send(notice);
        }
    });
    badge_rx
}

fn notice_for(settings: &Settings, verdict: &Verdict, action: EffectiveAction) -> Option<Notice> {
    if verdict.unavailable {
        return None;
    }
    let emit = match settings.tui_notice {
        TuiNotice::Off => false,
        TuiNotice::All => true,
        TuiNotice::Stop => {
            action != EffectiveAction::Continue
                || (verdict.action == "stop" && above_signal_floor(settings, verdict))
        }
    };
    if !emit {
        return None;
    }
    let reason = match action {
        EffectiveAction::Continue => None,
        EffectiveAction::Advisory => Some(if verdict.dominant_signal == "none" {
            "advisory".to_string()
        } else {
            verdict.dominant_signal.to_string()
        }),
        EffectiveAction::Enforce => Some(
            verdict
                .hard_reason(settings.stop_noul, settings.loop_noul, false)
                .unwrap_or(verdict.dominant_signal)
                .to_string(),
        ),
    };
    Some(Notice {
        action: action.as_str(),
        raw_action: verdict.action.clone(),
        loop_noul: verdict.loop_noul,
        drift_noul: verdict.drift_noul,
        premature_noul: verdict.premature_noul,
        reason,
    })
}

fn above_signal_floor(settings: &Settings, verdict: &Verdict) -> bool {
    match verdict.dominant_signal {
        "premature" => verdict.premature_noul >= settings.stop_noul,
        "loop" => verdict.loop_noul >= settings.loop_noul,
        "drift" => verdict.drift_noul >= settings.drift_noul,
        _ => false,
    }
}

fn apply_verdict(inner: &Inner, verdict: &Verdict, token: (u64, u64)) -> Option<EffectiveAction> {
    // The workflow state and the pending slots share this lock, so a reset
    // that clears pending state either happens before the epoch check (and
    // the verdict is dropped) or after this call has applied it and released
    // the lock. A stale verdict is never written into a fresh session.
    let state = lock(&inner.state);
    if !state.workflow.is_current(token) {
        return None;
    }
    // Record the verdict under the same state lock: a reset that follows
    // clears it while holding this lock, so a stale callback cannot
    // resurrect it after the release.
    *lock(&inner.last_verdict) = Some(verdict.clone());
    let action = match inner.settings.mode {
        Mode::Shadow => EffectiveAction::Continue,
        Mode::Advisory => {
            let settings = &inner.settings;
            let signal = verdict.advisory_signal(
                settings.stop_noul,
                settings.loop_noul,
                settings.drift_noul,
            );
            let allowed = lock(&inner.advisory).allow(signal, settings.advisory_cooldown_turns);
            if !allowed {
                return Some(EffectiveAction::Continue);
            }
            let Some(signal) = signal else {
                return Some(EffectiveAction::Continue);
            };
            let goal = state.goal_hint(360);
            let note = verdict.advisory_note(signal, &goal);
            let mut slot = lock(&inner.pending_note);
            if slot.is_none() {
                *slot = Some(note);
            }
            EffectiveAction::Advisory
        }
        Mode::Enforce => {
            // Local checks run before this point, so a locally confirmed loop
            // has already been replaced. Jev alone cannot enforce a loop, and
            // drift never becomes a hard action.
            let hard =
                verdict.hard_reason(inner.settings.stop_noul, inner.settings.loop_noul, false);
            let Some(reason) = hard else {
                return Some(EffectiveAction::Continue);
            };
            *lock(&inner.pending_enforce) = Some(reason);
            EffectiveAction::Enforce
        }
    };
    Some(action)
}

fn is_checkpoint(path: &str, body: &[u8]) -> bool {
    if path.contains("chat/completions")
        || path.contains("/responses")
        || path.contains("/messages")
        || path.contains("generateContent")
    {
        return true;
    }
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .is_some_and(|value| value.get("messages").is_some() || value.get("contents").is_some())
}

fn checkpoint_name(body: &str) -> &'static str {
    if body.contains("tool_calls") || body.contains("tool_use") || body.contains("functionCall") {
        "tool-boundary"
    } else if body.contains("all done")
        || body.contains("task complete")
        || body.contains("work is complete")
    {
        "completion"
    } else {
        "turn"
    }
}

fn forward_request_header(name: &HeaderName) -> bool {
    !matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "accept-encoding"
            | "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "keep-alive"
            | "x-witness-session"
            | "x-witness-agent"
            | "x-witness-control-token"
            | "authorization"
    )
}

fn forward_response_header(name: &HeaderName) -> bool {
    // Drop content-length so the SSE body is streamed instead of buffered
    // up to a length the upstream declared.
    !matches!(
        name.as_str(),
        "content-length" | "connection" | "transfer-encoding" | "keep-alive" | "proxy-connection"
    )
}

fn plain(status: StatusCode, message: &str) -> axum::response::Response {
    (status, message.to_string()).into_response()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

fn capture_request_meta(app: &ProxyApp, body: &[u8]) {
    app.inner.model_ready.store(false, Ordering::SeqCst);
    let value = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
    let requested = value
        .get("model")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string();
    let effort = reasoning_effort_of(&value);
    let mut meta = lock(&app.inner.request_meta);
    meta.requested_model = requested;
    meta.reasoning_effort = effort;
    meta.upstream_model.clear();
}

fn reasoning_effort_of(value: &Value) -> String {
    if let Some(text) = value.get("reasoning_effort").and_then(|item| item.as_str()) {
        return text.to_string();
    }
    if let Some(text) = value
        .pointer("/reasoning/effort")
        .and_then(|item| item.as_str())
    {
        return text.to_string();
    }
    let Some(thinking) = value.get("thinking") else {
        return String::new();
    };
    if let Some(text) = thinking.as_str() {
        return text.to_string();
    }
    if let Some(budget) = thinking.get("budget_tokens").and_then(|item| item.as_u64()) {
        return format!("budget:{budget}");
    }
    thinking
        .get("type")
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string()
}

fn worker_model_pinned(expected: &str, model: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    // `deepseek-v4.1-flash:latest` still contains the catalog id.
    if floating_alias(model) {
        return false;
    }
    model.contains(expected)
}

fn floating_alias(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower == "latest" || lower.ends_with(":latest") || lower.ends_with("/latest")
}

fn reject_unpinned_model(
    app: &ProxyApp,
    body: &[u8],
) -> Result<bool, Box<axum::response::Response>> {
    let expected = app.inner.settings.expected_worker_model.trim();
    if expected.is_empty() || app.inner.settings.enforce_pinned_model == ModelPin::Off {
        return Ok(false);
    }
    let model = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|item| item.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if model.is_empty() || worker_model_pinned(expected, &model) {
        return Ok(false);
    }
    let message = format!(
        "worker model '{model}' is not the pinned checkpoint (expected substring '{expected}'; a :latest alias is never accepted). The dsh-witness route is opencode-go {}", app.inner.settings.worker_model
    );
    // The warn used to fire once per worker request (256 identical lines in
    // one morning). Log the first warn per scope and stay silent while the
    // requested model stays the same; a change in the effective model logs
    // again. The one-shot response header below is unchanged.
    let fresh = {
        let mut last = lock(&app.inner.last_pin_warn);
        let fresh = last.as_deref() != Some(model.as_str());
        if fresh {
            *last = Some(model.clone());
        }
        fresh
    };
    let action = match app.inner.settings.enforce_pinned_model {
        ModelPin::Block => "block",
        _ => "warn",
    };
    if fresh {
        eprintln!("witness-proxy: {message}");
        log_hook(
            app,
            "turn",
            "model",
            "local",
            "unpinned-model",
            action,
            "local",
            &message,
            &model,
            "",
            0.0,
            0.0,
            0.0,
            VerdictFields::default(),
        );
    }
    if app.inner.settings.enforce_pinned_model == ModelPin::Block {
        return Err(Box::new(plain(StatusCode::CONFLICT, &message)));
    }
    // Keep the one-shot notification outside the model transcript.
    Ok(
        app.inner.settings.tui_notice != TuiNotice::Off
            && lock(&app.inner.pin_warned).insert(model),
    )
}

fn route_for<'a>(settings: &'a Settings, body: &[u8]) -> Result<(&'a str, &'a str), String> {
    let model = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|item| item.as_str())
                .map(str::to_string)
        });
    let slash = model.as_deref().is_some_and(|model| model.contains('/'));
    if slash {
        // A slash id belongs to OpenRouter. The key is optional at boot (the
        // worker route never needs it), so a missing key is a local request
        // error here instead of a blank bearer token dialed upstream.
        if settings.router_key.trim().is_empty() {
            return Err(format!(
                "model id `{}` routes to OpenRouter, but OPENROUTER_API_KEY is not configured",
                model.as_deref().unwrap_or("unknown")
            ));
        }
        Ok((
            settings.openrouter_origin.as_str(),
            settings.router_key.as_str(),
        ))
    } else {
        Ok((
            settings.worker_origin.as_str(),
            settings.worker_key.as_str(),
        ))
    }
}

fn note_upstream_model(inner: &Inner, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let Some(model) = upstream_model_from(&text) else {
        return;
    };
    let mut meta = lock(&inner.request_meta);
    if meta.upstream_model.is_empty() {
        meta.upstream_model = model;
    }
}

fn upstream_model_from(text: &str) -> Option<String> {
    for event in text.split("\n\n") {
        let data = event
            .lines()
            .rev()
            .find_map(|line| line.trim().strip_prefix("data:").map(str::trim))
            .unwrap_or(event.trim());
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        if let Some(model) = value.get("model").and_then(|item| item.as_str()) {
            if !model.is_empty() {
                return Some(model.to_string());
            }
        }
    }
    None
}

fn mark_model_ready(inner: &Inner) {
    inner.model_ready.store(true, Ordering::SeqCst);
    inner.model_notify.notify_waiters();
}

async fn wait_model_seen(inner: &Inner) {
    if inner.model_ready.load(Ordering::SeqCst) {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if inner.model_ready.load(Ordering::SeqCst) {
                return;
            }
            let notified = inner.model_notify.notified();
            if inner.model_ready.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    })
    .await;
}

impl Inner {
    fn log_verdict(&self, record: VerdictLog<'_>) {
        let detail = redact(record.detail);
        let reason = redact(record.reason);
        let target = redact(record.target);
        let signals: Vec<String> = record.signals.iter().map(|signal| redact(signal)).collect();
        let tools: Vec<String> = record.tools.iter().map(|tool| redact(tool)).collect();
        let (requested_model, upstream_model, reasoning_effort) = {
            let meta = lock(&self.request_meta);
            (
                meta.requested_model.clone(),
                meta.upstream_model.clone(),
                meta.reasoning_effort.clone(),
            )
        };
        let diagnostic_meta = lock(&self.diagnostic_meta).clone();
        let meta_text = |key: &str| -> Option<String> {
            diagnostic_meta
                .as_ref()
                .and_then(|meta| meta.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| redact(value).chars().take(256).collect())
        };
        let meta_compaction = diagnostic_meta
            .as_ref()
            .and_then(|meta| meta.get("compaction"))
            .filter(|value| !value.is_null())
            .cloned();
        let meta_pruner = diagnostic_meta
            .as_ref()
            .and_then(|meta| meta.get("pruner"))
            .filter(|value| !value.is_null())
            .cloned();
        let reasoning_effort = if reasoning_effort.is_empty() {
            meta_text("reasoning_effort").unwrap_or_default()
        } else {
            reasoning_effort
        };
        let line = LogLine {
            session_id: &self.session_id,
            agent_id: &self.agent_id,
            ts_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            hook: record.hook,
            mode: self.settings.mode.to_string(),
            checkpoint: record.checkpoint,
            raw_action: record.raw_action,
            dominant_signal: record.dominant_signal,
            action: record.action,
            max_noul: record.max_noul,
            loop_noul: record.loop_noul,
            drift_noul: record.drift_noul,
            premature_noul: record.premature_noul,
            scores: Scores {
                loop_noul: record.loop_noul,
                drift: record.drift_noul,
                premature: record.premature_noul,
            },
            source: record.source,
            signals: &signals,
            tools: &tools,
            detail: &detail,
            reason: &reason,
            target: &target,
            tool: record.tool,
            requested_model,
            upstream_model,
            reasoning_effort,
            workflow_mode: self.settings.effective_workflow_mode().to_string(),
            proxy_version: env!("CARGO_PKG_VERSION"),
            proxy_revision: proxy_revision(),
            bridge_version: meta_text("bridge_version"),
            bridge_revision: meta_text("bridge_revision"),
            model: meta_text("model"),
            compaction: meta_compaction,
            pruner: meta_pruner,
            profile: meta_text("profile"),
            policy: record.policy,
            authorization_source: record.authorization_source,
            fallback: record.fallback,
            diagnostic_id: record.diagnostic_id,
            shadow_acceptance: record.shadow_acceptance,
            shadow_acceptance_error: record.shadow_acceptance_error,
            acceptance: record.acceptance,
        };
        let Ok(text) = serde_json::to_string(&line) else {
            return;
        };
        let mut slot = lock(&self.log);
        if let Some(file) = slot.as_mut() {
            let _ = writeln!(file, "{text}");
            let _ = file.flush();
        }
    }
}

struct VerdictLog<'a> {
    checkpoint: &'a str,
    raw_action: &'a str,
    dominant_signal: &'a str,
    action: &'a str,
    max_noul: f64,
    loop_noul: f64,
    drift_noul: f64,
    premature_noul: f64,
    source: &'a str,
    signals: &'a [String],
    tools: &'a [String],
    detail: &'a str,
    hook: &'a str,
    reason: &'a str,
    target: &'a str,
    tool: &'a str,
    /// Structured fields (design E), written only when present.
    policy: Option<&'a str>,
    authorization_source: Option<&'a str>,
    fallback: Option<&'a str>,
    diagnostic_id: Option<&'a str>,
    shadow_acceptance: Option<&'a crate::goals::ShadowAcceptanceLog>,
    shadow_acceptance_error: Option<&'a str>,
    acceptance: Option<&'a crate::goals::AcceptanceLog>,
}

#[derive(Serialize)]
struct Scores {
    #[serde(rename = "loop")]
    loop_noul: f64,
    drift: f64,
    premature: f64,
}

#[derive(Serialize)]
struct LogLine<'a> {
    session_id: &'a str,
    agent_id: &'a str,
    ts_ms: u64,
    hook: &'a str,
    mode: String,
    checkpoint: &'a str,
    raw_action: &'a str,
    dominant_signal: &'a str,
    action: &'a str,
    max_noul: f64,
    loop_noul: f64,
    drift_noul: f64,
    premature_noul: f64,
    scores: Scores,
    source: &'a str,
    signals: &'a [String],
    tools: &'a [String],
    detail: &'a str,
    reason: &'a str,
    target: &'a str,
    tool: &'a str,
    requested_model: String,
    upstream_model: String,
    reasoning_effort: String,
    workflow_mode: String,
    proxy_version: &'static str,
    proxy_revision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compaction: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pruner: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    /// Rule id of the deny (design E): fetch-to-shell, secret-path,
    /// forced-removal, env-print, history-rewrite, blocked-command,
    /// staged-lock, scope-match, witness-assess. Serialized only when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a str>,
    /// local | config | jev | approval-assist. Serialized only when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_source: Option<&'a str>,
    /// What happened on unavailability (e.g. next-on-unavailable).
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback: Option<&'a str>,
    /// End-to-end id linking trigger, request, verdict and delivery trace.
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic_id: Option<&'a str>,
    /// Shadow acceptance comparison computed by `witness-core`.
    #[serde(skip_serializing_if = "Option::is_none")]
    shadow_acceptance: Option<&'a crate::goals::ShadowAcceptanceLog>,
    /// Scrubbed adapter/evaluation error when shadow acceptance failed safely.
    #[serde(skip_serializing_if = "Option::is_none")]
    shadow_acceptance_error: Option<&'a str>,
    /// Compact structured acceptance verdict from `POST /witness/accept`.
    #[serde(skip_serializing_if = "Option::is_none")]
    acceptance: Option<&'a crate::goals::AcceptanceLog>,
}

/// Exact revision when available: explicit runtime environment override, then
/// the revision baked in at compile time by build.rs. Never reads live git
/// state at runtime, so editing the checkout cannot relabel an installed binary.
fn resolve_proxy_revision(runtime: Option<&str>, embedded: Option<&str>) -> String {
    for candidate in [runtime, embedded].into_iter().flatten() {
        let trimmed = candidate.trim().lines().next().unwrap_or("").trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

fn proxy_revision() -> &'static str {
    static REVISION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    REVISION
        .get_or_init(|| {
            let runtime = std::env::var("WITNESS_PROXY_REVISION").ok();
            resolve_proxy_revision(runtime.as_deref(), option_env!("WITNESS_PROXY_REVISION"))
        })
        .as_str()
}

fn diagnostics_enabled(settings: &Settings) -> bool {
    settings.automatic_diagnostics
        && (settings.workflow_mode == crate::WorkflowMode::Advisory || settings.experimental_review)
}

fn store_diagnostic_meta(inner: &Inner, value: &Value) {
    if value.is_null() {
        return;
    }
    if !value.is_object()
        || serde_json::to_string(value)
            .map(|text| text.len() > 8192)
            .unwrap_or(true)
    {
        return;
    }
    *lock(&inner.diagnostic_meta) = Some(value.clone());
}

fn store_meta_header(inner: &Inner, headers: &HeaderMap) {
    let Some(value) = headers.get("x-witness-bridge-meta") else {
        return;
    };
    let Ok(text) = value.to_str() else {
        return;
    };
    if text.len() > 8192 {
        return;
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(text) {
        store_diagnostic_meta(inner, &parsed);
    }
}

// Diagnostic decisions never enter the authorization path or overwrite workflow approvals.
async fn witness_diagnose(
    app: ProxyApp,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> axum::response::Response {
    let inner = &app.inner;
    let settings = &inner.settings;
    if !diagnostics_enabled(settings)
        || settings
            .control_token
            .as_ref()
            .is_some_and(|expected| !control_authorized(&headers, expected))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if inner.session_id.is_empty() || inner.agent_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "diagnostics require a scoped agent",
        )
            .into_response();
    }
    let input = match crate::diagnostics::Input::parse(input) {
        Ok(input) => input,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    store_diagnostic_meta(inner, input.metadata());
    let kind = input.kind().to_owned();
    let diagnostic_id = input.diagnostic_id().to_owned();
    let count = input.observations();
    let shadow_ctx = if kind == "acceptance" && settings.acceptance_mode != AcceptanceMode::Off {
        Some(crate::goals::ShadowContext::capture(
            &mut *inner.goals.lock().await,
            &inner.session_id,
            &inner.agent_id,
            &input,
        ))
    } else {
        None
    };
    let start = std::time::Instant::now();
    let (bypass, epoch) = {
        let state = lock(&inner.state);
        (state.workflow.bypass, state.workflow.epoch)
    };
    let disabled = || json!({"status":"disabled","summary":"Diagnostics disabled or task reset"});
    let mut result = if bypass {
        disabled()
    } else {
        match tokio::time::timeout(
            settings.judge_timeout,
            crate::diagnostics::judge(&inner.egress, settings, input),
        )
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(_)) => {
                json!({"status":"unavailable","summary":"Invalid or unavailable diagnostic response"})
            }
            Err(_) => json!({"status":"unavailable","summary":"Diagnostic timeout"}),
        }
    };
    {
        let state = lock(&inner.state);
        if state.workflow.bypass || state.workflow.epoch != epoch {
            result = disabled();
        }
    }
    if !diagnostic_id.is_empty() {
        if let Some(object) = result.as_object_mut() {
            object.insert("diagnostic_id".to_string(), json!(diagnostic_id));
        }
    }
    let status = result["status"].as_str().unwrap_or("unavailable");
    let (shadow_acceptance, shadow_acceptance_error) = match (shadow_ctx, status != "disabled") {
        (Some(ctx), true) => {
            let scope = inner.clone();
            let legacy = result.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                scope.goals.blocking_lock().record_shadow_acceptance(
                    &scope.session_id,
                    ctx,
                    &legacy,
                )
            })
            .await;
            match outcome {
                Ok(Ok(log)) => (Some(log), None),
                Ok(Err((_, err))) => (
                    None,
                    Some(clip_bytes(&crate::diagnostics::scrub(&err), 256)),
                ),
                Err(_) => (None, Some("shadow_panic".to_string())),
            }
        }
        _ => (None, None),
    };
    // Keep individual outcomes auditable without recording user text or tool output.
    let items = result["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["status"].as_str())
        .collect::<Vec<_>>()
        .join(",");
    let classification = result["classification"].as_str().unwrap_or("-");
    let detail = format!(
        "elapsed_ms={} observations={count} class={classification} items=[{items}]",
        start.elapsed().as_millis()
    );
    log_hook(
        &app,
        "diagnostic",
        &kind,
        status,
        "diagnostic",
        status,
        if status == "disabled" {
            "local"
        } else {
            "judge"
        },
        &detail,
        "",
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields {
            diagnostic_id: (!diagnostic_id.is_empty()).then_some(diagnostic_id.as_str()),
            shadow_acceptance: shadow_acceptance.as_ref(),
            shadow_acceptance_error: shadow_acceptance_error.as_deref(),
            ..VerdictFields::default()
        },
    );
    Json(result).into_response()
}

async fn witness_config(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
) -> impl IntoResponse {
    store_meta_header(&app.inner, &headers);
    let has_run_contract = app
        .inner
        .settings
        .run_id
        .as_deref()
        .is_some_and(|rid| lock(&sessions.run_contracts).contains_key(rid));
    Json(json!({
        "mode": app.inner.settings.mode.to_string(),
        "acceptance_mode": app.inner.settings.acceptance_mode.to_string(),
        "run_id": app.inner.settings.run_id,
        "has_run_contract": has_run_contract,
        "workflow_mode": app.inner.settings.effective_workflow_mode(),
        "automatic_diagnostics": diagnostics_enabled(&app.inner.settings),
        "experimental_review": app.inner.settings.experimental_review,
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "enable_consult_tool": app.inner.settings.enable_consult_tool,
        "enable_doc_tools": app.inner.settings.enable_doc_tools,
        "approval_assist": app.inner.settings.approval_assist.to_string(),
        "approval_assist_scope_roots": app
            .inner
            .settings
            .approval_assist_scopes
            .iter()
            .map(|scope| scope.root.clone())
            .collect::<Vec<_>>(),
        "approval_assist_max_grants": app.inner.settings.approval_assist_max_grants,
        "proxy_version": env!("CARGO_PKG_VERSION"),
        "proxy_revision": proxy_revision(),
        "judge_model": app.inner.settings.model,
        "worker_model": app.inner.settings.worker_model,
        "expected_worker_model": app.inner.settings.expected_worker_model,
        "reasoning_effort": app.inner.settings.reasoning_effort,
        "host_policy": app.inner.settings.host_policy,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticEventBody {
    diagnostic_id: String,
    event: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    trigger: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    metadata: Value,
}

fn valid_event_token(value: &str, max: usize, colon: bool) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || (colon && c == ':')
        })
}

async fn witness_diagnostic_event(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<DiagnosticEventBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if app.inner.session_id.is_empty() || app.inner.agent_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "diagnostics require a scoped agent",
        )
            .into_response();
    }
    if !valid_event_token(&req.diagnostic_id, 128, false)
        || !valid_event_token(&req.event, 64, true)
        || req.kind.len() > 64
        || req.trigger.len() > 128
        || req.reason.len() > 512
        || req.detail.len() > 512
    {
        return (StatusCode::BAD_REQUEST, "invalid diagnostic event").into_response();
    }
    store_diagnostic_meta(&app.inner, &req.metadata);
    let detail = format!(
        "event={} kind={} trigger={} reason={} detail={}",
        req.event, req.kind, req.trigger, req.reason, req.detail
    );
    let local_acceptance = req.event == "local_acceptance"
        && req.kind == "acceptance"
        && matches!(
            req.reason.as_str(),
            "verified" | "failed" | "unverified" | "partial"
        );
    log_hook(
        &app,
        if local_acceptance {
            "diagnostic"
        } else {
            "diagnostic-trace"
        },
        if local_acceptance {
            "acceptance"
        } else {
            &req.event
        },
        if local_acceptance {
            &req.reason
        } else if req.kind.is_empty() {
            "event"
        } else {
            &req.kind
        },
        "diagnostic",
        if local_acceptance {
            &req.reason
        } else {
            &req.event
        },
        "bridge",
        &detail,
        &req.trigger,
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields {
            diagnostic_id: Some(&req.diagnostic_id),
            ..VerdictFields::default()
        },
    );
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct PreBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    workspace: String,
}

fn parse_run_check_args(args: &Value) -> Option<(String, Vec<String>, String)> {
    const MAX_ARGS: usize = 256;
    const MAX_ARG_BYTES: usize = 64 * 1024;
    let object = args.as_object()?;
    let program = object.get("program")?.as_str()?.trim();
    if program.is_empty() {
        return None;
    }
    let args_array = object.get("args")?.as_array()?;
    if args_array.len() > MAX_ARGS {
        return None;
    }
    let mut total_bytes = 0usize;
    let mut parsed = Vec::with_capacity(args_array.len());
    for item in args_array {
        let value = item.as_str()?;
        total_bytes = total_bytes.checked_add(value.len())?;
        if total_bytes > MAX_ARG_BYTES {
            return None;
        }
        parsed.push(value.to_string());
    }
    let workdir = object.get("workdir")?.as_str()?;
    Some((program.to_string(), parsed, workdir.to_string()))
}

async fn witness_pre_execute(app: ProxyApp, Json(req): Json<PreBody>) -> impl IntoResponse {
    let mut paths = req.paths;
    if !req.path.trim().is_empty() {
        paths.push(req.path.trim().to_string());
    }
    let is_check = check::is_check_tool(&req.tool);
    if !is_check && !req.args.is_null() {
        paths.extend(policy::extract_fs_operands(&req.tool, &req.args));
    }
    let parsed_check = if is_check {
        parse_run_check_args(&req.args)
    } else {
        None
    };
    let gate = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        if is_check {
            match parsed_check {
                Some((program, args, workdir)) => workflow::pre_execute_check(
                    &state.workflow,
                    &app.inner.settings,
                    &program,
                    &args,
                    &workdir,
                ),
                None => workflow::Gate {
                    action: "deny",
                    reason: "run_check requires structured args with program (string), args (string array), and workdir (string).".to_string(),
                    policy: Some("invalid-args"),
                },
            }
        } else {
            workflow::pre_execute_with_paths(
                &state.workflow,
                &app.inner.settings,
                &req.tool,
                &req.command,
                &paths,
            )
        }
    };
    log_hook(
        &app,
        "workflow",
        "pre-execute",
        gate.action,
        "safety",
        gate.action,
        "local",
        &gate.reason,
        "",
        &req.tool,
        0.0,
        0.0,
        0.0,
        VerdictFields {
            policy: gate.policy,
            // Deterministic policy denies are local; the staged write lock
            // comes from the config's workflow mode.
            authorization_source: Some(match gate.policy {
                Some("staged-lock") => "config",
                Some(_) => "local",
                None => "local",
            }),
            ..VerdictFields::default()
        },
    );
    Json(json!({
        "action": gate.action,
        "reason": gate.reason,
        "stage": lock(&app.inner.state).workflow.stage.as_str(),
    }))
}

#[derive(Deserialize)]
struct TriageBody {
    #[serde(default)]
    task_summary: String,
    #[serde(default)]
    proposed_path: String,
    #[serde(default)]
    workspace: String,
}

async fn witness_triage(app: ProxyApp, Json(req): Json<TriageBody>) -> axum::response::Response {
    if req.task_summary.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "task_summary must not be empty").into_response();
    }
    if req.task_summary.len() > 4000 {
        return (StatusCode::BAD_REQUEST, "task_summary exceeds 4000 bytes").into_response();
    }
    if !req.proposed_path.is_empty()
        && !matches!(
            req.proposed_path.as_str(),
            "read_only" | "trivial" | "staged"
        )
    {
        return (
            StatusCode::BAD_REQUEST,
            "proposed_path must be read_only, trivial, or staged",
        )
            .into_response();
    }
    let (pinned, token) = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        let pinned = if state.workflow.pinned_prompt.is_empty() {
            workflow::pin_goal(req.task_summary.trim())
        } else {
            state.workflow.pinned_prompt.clone()
        };
        (pinned, state.workflow.result_token())
    };
    let judged = workflow::judge_triage(
        &app.inner.egress,
        &app.inner.settings,
        &pinned,
        &req.task_summary,
        &req.proposed_path,
    )
    .await;
    // A judge outage fails safe: staged keeps writes locked, and the
    // requirements and plan routes fail the same way.
    let (classification, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (
            "staged".to_string(),
            format!("triage check unavailable ({err}); defaulting to staged so writes stay locked"),
        ),
    };
    let (classification, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                "staged".to_string(),
                "triage result superseded by a concurrent workflow transition or reset".to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_triage(&mut state.workflow, &req.task_summary, &classification);
            (classification, feedback, state.workflow.stage.as_str())
        }
    };
    log_hook(
        &app,
        "workflow",
        "triage",
        &classification,
        "triage",
        "allow",
        "judge",
        &feedback,
        "",
        "witness_triage",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({
        "classification": classification,
        "approved_path": classification,
        "feedback": clip_bytes(&feedback, 2000),
        "stage": stage,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CourseCheckBody {
    #[serde(default)]
    current_step: String,
    #[serde(default)]
    recent_files: Vec<String>,
    #[serde(default)]
    workspace: String,
}

async fn witness_course_check(
    app: ProxyApp,
    Json(req): Json<CourseCheckBody>,
) -> axum::response::Response {
    if req.current_step.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "current_step must not be empty").into_response();
    }
    if req.current_step.len() > 4000 {
        return (StatusCode::BAD_REQUEST, "current_step exceeds 4000 bytes").into_response();
    }
    if req.recent_files.len() > 16 {
        return (
            StatusCode::BAD_REQUEST,
            "recent_files accepts at most 16 entries",
        )
            .into_response();
    }
    let (snapshot, token) = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        (state.workflow.clone(), state.workflow.result_token())
    };
    let judged = workflow::judge_course(
        &app.inner.egress,
        &app.inner.settings,
        &snapshot,
        &req.current_step,
        &req.recent_files,
    )
    .await;
    let (aligned, feedback, steer, stage) = match judged {
        Ok((aligned, feedback)) => {
            let mut state = lock(&app.inner.state);
            if !state.workflow.is_current(token) {
                (
                    true,
                    "course check superseded by a concurrent workflow transition or reset"
                        .to_string(),
                    None,
                    state.workflow.stage.as_str(),
                )
            } else {
                workflow::note_course(&mut state.workflow, aligned);
                let stage = state.workflow.stage.as_str();
                let steer = if aligned {
                    None
                } else {
                    Some(format!(
                        "Off course per witness_course_check: {feedback}. Re-read the approved plan and take the next planned step, or call witness_reaim if the goal itself has changed."
                    ))
                };
                (aligned, feedback, steer, stage)
            }
        }
        // A judge outage must not punish the worker with a stop signal.
        Err(err) => (
            true,
            format!("course check unavailable ({err}); assuming aligned"),
            None,
            lock(&app.inner.state).workflow.stage.as_str(),
        ),
    };
    log_hook(
        &app,
        "workflow",
        "course-check",
        if aligned { "aligned" } else { "misaligned" },
        "course",
        if aligned { "continue" } else { "steer" },
        "judge",
        &feedback,
        "",
        "witness_course_check",
        0.0,
        if aligned { 0.0 } else { 1.0 },
        0.0,
        VerdictFields::default(),
    );
    Json(json!({
        "aligned": aligned,
        "feedback": clip_bytes(&feedback, 2000),
        "steer": steer,
        "stage": stage,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ReaimBody {
    #[serde(default)]
    new_goal: String,
    #[serde(default)]
    reason: String,
}

async fn witness_reaim(app: ProxyApp, Json(req): Json<ReaimBody>) -> axum::response::Response {
    if req.new_goal.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "new_goal must not be empty").into_response();
    }
    if req.new_goal.len() > 8000 {
        return (StatusCode::BAD_REQUEST, "new_goal exceeds 8000 bytes").into_response();
    }
    let (stage, pinned) = {
        let mut state = lock(&app.inner.state);
        workflow::note_reaim(&mut state.workflow, req.new_goal.trim());
        // A reaim bumps the epoch, so a verdict from the old goal is stale.
        // Drop the slots it could still feed, under the state mutex.
        *lock(&app.inner.pending_note) = None;
        *lock(&app.inner.pending_enforce) = None;
        *lock(&app.inner.last_verdict) = None;
        *lock(&app.inner.advisory) = AdvisoryGate::default();
        (
            state.workflow.stage.as_str(),
            state.workflow.pinned_prompt.clone(),
        )
    };
    let logged = if req.reason.trim().is_empty() {
        format!("reaimed to: {pinned}")
    } else {
        format!(
            "reaimed to: {pinned} ({})",
            clip_bytes(req.reason.trim(), 500)
        )
    };
    log_hook(
        &app,
        "workflow",
        "reaim",
        "reaim",
        "reaim",
        "allow",
        "local",
        &logged,
        "",
        "witness_reaim",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({
        "ok": true,
        "stage": stage,
        "pinned_prompt": pinned,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ConsultBody {
    #[serde(default)]
    question: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    options: Vec<String>,
    #[serde(default)]
    context: String,
}

async fn witness_consult(app: ProxyApp, Json(req): Json<ConsultBody>) -> axum::response::Response {
    if !app.inner.settings.enable_consult_tool {
        return (StatusCode::FORBIDDEN, "witness_consult is disabled").into_response();
    }
    let kind = req.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "choice" | "score" | "boolean") {
        return (
            StatusCode::BAD_REQUEST,
            "kind must be choice, score, or boolean",
        )
            .into_response();
    }
    if req.question.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "question must not be empty").into_response();
    }
    if kind == "choice" && req.options.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "a choice consult requires at least one option",
        )
            .into_response();
    }
    if req.options.len() > 12 {
        return (
            StatusCode::BAD_REQUEST,
            "options accepts at most 12 entries",
        )
            .into_response();
    }
    let options_size = req.options.iter().map(|option| option.len()).sum::<usize>();
    if req.question.len() + req.context.len() + options_size > 4096 {
        return (StatusCode::BAD_REQUEST, "consult input exceeds 4096 bytes").into_response();
    }
    let answered = judge::ask_consult(
        &app.inner.egress,
        &app.inner.settings,
        req.question.trim(),
        &kind,
        &req.options,
        req.context.trim(),
        app.inner.settings.judge_timeout,
    )
    .await;
    let (answer, reason) = match answered {
        Ok(pair) => pair,
        Err(err) => (
            Value::Null,
            format!("consult unavailable ({err}); proceed with your own judgement"),
        ),
    };
    log_hook(
        &app,
        "witness-tool",
        "consult",
        &kind,
        "consult",
        if answer.is_null() {
            "unavailable"
        } else {
            "answer"
        },
        "jev",
        &reason,
        "",
        "witness_consult",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({
        "kind": kind,
        "answer": answer,
        "reason": clip_bytes(&reason, 2000),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DocReviewBody {
    #[serde(default)]
    excerpt: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    requirements: String,
}

async fn doc_review(
    app: &ProxyApp,
    req: DocReviewBody,
    part: &'static str,
    checkpoint: &'static str,
) -> axum::response::Response {
    if !app.inner.settings.enable_doc_tools {
        return (
            StatusCode::FORBIDDEN,
            "the document tools are disabled (enable_doc_tools = false)",
        )
            .into_response();
    }
    if req.excerpt.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "excerpt must not be empty").into_response();
    }
    if req.excerpt.len() > 8192 {
        return (StatusCode::BAD_REQUEST, "excerpt exceeds 8192 bytes").into_response();
    }
    let reviewed = workflow::review_text(
        &app.inner.egress,
        &app.inner.settings,
        &app.worker_session(),
        part,
        req.excerpt.trim(),
        req.audience.trim(),
        req.requirements.trim(),
    )
    .await;
    let (verdict, summary, findings) = match reviewed {
        Ok(parsed) => (parsed.verdict, parsed.summary, parsed.findings),
        Err(error) => {
            let (summary, detail) = match error {
                workflow::ReviewError::InvalidVerdict(err) => {
                    (format!("{checkpoint} returned an invalid verdict"), err)
                }
                workflow::ReviewError::Unavailable(err) => {
                    (format!("{checkpoint} unavailable"), err)
                }
            };
            (
                "FAIL".to_string(),
                summary,
                vec![workflow::Finding {
                    requirement: "document review".to_string(),
                    category: "unverified".to_string(),
                    detail: redact(&detail),
                    required_fix:
                        "Repeat the review or verify the excerpt against the requirements manually."
                            .to_string(),
                }],
            )
        }
    };
    log_hook(
        app,
        "witness-tool",
        checkpoint,
        &verdict,
        checkpoint,
        &verdict,
        "judge",
        &summary,
        "",
        if part == "text" {
            "witness_text_review"
        } else {
            "witness_anti_slop"
        },
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({
        "verdict": verdict,
        "summary": clip_bytes(&summary, 2000),
        "findings": findings_json(&findings),
    }))
    .into_response()
}

async fn witness_text_review(
    app: ProxyApp,
    Json(req): Json<DocReviewBody>,
) -> axum::response::Response {
    doc_review(&app, req, "text", "text-review").await
}

async fn witness_anti_slop(
    app: ProxyApp,
    Json(req): Json<DocReviewBody>,
) -> axum::response::Response {
    doc_review(&app, req, "slop", "anti-slop").await
}

fn findings_json(findings: &[workflow::Finding]) -> Value {
    findings
        .iter()
        .map(|finding| {
            json!({
                "requirement": finding.requirement,
                "category": finding.category,
                "detail": finding.detail,
                "required_fix": finding.required_fix,
            })
        })
        .collect::<Vec<_>>()
        .into()
}

#[derive(Deserialize)]
struct RequirementsBody {
    #[serde(default)]
    requirements: String,
    #[serde(default)]
    text: String,
}

async fn witness_requirements(
    app: ProxyApp,
    Json(req): Json<RequirementsBody>,
) -> axum::response::Response {
    let text = if req.requirements.is_empty() {
        req.text
    } else {
        req.requirements
    };
    if text.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "requirements must not be empty").into_response();
    }
    if text.len() > workflow::DOCUMENT_MAX_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            format!("requirements exceed {} bytes", workflow::DOCUMENT_MAX_BYTES),
        )
            .into_response();
    }
    let (pinned, token) = {
        let state = lock(&app.inner.state);
        (
            state.workflow.pinned_prompt.clone(),
            state.workflow.result_token(),
        )
    };
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        &app.worker_session(),
        "requirements",
        &pinned,
        "",
        &text,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("requirements check unavailable ({err})")),
    };
    let (approved, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                false,
                "requirements review superseded by a concurrent workflow transition or reset"
                    .to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_requirements(&mut state.workflow, &text, approved);
            (approved, feedback, state.workflow.stage.as_str())
        }
    };
    log_hook(
        &app,
        "workflow",
        "requirements",
        if approved { "approve" } else { "reject" },
        "requirements",
        if approved { "allow" } else { "deny" },
        "judge",
        &feedback,
        "",
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage})).into_response()
}

#[derive(Deserialize)]
struct PlanBody {
    #[serde(default)]
    plan: String,
}

async fn witness_plan(app: ProxyApp, Json(req): Json<PlanBody>) -> axum::response::Response {
    if req.plan.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, "plan must not be empty").into_response();
    }
    if req.plan.len() > workflow::DOCUMENT_MAX_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            format!("plan exceeds {} bytes", workflow::DOCUMENT_MAX_BYTES),
        )
            .into_response();
    }
    let (pinned, requirements, token) = {
        let state = lock(&app.inner.state);
        let stage = state.workflow.stage;
        let requirements = state
            .workflow
            .approved_requirements
            .as_deref()
            .filter(|text| !text.trim().is_empty());
        if stage != workflow::Stage::Plan || requirements.is_none() {
            return (
                StatusCode::CONFLICT,
                format!(
                    "plan review requires stage plan and approved requirements (current stage: {}). Submit witness_requirements first and wait for stage plan.",
                    stage.as_str()
                ),
            )
                .into_response();
        }
        (
            state.workflow.pinned_prompt.clone(),
            requirements.unwrap_or_default().to_string(),
            state.workflow.result_token(),
        )
    };
    let judged = workflow::judge_approved(
        &app.inner.egress,
        &app.inner.settings,
        &app.worker_session(),
        "plan",
        &pinned,
        &requirements,
        &req.plan,
    )
    .await;
    let (approved, feedback) = match judged {
        Ok(pair) => pair,
        Err(err) => (false, format!("plan check unavailable ({err})")),
    };
    let (approved, feedback, stage) = {
        let mut state = lock(&app.inner.state);
        if !state.workflow.is_current(token) {
            (
                false,
                "plan review superseded by a concurrent workflow transition or reset".to_string(),
                state.workflow.stage.as_str(),
            )
        } else {
            workflow::note_plan(&mut state.workflow, &req.plan, approved);
            (approved, feedback, state.workflow.stage.as_str())
        }
    };
    log_hook(
        &app,
        "workflow",
        "plan",
        if approved { "approve" } else { "reject" },
        "plan",
        if approved { "allow" } else { "deny" },
        "judge",
        &feedback,
        "",
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields::default(),
    );
    Json(json!({"approved": approved, "feedback": feedback, "stage": stage})).into_response()
}

#[derive(Deserialize)]
struct PostExecBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    command: String,
    #[serde(default)]
    mutated: bool,
    mutation: Option<workflow::Mutation>,
    call_id: Option<String>,
    exit_code: Option<i32>,
    #[serde(default)]
    output_tail: String,
    #[serde(default)]
    raw: String,
    #[serde(default)]
    workspace: String,
    #[serde(default)]
    stale: bool,
    #[serde(default)]
    check_id: Option<String>,
    #[serde(default)]
    check_status: Option<String>,
    #[serde(default)]
    check_scope: Option<String>,
    #[serde(default)]
    proof_eligible: Option<bool>,
    #[serde(default)]
    zero_tests: Option<bool>,
    #[serde(default)]
    process_spawned: Option<bool>,
    #[serde(default)]
    cleanup_incomplete: Option<bool>,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    workdir: Option<String>,
    #[serde(default)]
    check_seq: Option<u64>,
    #[serde(default)]
    signal: Option<String>,
}

async fn witness_post_execute(app: ProxyApp, Json(req): Json<PostExecBody>) -> impl IntoResponse {
    let raw_stop = req.raw.eq_ignore_ascii_case("stop");
    let is_check = check::is_check_tool(&req.tool) || req.check_id.is_some();
    let update = {
        let mut state = lock(&app.inner.state);
        if !req.workspace.is_empty() {
            state.workflow.workspace = req.workspace.clone();
        }
        let note = workflow::PostNote {
            tool: &req.tool,
            command: &req.command,
            mutated: req.mutated,
            exit_code: req.exit_code,
            output_tail: &req.output_tail,
            raw_stop,
        };
        if is_check {
            let meta = workflow::CheckMeta {
                check_id: req.check_id.as_deref(),
                check_status: req.check_status.as_deref(),
                check_scope: req.check_scope.as_deref(),
                proof_eligible: req.proof_eligible,
                zero_tests: req.zero_tests,
                process_spawned: req.process_spawned,
                cleanup_incomplete: req.cleanup_incomplete,
                program: req.program.as_deref(),
                args: req.args.as_deref(),
                workdir: req.workdir.as_deref().unwrap_or(""),
                check_seq: req.check_seq,
                signal: req.signal.as_deref(),
            };
            workflow::note_check_post(
                &mut state.workflow,
                &app.inner.settings,
                note,
                meta,
                req.mutation,
                req.call_id.as_deref(),
                req.stale,
            )
        } else {
            workflow::note_post_with_outcome(
                &mut state.workflow,
                &app.inner.settings,
                note,
                req.mutation,
                req.call_id.as_deref(),
                req.stale,
            )
        }
    };
    if let Some(steer) = &update.steer {
        if update.advisory {
            log_hook(
                &app,
                "workflow",
                "course",
                "advise",
                "none",
                "advisory",
                "local",
                steer,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields::default(),
            );
        } else {
            log_hook(
                &app,
                "workflow",
                "course",
                "stop",
                "drift",
                "enforce",
                "local",
                steer,
                "",
                &req.tool,
                0.0,
                1.0,
                0.0,
                VerdictFields::default(),
            );
        }
    }
    Json(json!({
        "steer": update.steer,
        "stage": update.stage.as_str(),
        "consecutive_stop_signals": lock(&app.inner.state).workflow.consecutive_stop_signals,
    }))
}

#[derive(Deserialize)]
struct ControlBody {
    #[serde(default)]
    command: String,
}

async fn witness_control(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<ControlBody>,
) -> axum::response::Response {
    let explicit = req.command == "reset" && orchestrator(&app, &headers);
    if !explicit {
        if let Some(expected) = &app.inner.settings.control_token {
            if !control_authorized(&headers, expected) {
                return (
                    StatusCode::FORBIDDEN,
                    "missing or invalid x-witness-control-token",
                )
                    .into_response();
            }
        }
    }
    let goals = if req.command == "reset" {
        Some(app.inner.goals.lock().await)
    } else {
        None
    };
    let (applied, stage, triage, bypass, dirty) = {
        let mut state = lock(&app.inner.state);
        let applied = workflow::control(&mut state.workflow, &req.command);
        if applied == "reset" {
            state.reset_session();
            // Clear under the same state mutex the request path uses to take
            // them, so a pre-reset verdict cannot be consumed afterwards.
            *lock(&app.inner.pending_note) = None;
            *lock(&app.inner.pending_enforce) = None;
            *lock(&app.inner.last_verdict) = None;
            *lock(&app.inner.advisory) = AdvisoryGate::default();
            if let Some(mut goals) = goals {
                goals.clear(explicit);
            }
            if explicit && !app.inner.session_id.is_empty() {
                let scope = (app.inner.session_id.clone(), app.inner.agent_id.clone());
                lock(&sessions.run_contracts).retain(|_, entry| {
                    !matches!(&entry.bind_state, RunBindState::Bound(owner) if owner == &scope)
                });
            }
        }
        (
            applied,
            state.workflow.stage.as_str(),
            state.workflow.triage.clone(),
            state.workflow.bypass,
            state.workflow.dirty_since_last_verification,
        )
    };
    Json(json!({
        "command": applied,
        "stage": stage,
        "triage": triage,
        "bypass": bypass,
        "per_turn_judge": app.inner.settings.per_turn_judge,
        "dirty": dirty,
        "dirty_since_last_verification": dirty,
    }))
    .into_response()
}

/// Drop one disposed session when it cannot still be holding a plan or a
/// pending verification. A dirty scope, a non-idle stage, or a pending note
/// stays until `/witness reset` or process exit. The legacy app is never removed.
/// Evicting an in-progress scope would let the next request with the same
/// session id start over and forget an approved plan.
async fn witness_release(
    State(sessions): State<Sessions>,
    app: ProxyApp,
) -> axum::response::Response {
    if app.inner.session_id.is_empty() {
        return Json(json!({"released": false, "reason": "legacy"})).into_response();
    }
    let key = (app.inner.session_id.clone(), app.inner.agent_id.clone());
    let refusal = {
        let state = lock(&app.inner.state);
        let pending =
            lock(&app.inner.pending_note).is_some() || lock(&app.inner.pending_enforce).is_some();
        if state.workflow.dirty_since_last_verification {
            "dirty"
        } else if state.workflow.stage != workflow::Stage::Idle {
            "active"
        } else if pending {
            "pending"
        } else {
            ""
        }
    };
    if !refusal.is_empty() {
        return Json(json!({"released": false, "reason": refusal})).into_response();
    }
    {
        let mut scoped = lock(&sessions.scoped);
        if !app.inner.goals.try_lock().is_ok_and(|g| !g.has_pins())
            || Arc::strong_count(&app.inner) > 2
        {
            return Json(json!({"released":false,"reason":"active"})).into_response();
        }
        if scoped
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(&current.inner, &app.inner))
        {
            scoped.remove(&key);
        }
    }
    Json(json!({"released": true, "reason": "idle"})).into_response()
}

/// Bridge-local deny audit trail (design A5). The bridge posts the rule it
/// denied under and an argument FINGERPRINT — never the argument itself;
/// `deny_unknown_fields` means argument content is neither accepted nor
/// persisted. The proxy appends one verdicts line; identical
/// (scope, rule, fingerprint) posts inside a 60-second window are dropped
/// by a small bounded map. The response is 204 regardless of logging
/// success, so a logging failure never affects the bridge. Only failed
/// validation answers 400.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyLogBody {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    rule: String,
    /// Hex sha-256 of the raw argument, computed bridge-side.
    #[serde(default)]
    fingerprint: String,
    /// Byte length of the raw argument.
    #[serde(default)]
    argument_bytes: u64,
}

/// The rule ids the deny-log accepts, covering both the design-E Rust ids
/// and the bridge's own rule names.
const DENY_LOG_RULES: [&str; 14] = [
    "fetch-to-shell",
    "fetch-pipe",
    "secret-path",
    "fs-secret",
    "env-print",
    "secret-env",
    "forced-removal",
    "rm",
    "history-rewrite",
    "force-push",
    "blocked-command",
    "staged-lock",
    "scope-match",
    "witness-assess",
];

fn bounded_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn validate_deny_log(req: &DenyLogBody) -> Result<(), &'static str> {
    if !bounded_id(&req.session_id) {
        return Err("invalid session id");
    }
    if !req.agent_id.is_empty() && !bounded_id(&req.agent_id) {
        return Err("invalid agent id");
    }
    if !bounded_id(&req.tool) {
        return Err("invalid tool name");
    }
    if !DENY_LOG_RULES.contains(&req.rule.as_str()) {
        return Err("unknown deny rule name");
    }
    let fingerprint = req.fingerprint.to_ascii_lowercase();
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("fingerprint must be 64 hex characters (sha-256)");
    }
    if req.argument_bytes > crate::MAX_BODY as u64 {
        return Err("argument_bytes exceeds the request bound");
    }
    Ok(())
}

async fn witness_deny_log(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<DenyLogBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return (
                StatusCode::FORBIDDEN,
                "missing or invalid x-witness-control-token",
            )
                .into_response();
        }
    }
    if let Err(reason) = validate_deny_log(&req) {
        return (StatusCode::BAD_REQUEST, reason).into_response();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0);
    let fingerprint = req.fingerprint.to_ascii_lowercase();
    let key: DenyLogKey = (
        req.session_id.clone(),
        req.agent_id.clone(),
        req.rule.clone(),
        fingerprint.clone(),
    );
    let fresh = {
        let mut seen = lock(&app.inner.deny_log_seen);
        if seen.len() >= 256 {
            // Bounded: drop expired entries first, then start over if the
            // window is still saturated.
            seen.retain(|_, seen_at| now.saturating_sub(*seen_at) < 60_000);
            if seen.len() >= 256 {
                seen.clear();
            }
        }
        let fresh = seen
            .get(&key)
            .is_none_or(|seen_at| now.saturating_sub(*seen_at) >= 60_000);
        if fresh {
            seen.insert(key, now);
        }
        fresh
    };
    if fresh {
        let detail = format!(
            "bridge local deny: rule {} on tool {} (argument fingerprint {fingerprint}, {} bytes)",
            req.rule, req.tool, req.argument_bytes
        );
        log_hook(
            &app,
            "bridge",
            "local-deny",
            "deny",
            "safety",
            "deny",
            "local",
            &detail,
            "",
            &req.tool,
            0.0,
            0.0,
            0.0,
            VerdictFields {
                policy: Some(&req.rule),
                authorization_source: Some("local"),
                fallback: None,
                diagnostic_id: None,
                ..VerdictFields::default()
            },
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `/witness/approval-assess` (design C3): the bridge's sanitized escalation
/// payload. Deterministic first: a write whose every resolved target falls
/// under a configured scope root matches without the judge. Everything
/// else (partially in scope, or a delete/exec class) goes to the judge as
/// one typed boolean question on the existing Decisions transport under
/// the existing single deadline. Responds `{"match": true|false}` or 503.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalAssessBody {
    #[serde(default)]
    tool: String,
    #[serde(default)]
    operation_class: String,
    #[serde(default)]
    targets: Vec<String>,
    #[serde(default)]
    scope_roots: Vec<String>,
}

fn validate_approval_assess(req: &ApprovalAssessBody) -> Result<(), &'static str> {
    if !bounded_id(&req.tool) {
        return Err("invalid tool name");
    }
    if !matches!(req.operation_class.as_str(), "write" | "delete" | "exec") {
        return Err("operation_class must be write, delete, or exec");
    }
    if req.targets.is_empty() || req.targets.len() > 16 {
        return Err("resolved target paths must list 1 to 16 entries");
    }
    if req
        .targets
        .iter()
        .any(|path| path.is_empty() || path.len() > 4096)
    {
        return Err("resolved target paths must be non-empty and bounded");
    }
    if req.scope_roots.len() > 8 {
        return Err("scope roots accept at most 8 entries");
    }
    if req
        .scope_roots
        .iter()
        .any(|root| root.is_empty() || root.len() > 4096)
    {
        return Err("scope roots must be non-empty and bounded");
    }
    Ok(())
}

async fn witness_approval_assess(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<ApprovalAssessBody>,
) -> axum::response::Response {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(&headers, expected) {
            return (
                StatusCode::FORBIDDEN,
                "missing or invalid x-witness-control-token",
            )
                .into_response();
        }
    }
    if app.inner.settings.approval_assist != ApprovalAssist::Assist {
        return (StatusCode::FORBIDDEN, "approval assist is disabled").into_response();
    }
    if let Err(reason) = validate_approval_assess(&req) {
        return (StatusCode::BAD_REQUEST, reason).into_response();
    }
    let scope_match = req.operation_class == "write"
        && req.targets.iter().all(|target| {
            app.inner
                .settings
                .approval_assist_scopes
                .iter()
                .any(|scope| policy::path_is_under(target, &scope.root))
        });
    if scope_match {
        let detail = format!(
            "scope match: every write target of {} is under a configured approval-assist root",
            req.tool
        );
        log_hook(
            &app,
            "approval-assist",
            "approval-assess",
            "match",
            "safety",
            "allow",
            "approval-assist",
            &detail,
            "",
            &req.tool,
            0.0,
            0.0,
            0.0,
            VerdictFields {
                policy: Some("scope-match"),
                authorization_source: Some("approval-assist"),
                fallback: None,
                diagnostic_id: None,
                ..VerdictFields::default()
            },
        );
        return Json(json!({"match": true})).into_response();
    }
    let pinned_goal = lock(&app.inner.state).workflow.pinned_prompt.clone();
    let assessed = judge::ask_approval_assess(
        &app.inner.egress,
        &app.inner.settings,
        &judge::ApprovalAssess {
            tool: &req.tool,
            operation_class: &req.operation_class,
            targets: &req.targets,
            scope_roots: &req.scope_roots,
            pinned_goal: &pinned_goal,
        },
    )
    .await;
    match assessed {
        Ok((matched, provider_reason)) => {
            let (raw_action, action) = if matched {
                ("match", "allow")
            } else {
                ("no-match", "deny")
            };
            // The provider reason is logged only when the provider sent
            // one; never invented.
            let detail = provider_reason.as_deref().unwrap_or(if matched {
                "jev matched the approval request; the bridge may register the resolved roots"
            } else {
                "jev declined the approval request; the bridge falls back to the next approval path"
            });
            log_hook(
                &app,
                "approval-assist",
                "approval-assess",
                raw_action,
                "safety",
                action,
                "jev",
                detail,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields {
                    policy: Some("witness-assess"),
                    authorization_source: Some("jev"),
                    ..VerdictFields::default()
                },
            );
            Json(json!({"match": matched})).into_response()
        }
        Err(err) => {
            let detail = format!("approval-assess unavailable ({err})");
            log_hook(
                &app,
                "approval-assist",
                "approval-assess",
                "unavailable",
                "safety",
                "deny",
                "jev",
                &detail,
                "",
                &req.tool,
                0.0,
                0.0,
                0.0,
                VerdictFields {
                    policy: Some("witness-assess"),
                    authorization_source: Some("jev"),
                    fallback: Some("next-on-unavailable"),
                    diagnostic_id: None,
                    ..VerdictFields::default()
                },
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "approval-assess judge unavailable",
            )
                .into_response()
        }
    }
}

/// Constant-time-ish comparison for the local control token. The proxy is
/// loopback-only, but keeping the comparison length-blind avoids leaking the
/// token prefix through timing.
fn control_authorized(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-witness-control-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value
                        .strip_prefix("Bearer ")
                        .or_else(|| value.strip_prefix("bearer "))
                })
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    provided.is_some_and(|provided| token_eq(provided.as_bytes(), expected.as_bytes()))
}

fn token_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

/// Optional structured verdict fields (design E), serialized only when
/// present so existing readers keep working and no null-filling appears.
fn check_scoped_control(
    app: &ProxyApp,
    headers: &HeaderMap,
) -> Result<(), Box<axum::response::Response>> {
    if let Some(expected) = &app.inner.settings.control_token {
        if !control_authorized(headers, expected) {
            return Err(Box::new(
                (
                    StatusCode::FORBIDDEN,
                    "missing or invalid x-witness-control-token",
                )
                    .into_response(),
            ));
        }
    }
    if app.inner.session_id.is_empty() || app.inner.agent_id.is_empty() {
        return Err(Box::new(
            (
                StatusCode::BAD_REQUEST,
                "contracts and goals require a scoped agent",
            )
                .into_response(),
        ));
    }
    Ok(())
}

fn orchestrator(app: &ProxyApp, headers: &HeaderMap) -> bool {
    let settings = &app.inner.settings;
    settings.orchestrator_token.as_deref().is_some_and(|token| {
        !token.is_empty()
            && Some(token) != settings.control_token.as_deref()
            && headers.get_all("x-witness-control-token").iter().count() <= 1
            && control_authorized(headers, token)
    })
}

async fn witness_events(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if app.inner.settings.control_token.is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(resp) = check_scoped_control(&app, &headers) {
        return *resp;
    }
    if app.inner.settings.acceptance_mode == AcceptanceMode::Off {
        return Json(json!({ "status": "disabled", "acceptance_mode": "off" })).into_response();
    }
    let Ok(event) = serde_json::from_slice::<crate::ledger::Event>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    {
        let scope = (app.inner.session_id.as_str(), app.inner.agent_id.as_str());
        let map = lock(&sessions.run_contracts);
        let blocked = map.values().any(|entry| {
            entry.task_id == event.task_id
                && !matches!(&entry.bind_state, RunBindState::Bound((s, a)) if (s.as_str(), a.as_str()) == scope)
        });
        if blocked {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "run_contract_not_bound" })),
            )
                .into_response();
        }
    }
    let result = tokio::task::spawn_blocking(move || {
        app.inner
            .goals
            .blocking_lock()
            .ingest(&app.inner.session_id, event, body.len())
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err((code, msg))) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            msg,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct Evaluation {
    task_id: String,
    evaluation_source: String,
    #[serde(default)]
    goal: String,
    #[serde(default)]
    requirements: Vec<String>,
    #[serde(default)]
    requirement_specs: Vec<Value>,
}
async fn witness_evaluate(
    app: ProxyApp,
    headers: HeaderMap,
    Json(req): Json<Evaluation>,
) -> axum::response::Response {
    if app.inner.settings.control_token.is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(resp) = check_scoped_control(&app, &headers) {
        return *resp;
    }
    if app.inner.settings.acceptance_mode == AcceptanceMode::Off {
        return Json(json!({ "status": "disabled", "acceptance_mode": "off" })).into_response();
    }
    if req.task_id.trim().is_empty()
        || req.task_id.trim() != req.task_id
        || req.task_id.len() > 128
        || !matches!(
            req.evaluation_source.as_str(),
            "local_precheck" | "turn_stop" | "fallback"
        )
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let requirements = if req.requirements.is_empty() {
        vec![clip_bytes(&req.goal, 1500)]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect()
    } else {
        req.requirements
    };
    let Ok(input) = crate::diagnostics::Input::parse(
        json!({"kind":"triage","metadata":{"task_id":req.task_id},
        "goal":if req.goal.is_empty(){"Task"}else{&req.goal},"requirements":requirements,"requirement_specs":req.requirement_specs,"experimental_review":true}),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let inner = app.inner.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut goals = inner.goals.blocking_lock();
        let mut ctx = crate::goals::ShadowContext::capture(
            &mut goals,
            &inner.session_id,
            &inner.agent_id,
            &input,
        );
        ctx.source = req.evaluation_source;
        goals.record_shadow_acceptance(&inner.session_id, ctx, &Value::Null)
    })
    .await;
    match result {
        Ok(Ok(log)) => {
            log_hook(
                &app,
                "diagnostic",
                "acceptance",
                "shadow",
                "diagnostic",
                "shadow",
                "local",
                "",
                "",
                "",
                0.,
                0.,
                0.,
                VerdictFields {
                    shadow_acceptance: Some(&log),
                    ..Default::default()
                },
            );
            Json(log).into_response()
        }
        Ok(Err((code, msg))) => {
            let scrubbed = clip_bytes(&crate::diagnostics::scrub(&msg), 256);
            log_hook(
                &app,
                "diagnostic",
                "acceptance",
                "error",
                "diagnostic",
                "shadow",
                "local",
                "",
                "",
                "",
                0.,
                0.,
                0.,
                VerdictFields {
                    shadow_acceptance_error: Some(&scrubbed),
                    ..Default::default()
                },
            );
            (
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                scrubbed,
            )
                .into_response()
        }
        Err(_) => {
            log_hook(
                &app,
                "diagnostic",
                "acceptance",
                "error",
                "diagnostic",
                "shadow",
                "local",
                "",
                "",
                "",
                0.,
                0.,
                0.,
                VerdictFields {
                    shadow_acceptance_error: Some("shadow_panic"),
                    ..Default::default()
                },
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn witness_contracts(
    app: ProxyApp,
    headers: HeaderMap,
    body: Result<Json<crate::goals::ContractRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    if !orchestrator(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if app.inner.session_id.is_empty() || app.inner.agent_id.is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let req = match body {
        Ok(Json(req)) => req,
        Err(axum::extract::rejection::JsonRejection::JsonDataError(_)) => {
            return (StatusCode::BAD_REQUEST, "invalid contract fields").into_response()
        }
        Err(err) => return err.into_response(),
    };
    let Ok(result) = tokio::task::spawn_blocking(move || {
        app.inner
            .goals
            .blocking_lock()
            .upsert_explicit_contract(&app.inner.session_id, req)
    })
    .await
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match result {
        Ok(resp) => Json(resp).into_response(),
        Err((code, msg)) => (
            StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
            msg,
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBindRequest {
    run_id: String,
}

/// Orchestrator-only registration of a run-scoped pending explicit contract
/// before any worker session exists. Captures the workspace baseline immediately.
async fn witness_run_contract(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
    body: Result<Json<crate::goals::RunContractRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    if !orchestrator(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if app.inner.settings.acceptance_mode != AcceptanceMode::EnforceExplicit {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "run_contract_requires_enforce_explicit" })),
        )
            .into_response();
    }
    let req = match body {
        Ok(Json(req)) => req,
        Err(axum::extract::rejection::JsonRejection::JsonDataError(_)) => {
            return (StatusCode::BAD_REQUEST, "invalid run contract fields").into_response()
        }
        Err(err) => return err.into_response(),
    };
    let (task_id, contract_req, payload_hash) =
        match crate::goals::validate_run_contract_request(&req) {
            Ok(v) => v,
            Err((code, msg)) => {
                return (
                    StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                    Json(json!({ "error": msg })),
                )
                    .into_response();
            }
        };
    let run_id = req.run_id.clone();
    let contract_id = contract_req
        .contract_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(crate::diagnostics::scrub)
        .unwrap_or_else(|| format!("contract-{task_id}"));

    {
        let map = lock(&sessions.run_contracts);
        if let Some(existing) = map.get(&run_id) {
            if existing.payload_hash == payload_hash {
                return Json(json!({
                    "run_id": existing.run_id,
                    "task_id": existing.task_id,
                    "contract_id": existing.contract_id,
                    "contract_revision": 1,
                    "bound": matches!(existing.bind_state, RunBindState::Bound(_)),
                }))
                .into_response();
            }
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "run_contract_conflict" })),
            )
                .into_response();
        }
        if map.len() >= MAX_RUN_CONTRACTS {
            return (
                StatusCode::INSUFFICIENT_STORAGE,
                Json(json!({ "error": "run_contract_capacity_exhausted" })),
            )
                .into_response();
        }
    }

    let root = app.inner.settings.workspace_root.clone();
    let blocked = app.inner.settings.host_policy.blocked_paths.clone();
    let baseline_res = tokio::task::spawn_blocking(move || {
        let manifest = crate::workspace_observer::WorkspaceManifest::capture(&root, 0, &blocked);
        let permit = crate::ledger::reserve_manifest_memory(&manifest)?;
        Ok::<_, (u16, String)>(PendingBaseline {
            manifest,
            _permit: permit,
        })
    })
    .await;
    let baseline = match baseline_res {
        Ok(Ok(b)) => b,
        Ok(Err((code, msg))) => {
            return (
                StatusCode::from_u16(code).unwrap_or(StatusCode::INSUFFICIENT_STORAGE),
                Json(json!({ "error": msg })),
            )
                .into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };

    let mut map = lock(&sessions.run_contracts);
    if let Some(existing) = map.get(&run_id) {
        if existing.payload_hash == payload_hash {
            return Json(json!({
                "run_id": existing.run_id,
                "task_id": existing.task_id,
                "contract_id": existing.contract_id,
                "contract_revision": 1,
                "bound": matches!(existing.bind_state, RunBindState::Bound(_)),
            }))
            .into_response();
        }
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "run_contract_conflict" })),
        )
            .into_response();
    }
    if map.len() >= MAX_RUN_CONTRACTS {
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            Json(json!({ "error": "run_contract_capacity_exhausted" })),
        )
            .into_response();
    }
    map.insert(
        run_id.clone(),
        PendingRunContract {
            run_id: run_id.clone(),
            task_id: task_id.clone(),
            contract_id: contract_id.clone(),
            contract_req,
            baseline: Some(baseline),
            payload_hash,
            bind_state: RunBindState::Pending,
        },
    );
    Json(json!({
        "run_id": run_id,
        "task_id": task_id,
        "contract_id": contract_id,
        "contract_revision": 1,
        "bound": false,
    }))
    .into_response()
}

/// Worker-scoped one-shot bind of a pre-registered pending run contract.
/// Idempotent for the bound `(session_id, agent_id)`; rejects scope theft with 409.
async fn witness_run_bind(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
    body: Result<Json<RunBindRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    if app.inner.settings.control_token.is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Err(resp) = check_scoped_control(&app, &headers) {
        return *resp;
    }
    if app.inner.settings.acceptance_mode != AcceptanceMode::EnforceExplicit {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "run_bind_requires_enforce_explicit" })),
        )
            .into_response();
    }
    let req = match body {
        Ok(Json(req)) => req,
        Err(axum::extract::rejection::JsonRejection::JsonDataError(_)) => {
            return (StatusCode::BAD_REQUEST, "invalid run bind fields").into_response()
        }
        Err(err) => return err.into_response(),
    };
    if crate::config::validate_run_id(&req.run_id).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid run_id" })),
        )
            .into_response();
    }
    let scope = (app.inner.session_id.clone(), app.inner.agent_id.clone());
    enum BindClaim {
        AlreadyBound {
            run_id: String,
            task_id: String,
            contract_id: String,
        },
        Claimed {
            run_id: String,
            contract_id: String,
            payload: Box<(crate::goals::ContractRequest, PendingBaseline)>,
        },
    }
    let claim = {
        let mut map = lock(&sessions.run_contracts);
        let Some(entry) = map.get_mut(&req.run_id) else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "no_explicit_contract" })),
            )
                .into_response();
        };
        match &entry.bind_state {
            RunBindState::Bound(owner) if owner == &scope => BindClaim::AlreadyBound {
                run_id: entry.run_id.clone(),
                task_id: entry.task_id.clone(),
                contract_id: entry.contract_id.clone(),
            },
            RunBindState::Binding(owner) if owner == &scope => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "bind_in_progress" })),
                )
                    .into_response();
            }
            RunBindState::Bound(_) | RunBindState::Binding(_) => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "run_id_already_bound" })),
                )
                    .into_response();
            }
            RunBindState::Pending => {
                let Some(baseline) = entry.baseline.take() else {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": "missing_pending_baseline" })),
                    )
                        .into_response();
                };
                entry.bind_state = RunBindState::Binding(scope.clone());
                BindClaim::Claimed {
                    run_id: entry.run_id.clone(),
                    contract_id: entry.contract_id.clone(),
                    payload: Box::new((entry.contract_req.clone(), baseline)),
                }
            }
        }
    };
    let (run_id_for_task, contract_id, contract_req, baseline) = match claim {
        BindClaim::AlreadyBound {
            run_id,
            task_id,
            contract_id,
        } => {
            let inner = app.inner.clone();
            let tid = task_id.clone();
            let rev = tokio::task::spawn_blocking(move || {
                inner
                    .goals
                    .blocking_lock()
                    .query_goals(&crate::goals::GoalsRequest {
                        task_id: Some(tid),
                        full: false,
                        since_revision: None,
                        since_hash: None,
                    })
                    .contract_revision
            })
            .await
            .unwrap_or(1);
            return Json(json!({
                "run_id": run_id,
                "task_id": task_id,
                "contract_id": contract_id,
                "contract_revision": rev.max(1),
                "bound": true,
            }))
            .into_response();
        }
        BindClaim::Claimed {
            run_id,
            contract_id,
            payload,
        } => {
            let (contract_req, baseline) = *payload;
            (run_id, contract_id, contract_req, baseline)
        }
    };
    let inner = app.inner.clone();
    let run_id_clone = run_id_for_task.clone();
    let result = tokio::task::spawn_blocking(move || {
        let PendingBaseline { manifest, _permit } = baseline;
        let res = {
            // Release the pending baseline permit before Ledger::from_baseline reserves its own.
            let m = manifest;
            drop(_permit);
            let mut goals = inner.goals.blocking_lock();
            let bind_res = goals.bind_run_contract(
                &inner.session_id,
                &run_id_clone,
                contract_req.clone(),
                m.clone(),
            );
            (bind_res, m)
        };
        res
    })
    .await;
    match result {
        Ok((Ok(goals_resp), _)) => {
            let mut map = lock(&sessions.run_contracts);
            if let Some(entry) = map.get_mut(&run_id_for_task) {
                if matches!(&entry.bind_state, RunBindState::Binding(owner) if owner == &scope) {
                    entry.bind_state = RunBindState::Bound(scope);
                }
            }
            Json(json!({
                "run_id": run_id_for_task,
                "task_id": goals_resp.task_id,
                "contract_id": contract_id,
                "contract_revision": goals_resp.contract_revision,
                "bound": true,
            }))
            .into_response()
        }
        Ok((Err((code, msg)), manifest)) => {
            let restored = tokio::task::spawn_blocking(move || {
                crate::ledger::reserve_manifest_memory(&manifest)
                    .ok()
                    .map(|_permit| PendingBaseline { manifest, _permit })
            })
            .await
            .ok()
            .flatten();
            let mut map = lock(&sessions.run_contracts);
            if let Some(entry) = map.get_mut(&run_id_for_task) {
                if matches!(&entry.bind_state, RunBindState::Binding(owner) if owner == &scope) {
                    if let Some(b) = restored {
                        entry.baseline = Some(b);
                        entry.bind_state = RunBindState::Pending;
                    } else {
                        map.remove(&run_id_for_task);
                    }
                }
            }
            (
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                Json(json!({ "error": msg })),
            )
                .into_response()
        }
        Err(_) => {
            let mut map = lock(&sessions.run_contracts);
            if let Some(entry) = map.get_mut(&run_id_for_task) {
                if matches!(&entry.bind_state, RunBindState::Binding(owner) if owner == &scope) {
                    map.remove(&run_id_for_task);
                }
            }
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Read-only goal snapshot / delta endpoint (0 upstream LLM calls).
async fn witness_goals_get(
    app: ProxyApp,
    headers: HeaderMap,
    Query(req): Query<crate::goals::GoalsRequest>,
) -> axum::response::Response {
    if let Err(resp) = check_scoped_control(&app, &headers) {
        return *resp;
    }
    if app.inner.settings.acceptance_mode == AcceptanceMode::Off {
        return Json(json!({ "status": "disabled", "acceptance_mode": "off" })).into_response();
    }
    let resp = app.inner.goals.lock().await.query_goals(&req);
    Json(resp).into_response()
}

/// Read-only goal snapshot / delta endpoint accepting optional JSON body (0 upstream LLM calls).
async fn witness_goals_post(
    app: ProxyApp,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if let Err(resp) = check_scoped_control(&app, &headers) {
        return *resp;
    }
    if app.inner.settings.acceptance_mode == AcceptanceMode::Off {
        return Json(json!({ "status": "disabled", "acceptance_mode": "off" })).into_response();
    }
    let req: crate::goals::GoalsRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        crate::goals::GoalsRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "invalid goals request JSON").into_response()
            }
        }
    };
    let resp = app.inner.goals.lock().await.query_goals(&req);
    Json(resp).into_response()
}

/// Unified server-side acceptance endpoint.
/// Enforces `witness-core` + targeted batched `SemanticReview` ONLY when
/// `acceptance_mode = "enforce_explicit"` AND an explicit contract exists.
async fn witness_accept(
    app: ProxyApp,
    headers: HeaderMap,
    body: Result<Json<crate::goals::AcceptRequest>, axum::extract::rejection::JsonRejection>,
) -> axum::response::Response {
    let Some(expected) = &app.inner.settings.control_token else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let is_orch = orchestrator(&app, &headers);
    if !is_orch && !control_authorized(&headers, expected) {
        return (
            StatusCode::FORBIDDEN,
            "missing or invalid x-witness-control-token",
        )
            .into_response();
    }
    if app.inner.session_id.is_empty() || app.inner.agent_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "accept requires a scoped session and agent",
        )
            .into_response();
    }
    let req = match body {
        Ok(Json(req)) => req,
        Err(axum::extract::rejection::JsonRejection::JsonDataError(_)) => {
            return (StatusCode::BAD_REQUEST, "invalid accept request fields").into_response();
        }
        Err(err) => return err.into_response(),
    };
    let task_id = req.task_id.clone();
    let acceptance_mode = app.inner.settings.acceptance_mode;
    let judge_model = app.inner.settings.model.clone();

    let inner = app.inner.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let mut goals = inner.goals.blocking_lock();
        goals.prepare_accept(
            &inner.session_id,
            &inner.agent_id,
            acceptance_mode,
            &judge_model,
            req,
            &inner.receipt_seq,
        )
    })
    .await;

    let prepare = match prepared {
        Ok(Ok(p)) => p,
        Ok(Err((code, msg))) => {
            let scrubbed = clip_bytes(&crate::diagnostics::scrub(&msg), 256);
            return (
                StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST),
                Json(json!({
                    "enforced": acceptance_mode == AcceptanceMode::EnforceExplicit,
                    "status": "blocked",
                    "error": scrubbed,
                    "continuation_allowed": false,
                })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "enforced": acceptance_mode == AcceptanceMode::EnforceExplicit,
                    "status": "blocked",
                    "error": "accept_panic",
                    "continuation_allowed": false,
                })),
            )
                .into_response();
        }
    };

    let resp = match prepare {
        crate::goals::AcceptPrepare::Bypass(resp) => resp,
        crate::goals::AcceptPrepare::Final(resp, _receipt) => resp,
        crate::goals::AcceptPrepare::NeedSemanticReview(job) => {
            // Issue at most ONE batched judge call with NO locks held.
            let judge_result = workflow::post_decision(
                &app.inner.egress,
                &app.inner.settings,
                job.payload.clone(),
            )
            .await;
            let inner = app.inner.clone();
            let committed = tokio::task::spawn_blocking(move || {
                let mut goals = inner.goals.blocking_lock();
                goals.commit_semantic_review(job, acceptance_mode, judge_result, &inner.receipt_seq)
            })
            .await;
            match committed {
                Ok(Ok((resp, _receipt))) => resp,
                Ok(Err((code, msg))) => {
                    let scrubbed = clip_bytes(&crate::diagnostics::scrub(&msg), 256);
                    log_hook(
                        &app,
                        "accept",
                        "acceptance",
                        "conflict",
                        "acceptance",
                        "conflict",
                        "local",
                        &scrubbed,
                        "",
                        "",
                        0.0,
                        0.0,
                        0.0,
                        VerdictFields::default(),
                    );
                    return (
                        StatusCode::from_u16(code).unwrap_or(StatusCode::CONFLICT),
                        Json(json!({
                            "enforced": true,
                            "status": "conflict",
                            "error": scrubbed,
                            "continuation_allowed": false,
                        })),
                    )
                        .into_response();
                }
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({
                            "enforced": true,
                            "status": "blocked",
                            "error": "accept_commit_panic",
                            "continuation_allowed": false,
                        })),
                    )
                        .into_response();
                }
            }
        }
    };

    let accept_log = crate::goals::AcceptanceLog::from_response_and_task(&task_id, &resp);
    let action = if resp.enforced {
        accept_log.status.as_str()
    } else {
        "bypass"
    };
    log_hook(
        &app,
        "accept",
        "acceptance",
        action,
        "acceptance",
        action,
        if resp.semantic_calls > 0 {
            "judge"
        } else {
            "local"
        },
        "",
        "",
        "",
        0.0,
        0.0,
        0.0,
        VerdictFields {
            acceptance: Some(&accept_log),
            ..VerdictFields::default()
        },
    );
    Json(resp).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptQuery {
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
}

/// Orchestrator-only terminal receipt endpoint (worker token -> 403).
async fn witness_receipt_get(
    State(sessions): State<Sessions>,
    app: ProxyApp,
    headers: HeaderMap,
    Query(query): Query<ReceiptQuery>,
) -> axum::response::Response {
    if !orchestrator(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let task_id = match query.task_id.as_deref() {
        Some(raw) => {
            if !crate::goals::valid_clean_id(raw) {
                return (StatusCode::BAD_REQUEST, "invalid task_id").into_response();
            }
            Some(raw.to_string())
        }
        None => None,
    };
    let run_id = match query.run_id.as_deref() {
        Some(raw) => {
            if crate::config::validate_run_id(raw).is_err() {
                return (StatusCode::BAD_REQUEST, "invalid run_id").into_response();
            }
            Some(raw.to_string())
        }
        None => None,
    };

    let found = if let Some(rid) = run_id {
        let pending_meta = lock(&sessions.run_contracts)
            .get(&rid)
            .map(|e| (e.task_id.clone(), e.bind_state.clone()));
        if let Some((entry_task_id, bind_state)) = pending_meta {
            if task_id.as_deref().is_some_and(|tid| tid != entry_task_id) {
                crate::goals::ReceiptLookup::Missing
            } else if let RunBindState::Bound((s, a)) = bind_state {
                if !app.inner.session_id.is_empty()
                    && (app.inner.session_id != s || app.inner.agent_id != a)
                {
                    crate::goals::ReceiptLookup::Missing
                } else {
                    let target = lock(&sessions.scoped).get(&(s, a)).cloned();
                    match target {
                        Some(candidate) => {
                            let tid = task_id.clone();
                            match tokio::task::spawn_blocking(move || {
                                candidate
                                    .inner
                                    .goals
                                    .blocking_lock()
                                    .get_receipt_for_run(&rid, tid.as_deref())
                            })
                            .await
                            {
                                Ok(res) => res,
                                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                            }
                        }
                        None => crate::goals::ReceiptLookup::Missing,
                    }
                }
            } else {
                crate::goals::ReceiptLookup::NotFinalized
            }
        } else if !app.inner.session_id.is_empty() {
            let inner = app.inner.clone();
            match tokio::task::spawn_blocking(move || {
                inner
                    .goals
                    .blocking_lock()
                    .get_receipt_for_run(&rid, task_id.as_deref())
            })
            .await
            {
                Ok(res) => res,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        } else {
            let mut apps = vec![sessions.legacy.clone()];
            {
                let scoped = lock(&sessions.scoped);
                apps.extend(scoped.values().cloned());
            }
            let mut best = crate::goals::ReceiptLookup::Missing;
            let mut best_seq = 0u64;
            let mut saw_not_finalized = false;
            for candidate in apps {
                let tid = task_id.clone();
                let rid_c = rid.clone();
                let res = match tokio::task::spawn_blocking(move || {
                    candidate
                        .inner
                        .goals
                        .blocking_lock()
                        .get_receipt_for_run(&rid_c, tid.as_deref())
                })
                .await
                {
                    Ok(res) => res,
                    Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                };
                match &res {
                    crate::goals::ReceiptLookup::Found(s, _)
                    | crate::goals::ReceiptLookup::Stale(s) => {
                        if matches!(
                            best,
                            crate::goals::ReceiptLookup::Missing
                                | crate::goals::ReceiptLookup::NotFinalized
                        ) || *s > best_seq
                        {
                            best_seq = *s;
                            best = res;
                        }
                    }
                    crate::goals::ReceiptLookup::NotFinalized => saw_not_finalized = true,
                    crate::goals::ReceiptLookup::Missing => {}
                }
            }
            if matches!(best, crate::goals::ReceiptLookup::Missing) && saw_not_finalized {
                crate::goals::ReceiptLookup::NotFinalized
            } else {
                best
            }
        }
    } else if !app.inner.session_id.is_empty() {
        let inner = app.inner.clone();
        match tokio::task::spawn_blocking(move || {
            inner.goals.blocking_lock().get_receipt(task_id.as_deref())
        })
        .await
        {
            Ok(res) => res,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    } else {
        let mut apps = vec![sessions.legacy.clone()];
        {
            let scoped = lock(&sessions.scoped);
            apps.extend(scoped.values().cloned());
        }
        let mut best = crate::goals::ReceiptLookup::Missing;
        let mut best_seq = 0u64;
        let mut saw_not_finalized = false;
        for candidate in apps {
            let tid = task_id.clone();
            let res = match tokio::task::spawn_blocking(move || {
                candidate
                    .inner
                    .goals
                    .blocking_lock()
                    .get_receipt(tid.as_deref())
            })
            .await
            {
                Ok(res) => res,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            match &res {
                crate::goals::ReceiptLookup::Found(s, _)
                | crate::goals::ReceiptLookup::Stale(s) => {
                    if matches!(
                        best,
                        crate::goals::ReceiptLookup::Missing
                            | crate::goals::ReceiptLookup::NotFinalized
                    ) || *s > best_seq
                    {
                        best_seq = *s;
                        best = res;
                    }
                }
                crate::goals::ReceiptLookup::NotFinalized => saw_not_finalized = true,
                crate::goals::ReceiptLookup::Missing => {}
            }
        }
        if matches!(best, crate::goals::ReceiptLookup::Missing) && saw_not_finalized {
            crate::goals::ReceiptLookup::NotFinalized
        } else {
            best
        }
    };

    match found {
        crate::goals::ReceiptLookup::Found(_, receipt) => Json(receipt).into_response(),
        crate::goals::ReceiptLookup::Stale(_) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "receipt_stale" })),
        )
            .into_response(),
        crate::goals::ReceiptLookup::NotFinalized => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_finalized" })),
        )
            .into_response(),
        crate::goals::ReceiptLookup::Missing => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "no_explicit_contract" })),
        )
            .into_response(),
    }
}

#[derive(Default)]
struct VerdictFields<'a> {
    policy: Option<&'a str>,
    authorization_source: Option<&'a str>,
    fallback: Option<&'a str>,
    diagnostic_id: Option<&'a str>,
    shadow_acceptance: Option<&'a crate::goals::ShadowAcceptanceLog>,
    shadow_acceptance_error: Option<&'a str>,
    acceptance: Option<&'a crate::goals::AcceptanceLog>,
}

#[allow(clippy::too_many_arguments)]
fn log_hook(
    app: &ProxyApp,
    hook: &str,
    checkpoint: &str,
    raw_action: &str,
    dominant: &str,
    action: &str,
    source: &str,
    reason: &str,
    target: &str,
    tool: &str,
    loop_n: f64,
    drift_n: f64,
    premature_n: f64,
    fields: VerdictFields<'_>,
) {
    let signals = Vec::new();
    let tools = if tool.is_empty() {
        Vec::new()
    } else {
        vec![tool.to_string()]
    };
    let max = loop_n.max(drift_n).max(premature_n);
    app.inner.log_verdict(VerdictLog {
        checkpoint,
        raw_action,
        dominant_signal: dominant,
        action,
        max_noul: max,
        loop_noul: loop_n,
        drift_noul: drift_n,
        premature_noul: premature_n,
        source,
        signals: &signals,
        tools: &tools,
        detail: reason,
        hook,
        reason,
        target,
        tool,
        policy: fields.policy,
        authorization_source: fields.authorization_source,
        fallback: fields.fallback,
        diagnostic_id: fields.diagnostic_id,
        shadow_acceptance: fields.shadow_acceptance,
        shadow_acceptance_error: fields.shadow_acceptance_error,
        acceptance: fields.acceptance,
    });
}

fn clip_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn open_log(path: &std::path::Path) -> Option<std::fs::File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && std::fs::create_dir_all(parent).is_err() {
            eprintln!(
                "witness-proxy: could not create {}; verdicts will not be logged",
                parent.display()
            );
            return None;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = file.metadata() {
                    let mut perms = meta.permissions();
                    if perms.mode() & 0o777 != 0o600 {
                        perms.set_mode(0o600);
                        let _ = std::fs::set_permissions(path, perms);
                    }
                }
            }
            Some(file)
        }
        Err(err) => {
            eprintln!(
                "witness-proxy: could not open {} ({err}); verdicts will not be logged",
                path.display()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_checkpoint_match_is_a_substring() {
        assert!(worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4.1-flash"
        ));
        assert!(!worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4.1-flash:latest"
        ));
        assert!(!worker_model_pinned("deepseek-v4.1-flash", "latest"));
        assert!(!worker_model_pinned(
            "deepseek-v4.1-flash",
            "deepseek-v4-pro"
        ));
        assert!(worker_model_pinned("", "deepseek-v4-pro"));
    }

    #[test]
    fn proxy_revision_prefers_runtime_then_embedded_then_unknown() {
        assert_eq!(
            resolve_proxy_revision(Some(" live123\nextra "), Some("build456")),
            "live123"
        );
        assert_eq!(
            resolve_proxy_revision(Some("   "), Some("build456")),
            "build456"
        );
        assert_eq!(resolve_proxy_revision(None, Some("build456")), "build456");
        assert_eq!(resolve_proxy_revision(None, Some("")), "unknown");
        assert_eq!(resolve_proxy_revision(None, None), "unknown");
        assert_ne!(proxy_revision(), "");
    }
}
