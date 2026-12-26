//! Host-only execution history. The caller serializes transitions per scope.
use crate::{
    acceptance_replay::evidence_store_from_wire, sha256::digest,
    workspace_observer::WorkspaceManifest,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, SemaphorePermit};

use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use witness_core::{EvidenceStore, Freshness, LogReadRecord, WorkspaceSnapshot};

// Bound retained data across scopes as well as within a task.
static MEMORY: Semaphore = Semaphore::const_new(512 << 20);
const MAX_EVENTS: usize = 4096;
const MAX_EVENT_BYTES: usize = 4 << 20;

#[derive(Deserialize, Serialize)]
pub(crate) struct Event {
    pub task_id: String,
    pub event_id: String,
    pub workspace_root: Option<PathBuf>,
    #[serde(default)]
    pub history_lost: bool,
    #[serde(flatten)]
    kind: Kind,
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Kind {
    TaskStarted,
    CheckStarted {
        check_id: String,
        #[serde(default)]
        command: Value,
        #[serde(default)]
        may_write: bool,
    },
    CheckFinished {
        check_id: String,
        check: Value,
        status: Option<String>,
        #[serde(default)]
        output_tail: String,
    },
    LogRead {
        check_id: String,
        log_status: String,
        excerpt: String,
        #[serde(default)]
        matched: Option<bool>,
    },
    MutationObserved {
        paths: Vec<String>,
        source: String,
    },
    WriterStarted {
        writer_id: String,
        tool: String,
    },
    WriterFinished {
        writer_id: String,
        mutated: bool,
        paths: Vec<String>,
    },
    ReportSubmitted {
        report_text: String,
    },
}
#[derive(Debug)]
struct Start {
    may_write: bool,
    generation: u64,
    overlap: bool,
}
impl Event {
    pub fn establishes_baseline(&self) -> bool {
        matches!(
            self.kind,
            Kind::TaskStarted | Kind::CheckStarted { .. } | Kind::WriterStarted { .. }
        )
    }
}
#[derive(Debug)]
struct Record {
    hash: String,
    receipt: Value,
    _metadata: Value,
    _memory: SemaphorePermit<'static>,
}
pub(crate) fn workspace_root_matches(expected: &Path, candidate: &Path) -> bool {
    if expected == candidate {
        return true;
    }
    if !candidate.is_absolute() {
        return false;
    }
    matches!(
        (fs::canonicalize(expected), fs::canonicalize(candidate)),
        (Ok(a), Ok(b)) if a == b
    )
}

#[derive(Debug)]
pub(crate) struct Ledger {
    _memory: SemaphorePermit<'static>,
    baseline: WorkspaceManifest,
    last_digest: String,
    last_complete: bool,
    last_workspace: WorkspaceSnapshot,
    dirty: bool,
    generation: u64,
    first: Option<u64>,
    writers: BTreeSet<String>,
    running: BTreeMap<String, Start>,
    events: BTreeMap<String, Record>,
    bytes: usize,
    overflow: bool,
    evidence: EvidenceStore,
    pub version: u64,
}
pub(crate) type StateKey = (u64, u64, u64, String);
impl Ledger {
    pub fn new(root: &Path, trusted: bool) -> Result<Self, (u16, String)> {
        let mut baseline = WorkspaceManifest::capture(root, 0);
        baseline.complete &= trusted;
        let permits = u32::try_from(baseline.retained_bytes().saturating_add(128 * 1024))
            .map_err(|_| (507, "snapshot capacity exhausted".into()))?;
        let memory = MEMORY
            .try_acquire_many(permits)
            .map_err(|_| (507, "snapshot capacity exhausted".into()))?;
        let last_complete = baseline.complete;
        let last_workspace = WorkspaceSnapshot {
            current_revision: 0,
            first_mutation_revision: None,
            has_git: baseline.has_git,
            baseline_digest: last_complete.then(|| baseline.root_digest.clone()),
            current_digest: last_complete.then(|| baseline.root_digest.clone()),
            changed_files_complete: last_complete,
            diff_scan_complete: last_complete,
            changed_files: Vec::new(),
            diff_excerpts: Vec::new(),
        };
        Ok(Self {
            _memory: memory,
            last_digest: baseline.root_digest.clone(),
            last_complete,
            last_workspace,
            baseline,
            generation: 0,
            first: None,
            dirty: false,
            writers: BTreeSet::new(),
            running: BTreeMap::new(),
            events: BTreeMap::new(),
            bytes: 0,
            overflow: false,
            evidence: EvidenceStore::default(),
            version: 0,
        })
    }
    pub fn is_overflow(&self) -> bool {
        self.overflow
    }
    pub fn mark_overflow(&mut self) {
        self.overflow = true;
        self.version += 1;
    }
    pub fn review_ready(&self) -> bool {
        self.baseline.complete
            && self.last_complete
            && !self.dirty
            && self.running.is_empty()
            && self.writers.is_empty()
            && !self.overflow
    }

    pub fn key(&self, revision: u64, report: Option<&str>) -> StateKey {
        (
            revision,
            self.generation,
            self.events.len() as u64,
            digest(
                self.evidence
                    .report_text
                    .as_deref()
                    .or(report)
                    .unwrap_or("")
                    .as_bytes(),
            ),
        )
    }
    fn mutate(&mut self) {
        self.generation += 1;
        self.first.get_or_insert(self.generation);
        self.dirty = true;
        self.last_workspace.current_revision = self.generation;
        self.last_workspace.first_mutation_revision = self.first;
        self.last_workspace.current_digest = None;
        self.last_workspace.changed_files_complete = false;
        self.last_workspace.diff_scan_complete = false;
    }
    fn refresh(&mut self) -> WorkspaceManifest {
        let mut current =
            WorkspaceManifest::capture(&self.baseline.workspace_root, self.generation);
        if !current.complete {
            self.last_complete = false;
            self.last_workspace.has_git = current.has_git;
            self.last_workspace.current_digest = None;
            self.last_workspace.changed_files_complete = false;
            self.last_workspace.diff_scan_complete = false;
            current.generation = self.generation;
            return current;
        }
        let digest_changed = self.last_digest != current.root_digest;
        if !self.dirty && digest_changed {
            self.mutate();
        }
        let need_delta = self.dirty || !self.last_complete || digest_changed;
        current.generation = self.generation;
        self.dirty = false;
        self.last_digest = current.root_digest.clone();
        self.last_complete = true;
        if need_delta {
            self.last_workspace = self.baseline.delta(&current, self.first);
        } else {
            self.last_workspace.current_revision = self.generation;
            self.last_workspace.first_mutation_revision = self.first;
            self.last_workspace.has_git = current.has_git;
        }
        current
    }
    pub fn projected(&self) -> (EvidenceStore, WorkspaceSnapshot) {
        let mut ws = self.last_workspace.clone();
        ws.current_revision = self.generation;
        ws.first_mutation_revision = self.first;
        let mut evidence = self.evidence.clone();
        if self.overflow
            || !self.baseline.complete
            || !self.last_complete
            || !self.writers.is_empty()
            || !self.running.is_empty()
            || !ws.changed_files_complete
        {
            ws.changed_files_complete = false;
            ws.diff_scan_complete = false;
            for c in &mut evidence.checks {
                c.freshness = Freshness::Unknown;
            }
            for l in &mut evidence.log_reads {
                l.freshness = Freshness::Unknown;
            }
        }
        (evidence, ws)
    }
    pub fn snapshot(&mut self) -> (EvidenceStore, WorkspaceSnapshot) {
        self.refresh();
        self.projected()
    }
    fn receipt(&self) -> Value {
        json!({"workspace_generation":self.generation,"baseline_generation":self.baseline.generation,
            "first_mutation_generation":self.first,"evidence_sequence":self.events.len()})
    }
    pub fn ingest(&mut self, session: &str, e: Event, size: usize) -> Result<Value, (u16, String)> {
        let hash = digest(&serde_json::to_vec(&e).unwrap());
        if let Some(record) = self.events.get(&e.event_id) {
            return if record.hash == hash {
                Ok(record.receipt.clone())
            } else {
                Err((409, "event id conflict".into()))
            };
        }
        if e.workspace_root
            .as_ref()
            .is_some_and(|p| !workspace_root_matches(&self.baseline.workspace_root, p))
        {
            return Err((409, "workspace root mismatch".into()));
        }
        let permits = u32::try_from(size.saturating_mul(3).saturating_add(1024));
        let memory = permits.ok().and_then(|n| MEMORY.try_acquire_many(n).ok());
        if memory.is_none()
            || self.overflow
            || self.events.len() >= MAX_EVENTS
            || self.bytes.saturating_add(size) > MAX_EVENT_BYTES
        {
            self.overflow = true;
            self.version += 1;
            return Err((507, "ledger capacity exhausted".into()));
        }
        if e.history_lost {
            self.overflow = true;
            self.version += 1;
        }
        let seq = self.events.len() as u64 + 1;
        let conflict = || (409, "invalid lifecycle transition".into());
        let meta = match e.kind {
            Kind::TaskStarted => json!("start"),
            Kind::MutationObserved { paths, source } => {
                self.mutate();
                json!([source, paths])
            }
            Kind::WriterStarted { writer_id, tool } => {
                if writer_id.is_empty() || !self.writers.insert(writer_id.clone()) {
                    return Err(conflict());
                }
                for c in self.running.values_mut() {
                    c.overlap = true;
                }
                json!([writer_id, tool])
            }
            Kind::WriterFinished {
                writer_id,
                mutated,
                paths,
            } => {
                if !self.writers.remove(&writer_id) {
                    return Err(conflict());
                }
                if mutated {
                    self.mutate();
                }
                json!([writer_id, mutated, paths])
            }
            Kind::CheckStarted {
                check_id,
                command,
                may_write,
            } => {
                if check_id.is_empty()
                    || self.running.contains_key(&check_id)
                    || self.evidence.checks.iter().any(|c| c.check_id == check_id)
                {
                    return Err(conflict());
                }
                let current = self.refresh();
                if may_write {
                    for c in self.running.values_mut() {
                        c.overlap = true;
                    }
                }
                let overlap = may_write
                    || self.running.values().any(|c| c.may_write)
                    || !self.writers.is_empty()
                    || !current.complete;
                self.running.insert(
                    check_id.clone(),
                    Start {
                        generation: self.generation,
                        overlap,
                        may_write,
                    },
                );
                json!([check_id, command])
            }
            Kind::CheckFinished {
                check_id,
                mut check,
                status,
                output_tail,
            } => {
                if !self.running.contains_key(&check_id)
                    || !check.is_object()
                    || check.get("check_id").is_some_and(|id| id != &check_id)
                {
                    return Err(conflict());
                }
                check["check_id"] = json!(check_id);
                let ok = check["exit_code"] == 0;
                let admissible = status
                    .as_deref()
                    .is_none_or(|s| matches!((s, ok), ("passed", true) | ("failed", false)))
                    && check.get("freshness").is_none_or(|v| v == "fresh");
                let wire = json!({
                    "id":e.event_id,"tool":"run_check","text":"host check","ok":ok,
                    "status":if ok{"verified"}else{"failed"},"check":check,"output_tail":output_tail
                });
                let mut record =
                    evidence_store_from_wire(&[wire], &e.task_id, session, None, vec![])
                        .map_err(|_| (400, "invalid check".into()))?
                        .checks
                        .pop()
                        .ok_or_else(conflict)?;
                let current = self.refresh();
                let start = self.running.remove(&check_id).unwrap();
                record.start_revision = Some(start.generation);
                record.end_revision = Some(self.generation);
                record.workspace_revision = Some(self.generation);
                record.check_seq = Some(seq);
                record.freshness = if !admissible
                    || start.overlap
                    || !current.complete
                    || start.generation != self.generation
                {
                    Freshness::Unknown
                } else {
                    Freshness::Fresh
                };
                self.evidence.checks.push(record);
                json!([check_id, start.generation, self.generation])
            }
            Kind::LogRead {
                check_id,
                log_status,
                excerpt,
                matched,
            } => {
                let check = self
                    .evidence
                    .checks
                    .iter()
                    .find(|c| c.check_id == check_id)
                    .ok_or_else(conflict)?;
                let valid = matches!(log_status.as_str(), "complete" | "truncated")
                    && matched != Some(false)
                    && check.freshness == Freshness::Fresh
                    && check.end_revision == Some(self.generation);
                self.evidence.log_reads.push(LogReadRecord {
                    check_id: check_id.clone(),
                    task_id: e.task_id,
                    session_id: session.into(),
                    evidence_id: e.event_id.clone(),
                    excerpt,
                    revision: Some(self.generation),
                    freshness: if valid {
                        Freshness::Fresh
                    } else {
                        Freshness::Unknown
                    },
                });
                json!([check_id, log_status, matched])
            }
            Kind::ReportSubmitted { report_text } => {
                let hash = digest(report_text.as_bytes());
                self.evidence.report_text = Some(report_text);
                json!(hash)
            }
        };
        self.bytes += size;
        let mut receipt = self.receipt();
        receipt["evidence_sequence"] = seq.into();
        self.events.insert(
            e.event_id,
            Record {
                hash,
                receipt: receipt.clone(),
                _metadata: meta,
                _memory: memory.unwrap(),
            },
        );
        self.version += 1;
        Ok(receipt)
    }
}
