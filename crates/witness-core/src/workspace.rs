//! Workspace path validation and mutation/diff-scope evaluation.

use crate::eval::EvalOutcome;
use crate::model::{
    scope_ids_match, Conflict, ConflictKind, Contract, EditSummaryRecord, Obligation, TaskMode,
    UnresolvedGoal, UnresolvedReason, WorkspaceSnapshot,
};
use regex::RegexBuilder;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ALLOWED_PATHS: usize = 64;
pub const MAX_FORBIDDEN_PATTERNS: usize = 32;
const MAX_FORBIDDEN_PATTERN_BYTES: usize = 512;
const MAX_FORBIDDEN_REGEX_SIZE: usize = 64 * 1024;
const MAX_FORBIDDEN_DFA_SIZE: usize = 64 * 1024;

fn compile_forbidden_pattern(pattern: &str) -> Result<regex::Regex, String> {
    if pattern.len() > MAX_FORBIDDEN_PATTERN_BYTES {
        return Err(format!(
            "oversized forbidden_diff_pattern regex (>{MAX_FORBIDDEN_PATTERN_BYTES} bytes)"
        ));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_FORBIDDEN_REGEX_SIZE)
        .dfa_size_limit(MAX_FORBIDDEN_DFA_SIZE)
        .build()
        .map_err(|_| format!("invalid or oversized forbidden_diff_pattern regex: {pattern}"))
}

pub fn validate_forbidden_pattern(pattern: &str) -> Result<(), String> {
    compile_forbidden_pattern(pattern).map(|_| ())
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

fn normalize_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn path_allowed(path: &str, allowed_patterns: &[String]) -> bool {
    let Some(norm) = normalize_path(path) else {
        return false;
    };
    allowed_patterns.iter().any(|raw| {
        let pat_raw = raw.trim().replace('\\', "/");
        let is_dir = pat_raw.ends_with('/');
        let Some(pat) = normalize_path(&pat_raw) else {
            return false;
        };
        if is_dir {
            norm.starts_with(&format!("{pat}/"))
        } else {
            norm == pat
        }
    })
}

fn digest_pair_state(workspace: &WorkspaceSnapshot) -> DigestPair {
    match (
        non_empty_trimmed(workspace.baseline_digest.as_deref()),
        non_empty_trimmed(workspace.current_digest.as_deref()),
    ) {
        (Some(base), Some(curr)) if base == curr => DigestPair::Equal,
        (Some(_), Some(_)) => DigestPair::Changed,
        (None, None) => DigestPair::Absent,
        _ => DigestPair::Partial,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DigestPair {
    Equal,
    Changed,
    Absent,
    Partial,
}

pub(crate) fn canonical_edits(
    contract: &Contract,
    records: &[EditSummaryRecord],
) -> Vec<EditSummaryRecord> {
    let mut by_id: BTreeMap<(Option<u64>, Vec<String>, String), EditSummaryRecord> =
        BTreeMap::new();
    for rec in records {
        if !scope_ids_match(contract, &rec.task_id, &rec.session_id) {
            continue;
        }
        let mut files = rec.changed_files.clone();
        files.sort();
        files.dedup();
        let key = (rec.revision, files.clone(), rec.excerpt.clone());
        let mut norm = rec.clone();
        norm.changed_files = files;
        by_id
            .entry(key)
            .and_modify(|existing| {
                if norm.evidence_id < existing.evidence_id {
                    existing.evidence_id = norm.evidence_id.clone();
                }
            })
            .or_insert(norm);
    }
    by_id.into_values().collect()
}

pub(crate) fn workspace_mutated(
    workspace: &WorkspaceSnapshot,
    edits: &[EditSummaryRecord],
) -> bool {
    workspace.first_mutation_revision.is_some()
        || workspace.current_revision > 0
        || !workspace.changed_files.is_empty()
        || !workspace.diff_excerpts.is_empty()
        || digest_pair_state(workspace) == DigestPair::Changed
        || edits
            .iter()
            .any(|e| !e.changed_files.is_empty() || !e.excerpt.trim().is_empty())
}

pub(crate) fn evaluate_no_mutation(
    contract: &Contract,
    obligation: &Obligation,
    workspace: &WorkspaceSnapshot,
    edits: &[EditSummaryRecord],
) -> EvalOutcome {
    if !workspace.changed_files_complete {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "incomplete changed file list".into(),
        );
    }
    if workspace_mutated(workspace, edits) {
        let mut conflicts = Vec::new();
        if contract.task_mode == TaskMode::DiagnoseReadOnly {
            conflicts.push(Conflict {
                kind: ConflictKind::MutationDuringReadOnlyTask,
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                detail: "workspace mutated during diagnose_read_only task".into(),
            });
        }
        return EvalOutcome {
            satisfied: None,
            unresolved: Some(UnresolvedGoal {
                obligation_id: obligation.id.clone(),
                blocking: obligation.blocking,
                reason: UnresolvedReason::PolicyViolation,
                detail: "workspace was mutated".into(),
            }),
            conflicts,
        };
    }

    match digest_pair_state(workspace) {
        DigestPair::Equal => EvalOutcome::ok(
            &obligation.id,
            Vec::<String>::new(),
            "baseline and current workspace digests match".into(),
        ),
        DigestPair::Partial => EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "incomplete baseline/current digest pair".into(),
        ),
        DigestPair::Absent if workspace.has_git => EvalOutcome::ok(
            &obligation.id,
            Vec::<String>::new(),
            "git workspace reports zero changed files".into(),
        ),
        _ => EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "non-git workspace lacks baseline/current digests to prove no mutation".into(),
        ),
    }
}

pub(crate) fn evaluate_diff_scope(
    obligation: &Obligation,
    allowed_paths: &[String],
    forbidden_diff_patterns: &[String],
    workspace: &WorkspaceSnapshot,
    edits: &[EditSummaryRecord],
) -> EvalOutcome {
    if !workspace.changed_files_complete
        || (!forbidden_diff_patterns.is_empty() && !workspace.diff_scan_complete)
    {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "incomplete workspace scan".into(),
        );
    }
    let digest_state = digest_pair_state(workspace);
    if !workspace.has_git && !matches!(digest_state, DigestPair::Equal | DigestPair::Changed) {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "non-git workspace requires non-empty baseline and current digests".into(),
        );
    }
    if digest_state == DigestPair::Partial {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "incomplete baseline/current digest pair".into(),
        );
    }

    let mut raw_paths: BTreeSet<String> = BTreeSet::new();
    for p in &workspace.changed_files {
        raw_paths.insert(p.clone());
    }
    for d in &workspace.diff_excerpts {
        raw_paths.insert(d.path.clone());
    }
    // Older summaries can describe superseded paths. The complete current
    // snapshot is authoritative for diff scope, unlike a no-mutation policy.
    let current_edits = edits
        .iter()
        .filter(|e| e.revision.is_none_or(|r| r >= workspace.current_revision));
    let mut orphan_excerpts = Vec::new();
    for e in current_edits.clone() {
        if e.changed_files.is_empty() && !e.excerpt.trim().is_empty() {
            orphan_excerpts.push(e.excerpt.as_str());
        }
        for p in &e.changed_files {
            raw_paths.insert(p.clone());
        }
    }
    if !orphan_excerpts.is_empty() {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            "edit summary contains excerpt without changed_files attribution".into(),
        );
    }

    if raw_paths.is_empty() && digest_state == DigestPair::Changed {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::MissingEvidence,
            "workspace digest changed but changed_files list is empty".into(),
        );
    }

    let mut normalized_paths = Vec::new();
    for raw in &raw_paths {
        let Some(norm) = normalize_path(raw) else {
            return EvalOutcome::err(
                obligation,
                UnresolvedReason::PolicyViolation,
                format!("invalid or escaping changed path: {raw}"),
            );
        };
        if !path_allowed(&norm, allowed_paths) {
            return EvalOutcome::err(
                obligation,
                UnresolvedReason::PolicyViolation,
                format!("changed file outside allowed_paths: {norm}"),
            );
        }
        normalized_paths.push(norm);
    }

    let mut evidence_ids: BTreeSet<String> = BTreeSet::new();
    for e in current_edits {
        if !e.evidence_id.trim().is_empty() {
            evidence_ids.insert(e.evidence_id.clone());
        }
    }

    if allowed_paths.len() > MAX_ALLOWED_PATHS {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            format!("too many allowed_paths entries (>{MAX_ALLOWED_PATHS})"),
        );
    }
    if forbidden_diff_patterns.len() > MAX_FORBIDDEN_PATTERNS {
        return EvalOutcome::err(
            obligation,
            UnresolvedReason::PolicyViolation,
            format!("too many forbidden_diff_patterns entries (>{MAX_FORBIDDEN_PATTERNS})"),
        );
    }
    let mut compiled_patterns = Vec::with_capacity(forbidden_diff_patterns.len());
    for pattern in forbidden_diff_patterns {
        match compile_forbidden_pattern(pattern) {
            Ok(re) => compiled_patterns.push((pattern.as_str(), re)),
            Err(msg) => {
                return EvalOutcome::err(obligation, UnresolvedReason::PolicyViolation, msg);
            }
        }
    }

    if !compiled_patterns.is_empty() && !normalized_paths.is_empty() {
        let mut ws_excerpts_by_path: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for d in &workspace.diff_excerpts {
            if d.excerpt.trim().is_empty() {
                continue;
            }
            if let Some(norm) = normalize_path(&d.path) {
                ws_excerpts_by_path
                    .entry(norm)
                    .or_default()
                    .push(d.excerpt.as_str());
            }
        }
        for path in &normalized_paths {
            if !ws_excerpts_by_path.contains_key(path) {
                return EvalOutcome::err(
                    obligation,
                    UnresolvedReason::MissingEvidence,
                    format!(
                        "missing non-empty workspace diff excerpt for {path} required to check forbidden patterns"
                    ),
                );
            }
        }

        for (pattern, re) in &compiled_patterns {
            for (path, texts) in &ws_excerpts_by_path {
                for text in texts {
                    if added_lines(text).any(|line| re.is_match(line)) {
                        return EvalOutcome::err(
                            obligation,
                            UnresolvedReason::PolicyViolation,
                            format!("forbidden diff pattern '{pattern}' matched in {path}"),
                        );
                    }
                }
            }
        }
    }

    EvalOutcome::ok(
        &obligation.id,
        evidence_ids,
        format!(
            "changed_files within scope: {}",
            normalized_paths.join(", ")
        ),
    )
}

/// Unified hunks contribute additions only. For raw excerpts without hunks,
/// conservatively scan all lines except explicit deletions and file headers.
fn added_lines(text: &str) -> impl Iterator<Item = &str> {
    let unified = text.lines().any(|line| line.starts_with("@@ "));
    let mut in_hunk = false;
    text.lines().filter_map(move |line| {
        if line.starts_with("@@ ") {
            in_hunk = true;
        } else if line.starts_with("diff --git ") {
            in_hunk = false;
        }
        if (!in_hunk && line.starts_with("+++ ")) || line.starts_with('-') {
            None
        } else if let Some(added) = line.strip_prefix('+') {
            Some(added)
        } else {
            (!unified).then_some(line)
        }
    })
}
