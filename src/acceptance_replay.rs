//! Thin adapter converting structured `diagnostics::Evidence` wire payloads
//! into pure `witness_core::EvidenceStore` inputs for offline replay and
//! shadow/explicit acceptance evaluation.
//!
//! IMPORTANT: wire `diagnostics::Evidence` does not carry `task_id`
//! or `session_id`. Callers MUST guarantee that every entry in
//! `wire_evidence` belongs to the supplied `(task_id, session_id)`.
//! `check.authorization` and `check.cleanup_incomplete` are carried explicitly
//! on the wire and are not reconstructed from `proof_eligible` or `reason`;
//! missing values fail closed.

use crate::diagnostics::Evidence;
use serde_json::Value;
use std::collections::BTreeSet;
use witness_core::{
    Assumption, CheckRecord, EditSummaryRecord, EvidencePhase, EvidenceStore, Freshness,
    LogReadRecord, TestOutcome, UnstructuredRecord, VerificationScope,
};

fn is_edit_tool(tool_lower: &str) -> bool {
    matches!(
        tool_lower,
        "edit"
            | "write"
            | "apply_patch"
            | "applypatch"
            | "notebookedit"
            | "str_replace_editor"
            | "str_replace_based_edit_tool"
    )
}

fn parse_revision(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|s| s.trim().parse::<u64>().ok())
}

fn valid_status(raw: Option<&str>) -> bool {
    matches!(
        raw,
        None | Some(
            "verified" | "failed" | "unverified" | "unavailable" | "not_applicable" | "stale"
        )
    )
}

/// Only a retained complete/truncated log may back `LogFact` freshness.
/// `write_error`, `unavailable`, `incomplete`, `evicted`, and absent statuses
/// fail closed for `read_check_log`. This gate is deliberately not applied to
/// `run_check` CheckPass proof: a log write failure does not change the real
/// process exit code, and small logs normally close as `complete`.
fn log_status_admissible(log_status: Option<&str>) -> bool {
    matches!(
        log_status.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("complete" | "truncated")
    )
}

fn log_read_freshness(entry: &Evidence) -> Freshness {
    if entry.status.as_deref() == Some("stale") || entry.phase.as_deref() == Some("pre_edit") {
        return Freshness::Stale;
    }
    if let Some(ref check) = entry.check {
        if let Some(ref f) = check.freshness {
            return Freshness::parse_wire(f);
        }
    }
    // `recordCheckLogRead` emits `phase: "current"` without `check.freshness`.
    if entry.phase.as_deref() == Some("current") {
        Freshness::Fresh
    } else {
        Freshness::Unknown
    }
}

/// Convert structured wire `Evidence` JSON entries (validated against
/// `diagnostics::Evidence`'s `#[serde(deny_unknown_fields)]` schema and
/// enum/bounds rules) into an `witness_core::EvidenceStore`.
pub fn evidence_store_from_wire(
    wire_evidence: &[Value],
    task_id: &str,
    session_id: &str,
    report_text: Option<String>,
    assumptions: Vec<Assumption>,
) -> Result<EvidenceStore, String> {
    let mut entries = Vec::with_capacity(wire_evidence.len());
    for raw in wire_evidence {
        let entry: Evidence = serde_json::from_value(raw.clone())
            .map_err(|err| format!("invalid structured wire evidence: {err}"))?;
        entries.push(entry);
    }
    evidence_store_from_diagnostics(&entries, task_id, session_id, report_text, assumptions)
}

/// Shared converter used by offline replay (`evidence_store_from_wire`),
/// shadow evaluation in `/witness/diagnose`, and the server event ledger.
pub(crate) fn evidence_store_from_diagnostics(
    entries: &[Evidence],
    task_id: &str,
    session_id: &str,
    report_text: Option<String>,
    assumptions: Vec<Assumption>,
) -> Result<EvidenceStore, String> {
    let mut store = EvidenceStore {
        report_text,
        assumptions,
        ..Default::default()
    };
    let mut seen_ids = BTreeSet::new();

    for entry in entries {
        if entry.id.trim().is_empty()
            || entry.tool.trim().is_empty()
            || entry.text.trim().is_empty()
            || entry.id.len() > 128
            || entry.tool.len() > 128
            || entry.text.len() > 2000
            || entry.tool.starts_with("witness_")
            || !seen_ids.insert(entry.id.clone())
            || !valid_status(entry.status.as_deref())
        {
            return Err("invalid wire evidence field or duplicate id".into());
        }
        let parsed_phase = match entry.phase.as_deref() {
            None => None,
            Some(p) => Some(
                EvidencePhase::parse_wire(p)
                    .ok_or_else(|| format!("invalid wire evidence phase: {p}"))?,
            ),
        };
        let tool_lower = entry.tool.trim().to_ascii_lowercase();
        let scope_kind = entry
            .scope
            .as_ref()
            .and_then(|v| v.get("kind"))
            .and_then(Value::as_str);
        let scope_mutation = entry
            .scope
            .as_ref()
            .and_then(|v| v.get("mutation"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if tool_lower == "run_check" {
            if let Some(check) = entry.check.as_ref() {
                let status = entry.status.as_deref();
                let phase = match parsed_phase {
                    Some(p) => p,
                    None if status == Some("stale") => EvidencePhase::PreEdit,
                    None => EvidencePhase::Current,
                };
                let entry_rev = parse_revision(entry.revision.as_deref());
                let rev_mismatch = matches!(
                    (entry_rev, check.workspace_revision),
                    (Some(er), Some(wr)) if er != wr
                );
                let freshness = if status == Some("stale") || phase == EvidencePhase::PreEdit {
                    Freshness::Stale
                } else if rev_mismatch {
                    Freshness::Unknown
                } else {
                    check
                        .freshness
                        .as_deref()
                        .map(Freshness::parse_wire)
                        .unwrap_or(Freshness::Unknown)
                };
                let authorization = check.authorization.clone();
                let cleanup_incomplete = check.cleanup_incomplete.unwrap_or(true);
                let status_admissible = match status {
                    Some("verified") => entry.ok && check.exit_code == Some(0),
                    Some("failed") => check.exit_code != Some(0),
                    Some("unverified") => {
                        !entry.ok
                            && check.zero_tests == Some(true)
                            && check.test_outcome == Some(TestOutcome::Zero)
                            && check.exit_code == Some(0)
                    }
                    Some("stale") => true,
                    _ => false,
                };
                // Legacy runners also set zero_tests for truncated or missing
                // summaries. Preserve explicit Unknown and deny pass credit.
                let missing_summary = check.zero_tests == Some(true)
                    && check.test_outcome == Some(TestOutcome::Unknown);
                let proof_eligible = check.proof_eligible == Some(true)
                    && !missing_summary
                    && !scope_mutation
                    && status_admissible
                    && authorization
                        .as_deref()
                        .is_some_and(|a| a.trim().eq_ignore_ascii_case("allowed"))
                    && !cleanup_incomplete;
                store.checks.push(CheckRecord {
                    evidence_id: entry.id.clone(),
                    check_id: check.check_id.clone().unwrap_or_default(),
                    task_id: task_id.to_string(),
                    session_id: session_id.to_string(),
                    verifier_kind: check
                        .verifier_kind
                        .clone()
                        .unwrap_or_else(|| "unknown".into()),
                    verification_scope: check
                        .verification_scope
                        .as_deref()
                        .map(VerificationScope::parse_wire)
                        .unwrap_or(VerificationScope::Unknown),
                    proof_eligible,
                    exit_code: check.exit_code,
                    signal: check.signal.clone(),
                    freshness,
                    invocation: check.invocation.clone(),
                    test_outcome: match (check.zero_tests, check.test_outcome) {
                        (_, Some(TestOutcome::Unknown)) => TestOutcome::Unknown,
                        (Some(true), _) | (_, Some(TestOutcome::Zero)) => TestOutcome::Zero,
                        (Some(false), Some(TestOutcome::NonZero))
                            if check.verifier_kind.as_deref() == Some("test")
                                && matches!(
                                    check.verification_scope.as_deref(),
                                    Some("full" | "filtered")
                                ) =>
                        {
                            TestOutcome::NonZero
                        }
                        (_, Some(TestOutcome::NotApplicable)) => TestOutcome::NotApplicable,
                        _ => TestOutcome::Unknown,
                    },
                    phase,
                    start_revision: check.start_revision,
                    end_revision: check.end_revision,
                    workspace_revision: check.workspace_revision,
                    output_tail: entry.output_tail.clone().unwrap_or_default(),
                    cleanup_incomplete,
                    start_seq: None,
                    check_seq: check.check_seq,
                    authorization,
                });
                continue;
            }
            store.unstructured.push(UnstructuredRecord {
                evidence_id: entry.id.clone(),
                tool: entry.tool.clone(),
                task_id: task_id.to_string(),
                session_id: session_id.to_string(),
                text: entry.text.clone(),
                revision: parse_revision(entry.revision.as_deref()),
            });
            continue;
        }

        if tool_lower == "read_check_log" {
            let log_ok =
                log_status_admissible(entry.check.as_ref().and_then(|c| c.log_status.as_deref()));
            let target = entry
                .scope
                .as_ref()
                .and_then(|v| v.get("target"))
                .and_then(Value::as_str);
            let check_id = entry
                .check
                .as_ref()
                .and_then(|c| c.check_id.as_deref())
                .or(target)
                .unwrap_or_default();
            let freshness = if !log_ok || scope_mutation || target.is_some_and(|id| id != check_id)
            {
                Freshness::Unknown
            } else {
                log_read_freshness(entry)
            };
            let revision = parse_revision(entry.revision.as_deref());
            store.log_reads.push(LogReadRecord {
                evidence_id: entry.id.clone(),
                check_id: check_id.to_string(),
                task_id: task_id.to_string(),
                session_id: session_id.to_string(),
                excerpt: entry.excerpt.clone().unwrap_or_default(),
                revision,
                freshness,
            });
            continue;
        }

        if is_edit_tool(&tool_lower) || scope_kind == Some("workspace_change") || scope_mutation {
            store.edit_summaries.push(EditSummaryRecord {
                evidence_id: entry.id.clone(),
                task_id: task_id.to_string(),
                session_id: session_id.to_string(),
                changed_files: entry.changed_files.clone().unwrap_or_default(),
                excerpt: entry.excerpt.clone().unwrap_or_default(),
                revision: parse_revision(entry.revision.as_deref()),
            });
            continue;
        }

        store.unstructured.push(UnstructuredRecord {
            evidence_id: entry.id.clone(),
            tool: entry.tool.clone(),
            task_id: task_id.to_string(),
            session_id: session_id.to_string(),
            text: entry.text.clone(),
            revision: parse_revision(entry.revision.as_deref()),
        });
    }

    Ok(store)
}
