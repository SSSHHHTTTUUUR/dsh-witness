"""Aggregate DSH and Jev evidence locally. Outputs counts, never tool payloads.

`completed` is a lifecycle count: the turn ended without an abort or error. It
does not mean the turn was correct. The journals carry no correctness oracle.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess

CHECK = re.compile(r"\b(cargo (check|test|clippy)|pytest|npm (test|run (test|check))|go test)\b")
INFRASTRUCTURE_ERROR_CODES = frozenset(
    {
        "AUTH",
        "MISSING_CREDENTIAL",
        "SERVER",
        "TIMEOUT",
        "TRANSPORT",
        "STREAM_CLOSED",
        "RATE_LIMIT",
        "EMPTY_RESPONSE",
    }
)


def classify_turn_end(data):
    """Return the counter names for one `turn/end` data object.

    Besides the long-standing completed/aborted/error split, the v4 reason
    kinds `blocked`, `max-tokens`, `interrupted` (crash repair) and `forked`
    (fork-seed closer) are accounted for explicitly instead of disappearing
    from the denominator. Unknown/malformed reasons remain ignored.
    """
    reason = data.get("reason") if isinstance(data, dict) else None
    if not isinstance(reason, dict):
        return ()
    kind = reason.get("kind")
    if kind == "completed":
        return ("completed",)
    if kind == "aborted":
        nested = reason.get("reason")
        nested_kind = nested.get("kind") if isinstance(nested, dict) else None
        return ("aborted", "abort_user" if nested_kind == "user" else "abort_other")
    if kind == "error":
        error = reason.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        infrastructure = isinstance(code, str) and (
            code in INFRASTRUCTURE_ERROR_CODES or code.startswith("HTTP_")
        )
        return ("error", "error_infrastructure" if infrastructure else "error_other")
    if kind == "blocked":
        return ("blocked",)
    if kind == "max-tokens":
        return ("max_tokens",)
    if kind == "interrupted":
        return ("interrupted",)
    if kind == "forked":
        return ("forked",)
    return ()


def sessions(directory):
    counts = Counter()
    for path in sorted(directory.rglob("*.zstd")):
        calls = {}
        last = None
        dirty = checked = compacted = seen_calls = False
        with subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE) as proc:
            for line in proc.stdout:
                event = json.loads(line)
                kind, data = event["type"], event.get("data", {})
                if kind == "session":
                    counts["journals"] += 1
                    counts["children"] += int((event.get("delegationDepth") or 0) > 0)
                elif kind in ("turn/start", "user/message"):
                    dirty = checked = False
                    last = None
                elif kind == "session/end-seed":
                    counts["fork_seeds"] += 1
                    dirty = checked = False
                    last = None
                elif kind == "compaction/end":
                    counts["compactions"] += 1
                    compacted = True
                elif kind == "tool/call":
                    seen_calls = True
                    name, args = data["name"], data.get("arguments", {})
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except ValueError:
                            args = {}
                    if not isinstance(args, dict):
                        args = {}
                    counts["calls"] += 1
                    counts["consecutive_equal_calls"] += int(last == (name, args))
                    if last and last[0] == name and name in ("read", "grep"):
                        target = args.get("file_path") or args.get("path")
                        prev = last[1].get("file_path") or last[1].get("path")
                        if target and target == prev and last[1] != args:
                            counts["consecutive_read_or_grep_same_path_different_args"] += 1
                    last = calls[data["callId"]] = (name, args)
                elif kind == "tool/result":
                    msg = data["message"]
                    counts["results"] += 1
                    counts["error_results"] += int(msg.get("isError") is True)
                    name, args = calls.get(msg.get("toolCallId"), (None, {}))
                    if msg.get("isError") is False:
                        if name in ("edit", "write", "apply_patch"):
                            dirty, checked = True, False
                        elif name == "bash" and CHECK.search(str(args.get("command", ""))):
                            checked = True
                elif kind == "turn/end":
                    turn_end_counters = classify_turn_end(data)
                    for counter in turn_end_counters:
                        counts[counter] += 1
                    if "completed" in turn_end_counters:
                        if dirty:
                            counts["completed_with_edit"] += 1
                            counts["completed_with_edit_and_check_pattern"] += int(checked)
                            counts["completed_with_edit_without_check_pattern"] += int(not checked)
                    elif dirty:
                        # Aborted, interrupted or failed turns can still leave
                        # unverified edits. Keep them visible separately from
                        # completed turns so they cannot be mistaken for clean
                        # failures.
                        counts["unfinished_with_edit"] += 1
                        counts["unfinished_with_edit_and_check_pattern"] += int(checked)
                    dirty = checked = False
                    last = None
                elif kind == "assistant/message":
                    usage = data.get("usage") or {}
                    counts["assistant_messages"] += 1
                    if data.get("interrupted") is True:
                        counts["assistant_messages_interrupted"] += 1
                    if "cacheReadTokens" in usage:
                        counts["messages_with_cache_read_field"] += 1
                        for metric in ("cacheReadTokens", "inputTokens", "outputTokens", "totalTokens"):
                            counts[metric] += usage.get(metric, 0)
            if proc.wait():
                raise RuntimeError("session decompression failed")
        counts["journals_with_compaction"] += int(compacted)
        counts["journals_with_calls"] += int(seen_calls)
    return dict(counts)


def canonical_checkpoint(value):
    """Normalize ``course_check`` and ``course-check`` to one spelling."""
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")


LEGACY_FUNNEL_FIELDS = (
    "tool_results", "eligible", "recorded", "current", "selected", "cited",
    "dropped_non_proof", "dropped_aborted", "invalidated_stale", "evicted_budget",
)


FUNNEL_FIELDS = LEGACY_FUNNEL_FIELDS + (
    "dropped_masked_exit", "dropped_before_write", "additional_checks",
    "seg_fmt", "seg_diff", "seg_lint", "seg_test", "seg_other", "resumed_untracked", "dropped_concurrent",
)


def evidence_funnel(detail):
    if not isinstance(detail, str):
        return None
    try:
        values = json.loads(detail.partition("detail=")[2] if "detail=" in detail else detail)
    except ValueError:
        return None
    if not isinstance(values, dict) or not set(LEGACY_FUNNEL_FIELDS) <= values.keys() <= set(FUNNEL_FIELDS):
        return None
    if any(type(n) is not int or n < 0 for n in values.values()):
        return None
    return {field: values.get(field, 0) for field in FUNNEL_FIELDS}


def verdicts(path):
    counts = Counter()
    latest = {}
    with path.open() as stream:
        for line in stream:
            event = json.loads(line)
            counts["rows"] += 1
            counts["scope_fields"] += int(any(k in event for k in ("session_id", "agent_id")))
            hook = event.get("hook")
            cp = canonical_checkpoint(event.get("checkpoint"))
            choice = event.get("choice") if "choice" in event else event.get("raw_action")
            action = event.get("action")
            if cp:
                counts[f"checkpoint/{cp}"] += 1
            if hook:
                counts[f"hook/{hook}"] += 1
            if cp in ("requirements", "plan") and choice in ("approve", "reject"):
                counts[f"{cp}/{choice}"] += 1
            course_outcome = choice if choice in ("aligned", "misaligned") else action
            if cp == "course-check" and course_outcome in (
                "aligned", "misaligned", "uncertain", "unavailable"
            ):
                counts[f"course-check/{course_outcome}"] += 1
            if cp == "tool-boundary" and choice == "stop" and action == "continue":
                counts["tool-boundary/stop_downgraded_to_continue"] += 1
            if hook == "diagnostic":
                counts["diagnostics"] += 1
                counts[f"diagnostic/{cp or 'unknown'}"] += 1
                if isinstance(action, str) and action.strip():
                    outcome = canonical_checkpoint(action)
                    counts[f"diagnostic/{cp or 'unknown'}/{outcome}"] += 1
                    counts[f"diagnostic_outcome/{outcome}"] += 1
            elif hook == "diagnostic-trace":
                if cp == "evidence-segments":
                    raw = str(event.get("detail", "")).split("detail=")[-1]
                    try:
                        segments = json.loads(raw)
                    except ValueError:
                        segments = None
                    if isinstance(segments, dict) and segments and all(
                        re.fullmatch(r"(fmt|diff|lint|test|other)\.(non_proof|masked_exit|before_write|pending_writer|failed|passed)", key)
                        and type(value) is int and value > 0 for key, value in segments.items()
                    ):
                        for key, value in segments.items():
                            counts[f"evidence_segments/{key}"] += value
                    else:
                        counts["evidence_segments/invalid"] += 1
                if cp == "evidence-funnel":
                    values = evidence_funnel(event.get("detail"))
                    if values is None:
                        counts["evidence_funnel/invalid"] += 1
                    else:
                        counts["evidence_funnel/acceptances"] += 1
                        # Cumulative task counters. Requests may finish out of order.
                        match = re.fullmatch(r"(diag-[0-9a-f]{12})-(\d+)", str(event.get("diagnostic_id")))
                        key, seq = (match[1], int(match[2])) if match else (counts["rows"], 0)
                        if key not in latest or seq > latest[key][0]:
                            latest[key] = (seq, values)
                        for field in ("current", "selected", "cited"):
                            counts[f"acceptance_funnel/{field}"] += values[field]
                counts["diagnostic_traces"] += 1
                counts[f"diagnostic_trace/{cp or 'unknown'}"] += 1
                if isinstance(action, str) and action.strip():
                    outcome = canonical_checkpoint(action)
                    counts[f"diagnostic_trace/{cp or 'unknown'}/{outcome}"] += 1
            if event.get("reasoning_effort") == "max":
                counts["max_effort_rows"] += 1
    for _, values in latest.values():
        counts["evidence_funnel/tasks"] += 1
        for field in FUNNEL_FIELDS:
            counts[f"evidence_funnel/{field}"] += values[field]
    return dict(counts)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("sessions", type=Path)
    cli.add_argument("verdicts", type=Path)
    args = cli.parse_args()
    print(json.dumps({"sessions": sessions(args.sessions), "verdicts": verdicts(args.verdicts)}, indent=2, sort_keys=True))
