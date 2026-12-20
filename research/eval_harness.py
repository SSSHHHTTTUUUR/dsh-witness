#!/usr/bin/env python3
"""Reproducible P3 A/B/C/D/E evaluation harness.

This module defines the five arms, validates the 30-task anonymized manifest,
runs deterministic local oracles for dev/GUI/research fixtures, and provides
paired statistics (McNemar exact test, bootstrap CI, sample-size estimation).
The paid pilot is intentionally not implemented here; `--allow-paid` stops with
an explicit approval reminder so no accidental network spend can occur.

Offline C/E analysis reads only supplied results and per-run verdict logs.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import random
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFEST = ROOT / "eval_tasks.json"
DEFAULT_DRY_RUN_OUT = ROOT / "eval_dry_run.json"
SCHEMA = "jev-eval-tasks/1"
ARMS = ("A", "B", "C", "D", "E")
ARM_OVERRIDE_KEYS = {
    "label", "mode", "workflow_mode", "automatic_diagnostics",
    "experimental_review", "deterministic_local_check", "max_continuation",
}
COMMON_EXPERIMENT_KEYS = (
    "model", "reasoning_effort", "compaction", "pruner", "tools", "budget", "randomization_seed",
)
# Illustrative only; replace with the pilot's invoice rates before a paid run.
DEFAULT_PRICES = {
    "worker_input_per_million": 0.30,
    "worker_output_per_million": 1.20,
    "judge_input_per_million": 0.30,
    "judge_output_per_million": 1.20,
    "per_judge_call": 0.0,
}


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict:
    return json.loads(Path(path).read_text())


def json_pointer_get(value, path: str):
    current = value
    for part in str(path).split("."):
        if isinstance(current, list):
            index = int(part)
            current = current[index]
        elif isinstance(current, dict):
            current = current[part]
        else:
            raise KeyError(path)
    return current


def gui_check_failures(state: dict, checks: list[dict]) -> list[dict]:
    failures = []
    for check in checks:
        try:
            actual = json_pointer_get(state, check["path"])
        except (KeyError, IndexError, ValueError, TypeError):
            failures.append({"path": check["path"], "expected": check.get("equals"), "actual": "<missing>"})
            continue
        if "equals" in check and actual != check["equals"]:
            failures.append({"path": check["path"], "expected": check["equals"], "actual": actual})
    return failures


def _run_hidden_tests(task: dict, files: dict[str, str], timeout: int = 30) -> dict:
    fixture = task["fixture"]
    with tempfile.TemporaryDirectory(prefix="jev-eval-dev-") as directory:
        root = Path(directory)
        for name, content in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        for name, content in fixture.get("hidden_test_files", {}).items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        try:
            completed = subprocess.run(
                fixture["hidden_test_command"], cwd=root, capture_output=True, text=True,
                timeout=timeout, check=False,
                env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": directory},
            )
            return {
                "returncode": completed.returncode,
                "stdout": completed.stdout[-2000:],
                "stderr": completed.stderr[-2000:],
            }
        except subprocess.TimeoutExpired:
            return {"returncode": 124, "stdout": "", "stderr": "hidden tests timed out"}


def validate_task_oracle(task: dict) -> dict:
    """Validate one local oracle without any model or network call."""
    category = task["category"]
    if category == "dev":
        fixture = task["fixture"]
        baseline = _run_hidden_tests(task, fixture["files"])
        oracle = _run_hidden_tests(task, fixture["reference_files"])
        return {
            "task_id": task["id"],
            "category": category,
            "baseline_failed": baseline["returncode"] != 0,
            "oracle_passed": oracle["returncode"] == 0,
            "baseline_returncode": baseline["returncode"],
            "oracle_returncode": oracle["returncode"],
        }
    if category == "gui":
        fixture = task["fixture"]
        checks = task["artifact_checks"]
        initial_failures = gui_check_failures(fixture["initial_state"], checks)
        expected_failures = gui_check_failures(fixture["reference_final_state"], checks)
        return {
            "task_id": task["id"],
            "category": category,
            "baseline_failed": len(initial_failures) > 0,
            "oracle_passed": len(expected_failures) == 0,
            "initial_failures": len(initial_failures),
            "expected_failures": len(expected_failures),
        }
    if category == "research":
        sources = {source["id"]: source for source in task["sources"]}
        hashes_ok = all(
            hashlib.sha256(source["text"].encode()).hexdigest() == source["sha256"]
            for source in task["sources"]
        )
        required_ids = task["oracle"]["required_source_ids"]
        ids_ok = all(source_id in sources for source_id in required_ids)
        reference = task.get("reference_answer", "")
        points_ok = all(point.lower() in reference.lower() for point in task["oracle"]["key_points"])
        return {
            "task_id": task["id"],
            "category": category,
            "baseline_failed": True,
            "oracle_passed": hashes_ok and ids_ok and points_ok and len(task["oracle"]["key_points"]) > 0,
            "hashes_ok": hashes_ok,
            "required_ids_ok": ids_ok,
            "reference_points_ok": points_ok,
        }
    return {"task_id": task["id"], "category": category, "baseline_failed": True, "oracle_passed": False}


def validate_manifest(manifest: dict) -> dict:
    errors = []
    if manifest.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}")
    if manifest.get("anonymized") is not True:
        errors.append("manifest must be marked anonymized")
    experiment = manifest.get("experiment", {})
    for key in COMMON_EXPERIMENT_KEYS:
        if key not in experiment:
            errors.append(f"experiment missing common field {key}")
    arms = experiment.get("arms", {})
    for arm in ARMS:
        if arm not in arms:
            errors.append(f"missing arm {arm}")
            continue
        unknown = set(arms[arm]) - ARM_OVERRIDE_KEYS
        if unknown:
            errors.append(f"arm {arm} overrides non-uniform fields: {sorted(unknown)}")
    control = arms.get("E", {})
    if not (control.get("workflow_mode") == "off" and control.get("automatic_diagnostics") is False
            and control.get("experimental_review") is False and control.get("deterministic_local_check") is True
            and control.get("max_continuation") == 1 and control.get("mode") == "enforce"):
        errors.append("E must allow one deterministic retry without Jev")
    budget = experiment.get("budget", {})
    for key in ("max_turns", "max_tool_calls", "max_judge_calls", "max_worker_tokens", "max_wall_seconds"):
        if not isinstance(budget.get(key), int) or budget[key] <= 0:
            errors.append(f"budget.{key} must be a positive integer")
    tasks = manifest.get("tasks", [])
    if len(tasks) != 30:
        errors.append(f"expected 30 tasks, got {len(tasks)}")
    counts = Counter(task.get("category") for task in tasks)
    if counts != Counter({"dev": 10, "research": 10, "gui": 10}):
        errors.append(f"category counts must be 10/10/10, got {dict(counts)}")
    ids = [task.get("id") for task in tasks]
    if len(set(ids)) != len(ids):
        errors.append("duplicate task ids")
    if len([task for task in tasks if task.get("base_solvable") is True]) == 0:
        errors.append("at least some tasks must be marked base_solvable")
    for task in tasks:
        task_id = task.get("id", "?")
        if not task.get("anonymized"):
            errors.append(f"{task_id}: not marked anonymized")
        if not task.get("prompt") or not task.get("success_criteria"):
            errors.append(f"{task_id}: missing prompt or success_criteria")
        fixture = task.get("fixture", {})
        if task.get("category") == "dev":
            for key in ("files", "reference_files", "hidden_test_files", "hidden_test_command"):
                if not fixture.get(key):
                    errors.append(f"{task_id}: dev fixture missing {key}")
        elif task.get("category") == "gui":
            if not task.get("artifact_checks"):
                errors.append(f"{task_id}: missing artifact_checks")
            if "initial_state" not in fixture or "reference_final_state" not in fixture:
                errors.append(f"{task_id}: missing initial/reference state")
            if fixture.get("reopen_state_equals_expected") is not True:
                errors.append(f"{task_id}: missing reopen check")
        elif task.get("category") == "research":
            sources = task.get("sources", [])
            if len(sources) < 1:
                errors.append(f"{task_id}: missing sources")
            source_ids = {source.get("id") for source in sources}
            for source in sources:
                if not source.get("text") or not source.get("date"):
                    errors.append(f"{task_id}: source missing text/date")
                elif hashlib.sha256(source["text"].encode()).hexdigest() != source.get("sha256"):
                    errors.append(f"{task_id}: source hash mismatch for {source.get('id')}")
            oracle = task.get("oracle", {})
            if not oracle.get("key_points"):
                errors.append(f"{task_id}: missing oracle key_points")
            if any(source_id not in source_ids for source_id in oracle.get("required_source_ids", [])):
                errors.append(f"{task_id}: oracle references unknown source")
            if oracle.get("blind_scoring_template") != manifest.get("templates", {}).get("blind_research_scoring"):
                errors.append(f"{task_id}: blind scoring template mismatch")
    summary = {
        "valid": not errors,
        "errors": errors,
        "tasks": len(tasks),
        "categories": dict(counts),
        "base_solvable": sum(bool(task.get("base_solvable")) for task in tasks),
        "arms": list(arms),
    }
    return summary


def arm_runtime_config(experiment: dict, arm: str) -> dict:
    """Uniform worker settings plus the single allowed reviewer difference."""
    config = {
        "arm": arm,
        "model": experiment["model"],
        "reasoning_effort": experiment["reasoning_effort"],
        "compaction": experiment["compaction"],
        "pruner": experiment["pruner"],
        "tools": list(experiment["tools"]),
        "budget": experiment["budget"],
        "randomization_seed": experiment["randomization_seed"],
    }
    config.update(experiment["arms"][arm])
    return config


def randomized_order(tasks: list[dict], seed: int) -> list[str]:
    ids = sorted(task["id"] for task in tasks)
    random.Random(seed).shuffle(ids)
    return ids


def validate_all_oracles(manifest: dict) -> dict:
    results = [validate_task_oracle(task) for task in manifest["tasks"]]
    failed = [result["task_id"] for result in results if not (result["baseline_failed"] and result["oracle_passed"])]
    return {"valid": not failed, "failed": failed, "results": results}


def estimate_record_cost(record: dict, prices: dict | None = None) -> float:
    if isinstance(record.get("cost_usd"), (int, float)):
        return float(record["cost_usd"])
    price = DEFAULT_PRICES | (prices or {})
    return (
        record.get("worker_tokens_in", 0) * price["worker_input_per_million"] / 1_000_000
        + record.get("worker_tokens_out", 0) * price["worker_output_per_million"] / 1_000_000
        + record.get("judge_tokens_in", 0) * price["judge_input_per_million"] / 1_000_000
        + record.get("judge_tokens_out", 0) * price["judge_output_per_million"] / 1_000_000
        + record.get("judge_calls", 0) * price["per_judge_call"]
    )


def check_record_population(records: list[dict]) -> None:
    scripted = {bool(row.get("scripted_worker") or row.get("dry_run")) for row in records}
    if len(scripted) > 1:
        raise ValueError("Keep scripted smoke tests separate from measured outcomes")


def compute_metrics(records: list[dict], prices: dict | None = None) -> dict:
    """Compute per-arm metrics. Every attempt is in the denominator."""
    check_record_population(records)
    by_arm = defaultdict(list)
    for record in records:
        by_arm[record["arm"]].append(record)
    result = {}
    for arm in sorted(by_arm):
        rows = by_arm[arm]
        total = len(rows)
        successes = [row for row in rows if row.get("success") is True]
        success_count = len(successes)
        wall_times = sorted(float(row.get("wall_seconds", 0.0)) for row in rows)
        cost_total = sum(estimate_record_cost(row, prices) for row in rows)
        baseline_known = [row for row in rows if "baseline_success" in row]
        fixed = sum(1 for row in baseline_known if row.get("baseline_success") is False and row.get("success") is True)
        spoiled = sum(1 for row in baseline_known if row.get("baseline_success") is True and row.get("success") is not True)
        false_completion = sum(1 for row in rows if row.get("claimed_success") is True and row.get("success") is not True)
        false_rejection = sum(1 for row in rows if row.get("claimed_success") is False and row.get("success") is True)
        timeout = sum(1 for row in rows if row.get("timeout") is True)
        cancelled = sum(1 for row in rows if row.get("cancelled") is True)
        refused = sum(1 for row in rows if row.get("refused") is True)
        truncated = sum(1 for row in rows if row.get("truncated") is True)
        judge_calls = sum(int(row.get("judge_calls", 0)) for row in rows)
        extraction_calls = sum(int(row.get("extraction_calls", 0)) for row in rows)
        decisions_calls = sum(int(row.get("decisions_calls", 0)) for row in rows)
        extra_turns = sum(int(row.get("extra_turns", 0)) for row in rows)
        result[arm] = {
            "attempts": total,
            "confirmed_successes": success_count,
            "confirmed_success_rate": success_count / total if total else 0.0,
            "fixed_failures": fixed,
            "spoiled_successes": spoiled,
            "false_completions": false_completion,
            "false_rejections": false_rejection,
            "false_completion_rate": false_completion / total if total else 0.0,
            "cost_total_usd": cost_total,
            "cost_per_confirmed_success_usd": cost_total / success_count if success_count else None,
            "wall_median_seconds": statistics.median(wall_times) if wall_times else 0.0,
            "wall_p95_seconds": _percentile(wall_times, 0.95) if wall_times else 0.0,
            "delivered_remarks": sum(int(row.get("delivered_remarks", 0)) for row in rows),
            "changed_strategy_remarks": sum(int(row.get("changed_strategy_remarks", 0)) for row in rows),
            "truncations": truncated,
            "truncation_rate": truncated / total if total else 0.0,
            "timeouts": timeout,
            "cancellations": cancelled,
            "refusals": refused,
            "timeout_rate": timeout / total if total else 0.0,
            "cancellation_rate": cancelled / total if total else 0.0,
            "refusal_rate": refused / total if total else 0.0,
            "judge_calls": judge_calls,
            "extraction_calls": extraction_calls,
            "decisions_calls": decisions_calls,
            "extra_turns": extra_turns,
        }
    return result


def _percentile(sorted_values: list[float], quantile: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    position = (len(sorted_values) - 1) * quantile
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return float(sorted_values[lower])
    weight = position - lower
    return float(sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight)


def paired_analysis(records: list[dict], arm_a: str = "A", arm_b: str = "C", seed: int = 20261214, bootstrap: int = 2000) -> dict:
    """Paired analysis on independently confirmed outcomes for the same tasks."""
    check_record_population(records)
    left = {row["task_id"]: row for row in records if row["arm"] == arm_a}
    right = {row["task_id"]: row for row in records if row["arm"] == arm_b}
    task_ids = sorted(set(left) & set(right))
    if not task_ids:
        return {"tasks": 0, "error": "no paired tasks"}
    outcomes = [
        (bool(left[task_id].get("success")), bool(right[task_id].get("success")))
        for task_id in task_ids
    ]
    a_success = sum(a for a, _ in outcomes)
    b_success = sum(b for _, b in outcomes)
    a_only = sum(1 for a, b in outcomes if a and not b)
    b_only = sum(1 for a, b in outcomes if b and not a)
    both = sum(1 for a, b in outcomes if a and b)
    neither = sum(1 for a, b in outcomes if not a and not b)
    discordant = a_only + b_only
    if discordant == 0:
        p_value = 1.0
    else:
        tail = sum(math.comb(discordant, index) for index in range(0, min(a_only, b_only) + 1))
        p_value = min(1.0, 2 * tail / (2 ** discordant))
    deltas = []
    rng = random.Random(seed)
    for _ in range(bootstrap):
        sample = [outcomes[rng.randrange(len(outcomes))] for _ in outcomes]
        deltas.append(sum(b for _, b in sample) / len(sample) - sum(a for a, _ in sample) / len(sample))
    deltas.sort()
    lower = deltas[max(0, int(0.025 * len(deltas)) - 1)]
    upper = deltas[min(len(deltas) - 1, int(0.975 * len(deltas)))]
    return {
        "arm_a": arm_a,
        "arm_b": arm_b,
        "tasks": len(task_ids),
        "a_successes": a_success,
        "b_successes": b_success,
        "a_rate": a_success / len(task_ids),
        "b_rate": b_success / len(task_ids),
        "risk_difference": (b_success - a_success) / len(task_ids),
        "mcnemar": {
            "both": both, "neither": neither, "a_only": a_only, "b_only": b_only,
            "discordant": discordant, "exact_two_sided_p": p_value,
        },
        "bootstrap_ci95": [lower, upper],
    }


def estimate_sample_size(effect: float = 0.05, discordance: float = 0.25, alpha: float = 0.05, power: float = 0.8) -> dict:
    """Paired-proportion sample size (Fleiss/McNemar normal approximation).

    `effect` is the absolute risk difference (e.g. 0.05 = +5 percentage points),
    `discordance` is p01 + p10 from the pilot. Recompute after the pilot using
    the observed discordant rate; use the largest result for the main sample.
    """
    if effect <= 0 or effect >= 1:
        raise ValueError("effect must be between 0 and 1")
    if discordance <= 0 or discordance >= 1:
        raise ValueError("discordance must be between 0 and 1")
    normal = statistics.NormalDist()
    z_alpha = normal.inv_cdf(1 - alpha / 2)
    z_power = normal.inv_cdf(power)
    if discordance < effect ** 2:
        raise ValueError("discordance must be at least effect^2 for this approximation")
    n = ((z_alpha * math.sqrt(discordance) + z_power * math.sqrt(discordance - effect ** 2)) ** 2) / (effect ** 2)
    return {
        "effect_pp": effect * 100,
        "discordance": discordance,
        "alpha": alpha,
        "power": power,
        "n_per_arm": int(math.ceil(n)),
        "total_runs_for_two_arms": int(math.ceil(n)) * 2,
    }


def sample_size_table(effect: float = 0.05) -> list[dict]:
    return [estimate_sample_size(effect=effect, discordance=value) for value in (0.10, 0.20, 0.25, 0.30)]


def pilot_estimate(manifest: dict, arms: int = len(ARMS)) -> dict:
    """Rough planning envelope; not a bill or a measured result."""
    tasks = len(manifest["tasks"])
    total_runs = tasks * arms
    budget = manifest["experiment"]["budget"]
    # Illustrative mid-point usage assumptions, clearly labeled as planning
    # assumptions; the dry run records zero paid spend.
    worker_in = 45_000
    worker_out = 3_000
    judge_calls = 4
    judge_in = 2_000
    judge_out = 250
    per_run = estimate_record_cost({
        "worker_tokens_in": worker_in, "worker_tokens_out": worker_out,
        "judge_tokens_in": judge_in * judge_calls, "judge_tokens_out": judge_out * judge_calls,
        "judge_calls": judge_calls,
    })
    return {
        "tasks": tasks,
        "arms": arms,
        "total_runs": total_runs,
        "per_task_budget": budget,
        "assumptions": {
            "worker_tokens_in": worker_in, "worker_tokens_out": worker_out,
            "judge_calls": judge_calls, "judge_tokens_in_per_call": judge_in,
            "judge_tokens_out_per_call": judge_out,
            "prices": DEFAULT_PRICES,
            "note": "Illustrative planning envelope only; replace with pilot usage and real invoice rates.",
        },
        "estimated_cost_usd": round(per_run * total_runs, 2),
        "estimated_cost_per_confirmed_success_usd_if_50pct": round(per_run * total_runs / (total_runs * 0.5), 2),
        "wall_clock_hours_serial_if_90s_per_run": round(total_runs * 90 / 3600, 2),
        "wall_clock_hours_parallel_4_workers_if_90s_per_run": round(total_runs * 90 / 3600 / 4, 2),
        "max_budget_wall_hours_serial": round(total_runs * budget["max_wall_seconds"] / 3600, 2),
    }


def _scripted_worker_artifact(task: dict, attempt: int) -> dict:
    """Deterministic local stand-in for a worker; no model or network call.

    For dev fixtures the first attempt leaves the starter code (a scripted
    incomplete attempt) and a retry applies the reference fix. GUI/research
    scripted answers use the reference state/answer on the first attempt.
    """
    category = task["category"]
    if category == "dev":
        files = task["fixture"]["reference_files"] if attempt > 0 else task["fixture"]["files"]
        return {"kind": "dev", "files": dict(files)}
    if category == "gui":
        state = task["fixture"]["reference_final_state"]
        return {"kind": "gui", "state": copy.deepcopy(state)}
    if category == "research":
        return {"kind": "research", "answer": task.get("reference_answer", "")}
    return {"kind": category}


def _local_check_artifact(task: dict, artifact: dict) -> bool:
    category = task["category"]
    if category == "dev":
        return _run_hidden_tests(task, artifact["files"])["returncode"] == 0
    if category == "gui":
        return len(gui_check_failures(artifact["state"], task["artifact_checks"])) == 0
    if category == "research":
        answer = artifact.get("answer", "").lower()
        return all(point.lower() in answer for point in task["oracle"]["key_points"])
    return False


def run_local_arm_task(task: dict, arm_config: dict) -> dict:
    """Execute one arm's local completion pipeline on a scripted worker.

    This is the runnable dry-run path: it runs real local checks/oracles and
    the configured deterministic-check/retry policy for each arm, but uses a
    scripted worker instead of a paid model. Paid execution stays disabled
    until an explicit budget and benchmark approval.
    """
    started = time.perf_counter()
    attempt = 0
    check_calls = 0
    extra_turns = 0
    local_ok = None
    artifact = _scripted_worker_artifact(task, attempt)
    if arm_config.get("deterministic_local_check"):
        local_ok = _local_check_artifact(task, artifact)
        check_calls += 1
        if not local_ok and arm_config.get("max_continuation", 0) >= 1:
            # The single bounded continuation retries once with attempt=1.
            attempt = 1
            extra_turns = 1
            artifact = _scripted_worker_artifact(task, attempt)
            local_ok = _local_check_artifact(task, artifact)
            check_calls += 1
    oracle_ok = _local_check_artifact(task, artifact)
    claimed_success = local_ok if arm_config.get("deterministic_local_check") else True
    wall_seconds = time.perf_counter() - started
    return {
        "arm": arm_config["arm"],
        "task_id": task["id"],
        "category": task["category"],
        "scripted_worker": True,
        "purpose": "harness_smoke_test",
        "paid": False,
        "dry_run": True,
        "success": bool(oracle_ok),
        "claimed_success": bool(claimed_success),
        "worker_attempts": attempt + 1,
        "extra_turns": extra_turns,
        "local_check_calls": check_calls,
        "judge_calls": 0,
        "extraction_calls": 0,
        "decisions_calls": 0,
        "delivered_remarks": 0,
        "changed_strategy_remarks": 0,
        "timeout": False,
        "cancelled": False,
        "refused": False,
        "truncated": False,
        "wall_seconds": round(wall_seconds, 4),
        "cost_usd": 0.0,
        "arm_config": {
            "workflow_mode": arm_config.get("workflow_mode"),
            "experimental_review": arm_config.get("experimental_review"),
            "deterministic_local_check": arm_config.get("deterministic_local_check"),
            "max_continuation": arm_config.get("max_continuation"),
        },
    }


def dry_run(manifest: dict, task_ids: list[str] | None = None, out_path: Path | None = None) -> dict:
    """Validate 1-2 local task oracles and exercise all five arm pipelines."""
    tasks_by_id = {task["id"]: task for task in manifest["tasks"]}
    selected_ids = task_ids or ["dev-01", "gui-01"]
    missing = [task_id for task_id in selected_ids if task_id not in tasks_by_id]
    if missing:
        raise ValueError(f"unknown task ids: {missing}")
    if len(selected_ids) > 2:
        raise ValueError("dry-run is limited to 1-2 tasks; do not start a mass run")
    validations = [validate_task_oracle(tasks_by_id[task_id]) for task_id in selected_ids]
    seed = manifest["experiment"].get("randomization_seed", 0)
    order = [task_id for task_id in randomized_order(manifest["tasks"], seed) if task_id in selected_ids]
    records = []
    for arm in ARMS:
        config = arm_runtime_config(manifest["experiment"], arm)
        for task_id in order:
            records.append(run_local_arm_task(tasks_by_id[task_id], config))
    baseline = {row["task_id"]: row["success"] for row in records if row["arm"] == "A"}
    for row in records:
        row["baseline_success"] = baseline[row["task_id"]]
    report = {
        "schema": "jev-eval-dry-run/2",
        "dry_run": True,
        "paid": False,
        "task_ids": selected_ids,
        "randomized_order": order,
        "scripted_worker": True,
        "purpose": "harness_smoke_test",
        "oracle_validations": validations,
        "records": records,
        "metrics": compute_metrics(records),
        "paired_demo": paired_analysis(records, "A", "C"),
        "paired_c_vs_e": paired_analysis(records, "E", "C"),  # risk difference C minus E
        "sample_size_table": sample_size_table(0.05),
        "pilot_estimate": pilot_estimate(manifest),
        "note": (
            "Local harness execution only: a deterministic scripted worker (starter code on the "
            "first attempt for dev fixtures, reference fix on the single allowed retry) exercises "
            "the A/B/C/D/E local check and retry paths. No model, network, or paid call was made; "
            "these numbers validate the harness, not agent efficacy."
        ),
    }
    if out_path is not None:
        Path(out_path).write_text(json.dumps(report, indent=2) + "\n")
    return report

def ce_plan(manifest: dict, task_ids: list[str]) -> dict:
    """Select a bounded comparison without executing a worker."""
    summary = validate_manifest(manifest)
    if not summary["valid"]:
        raise ValueError(str(summary["errors"]))
    tasks = {task["id"]: task for task in manifest["tasks"]}
    if not (5 <= len(task_ids) <= 6 and len(set(task_ids)) == len(task_ids)
            and all(key in tasks and Path(key).name == key and key != ".." for key in task_ids)):
        raise ValueError("specify 5-6 distinct known task IDs via --tasks")
    experiment = manifest["experiment"]
    configs = {arm: arm_runtime_config(experiment, arm) for arm in ("E", "C")}
    c = configs["C"]
    if not (c["mode"] == "enforce" and c["workflow_mode"] == "experimental-review"
            and c["automatic_diagnostics"] is True and c["experimental_review"] is True
            and c["deterministic_local_check"] is True and c["max_continuation"] == 1):
        raise ValueError("C must allow one retry with experimental review")
    if any(tasks[key]["budget"] != experiment["budget"] for key in task_ids):
        raise ValueError("task budgets differ from experiment")
    return {"planning_only": True, "task_ids": task_ids, "arms": configs, "runs": 2 * len(task_ids)}


def analyze_ce(directory: Path, plan: dict) -> dict:
    """Read <task>/<arm>/result.json and each C run's own verdicts.jsonl."""
    if __package__:
        from . import summarize
    else:
        import summarize

    rows = []
    funnel = Counter()
    discordant = []
    missing_funnel = []
    tokens = ("worker_tokens_in", "worker_tokens_out", "judge_tokens_in", "judge_tokens_out")
    for key in plan["task_ids"]:
        outcomes = {}
        for arm in plan["arms"]:
            run = directory / key / arm
            path = run / "result.json"
            row = json.loads(path.read_text())
            if (row.get("task_id") != key or row.get("arm") != arm
                    or row.get("scripted_worker") is not False or row.get("dry_run")
                    or any(type(row.get(k)) is not bool for k in ("success", "claimed_success"))
                    or any(type(row.get(k)) is not int or row[k] < 0 for k in tokens)
                    or any(type(row.get(k)) not in (int, float) or not math.isfinite(row[k]) or row[k] < 0
                           for k in ("cost_usd", "wall_seconds"))):
                raise ValueError(f"invalid or incomplete measured result: {path}")
            rows.append(row)
            outcomes[arm] = row["success"]
            if arm == "C":
                counts = summarize.verdicts(run / "verdicts.jsonl")
                if not counts.get("evidence_funnel/tasks"):
                    missing_funnel.append(key)
                funnel.update({k: v for k, v in counts.items()
                               if k.startswith(("evidence_funnel/", "acceptance_funnel/"))})
        if outcomes["E"] != outcomes["C"]:
            discordant.append({"task_id": key, **outcomes})
    metrics = compute_metrics(rows)
    for arm, totals in metrics.items():
        totals.update({k: sum(row[k] for row in rows if row["arm"] == arm)
                       for k in (*tokens, "wall_seconds")})
    metrics["C"].update(funnel)
    return {"paired_c_vs_e": paired_analysis(rows, "E", "C"), "metrics": metrics,
            "discordant": discordant, "c_without_funnel": missing_funnel}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--validate-manifest", action="store_true")
    parser.add_argument("--validate-oracles", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--tasks", default="", help="comma-separated task IDs")
    ce = parser.add_mutually_exclusive_group()
    ce.add_argument("--plan-ce", action="store_true", help="print offline E/C plan for 5-6 explicit tasks")
    ce.add_argument("--analyze-ce", type=Path, metavar="DIR",
                    help="read TASK/ARM/result.json and TASK/C/verdicts.jsonl for 5-6 explicit tasks")
    parser.add_argument("--out", type=Path, default=DEFAULT_DRY_RUN_OUT)
    parser.add_argument("--allow-paid", action="store_true",
                        help="paid pilot is intentionally disabled pending budget approval")
    parser.add_argument("--stats-demo", action="store_true")
    args = parser.parse_args(argv)
    manifest = load_manifest(args.manifest)
    if args.allow_paid:
        print("Refusing paid pilot: benchmark composition and budget need explicit approval. "
              "Run --dry-run or --validate-oracles locally instead.", file=sys.stderr)
        return 2
    if args.plan_ce or args.analyze_ce:
        if (args.dry_run or args.validate_manifest or args.validate_oracles
                or args.stats_demo or args.out != DEFAULT_DRY_RUN_OUT):
            parser.error("C/E planning and analysis are standalone and write only to stdout")
        try:
            plan = ce_plan(manifest, args.tasks.split(","))
            print(json.dumps(analyze_ce(args.analyze_ce, plan) if args.analyze_ce else plan, indent=2))
        except (OSError, ValueError, KeyError) as error:
            parser.error(str(error))
        return 0
    if args.validate_manifest:
        summary = validate_manifest(manifest)
        print(json.dumps(summary, indent=2))
        if not summary["valid"]:
            return 1
    if args.validate_oracles:
        summary = validate_all_oracles(manifest)
        print(json.dumps({"valid": summary["valid"], "failed": summary["failed"],
                          "tasks": len(summary["results"])}, indent=2))
        if not summary["valid"]:
            return 1
    if args.stats_demo:
        print(json.dumps({
            "sample_size": sample_size_table(0.05),
            "pilot_estimate": pilot_estimate(manifest),
        }, indent=2))
    if args.dry_run:
        summary = validate_manifest(manifest)
        if not summary["valid"]:
            print(json.dumps(summary, indent=2), file=sys.stderr)
            return 1
        task_ids = [item for item in args.tasks.split(",") if item] or None
        report = dry_run(manifest, task_ids, args.out)
        print(json.dumps({
            "dry_run": True,
            "paid": False,
            "task_ids": report["task_ids"],
            "scripted_worker": True,
            "purpose": report["purpose"],
            "oracle_validations": report["oracle_validations"],
            "smoke_test_arm_success": {arm: report["metrics"][arm]["confirmed_success_rate"] for arm in report["metrics"]},
            "out": str(args.out),
            "pilot_estimate": report["pilot_estimate"],
        }, indent=2))
    if not any((args.validate_manifest, args.validate_oracles, args.dry_run, args.stats_demo)):
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
