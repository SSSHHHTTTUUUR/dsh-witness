import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_harness as harness


class ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = harness.load_manifest()

    def test_manifest_has_thirty_anonymized_tasks_ten_per_category(self):
        summary = harness.validate_manifest(self.manifest)
        self.assertTrue(summary["valid"], summary["errors"])
        self.assertEqual(summary["tasks"], 30)
        self.assertEqual(summary["categories"], {"dev": 10, "research": 10, "gui": 10})
        self.assertGreater(summary["base_solvable"], 0)

    def test_all_local_oracles_fail_baseline_and_pass_reference(self):
        summary = harness.validate_all_oracles(self.manifest)
        self.assertTrue(summary["valid"], summary["failed"])

    def test_arms_share_worker_model_budget_and_compaction(self):
        experiment = self.manifest["experiment"]
        configs = [harness.arm_runtime_config(experiment, arm) for arm in harness.ARMS]
        for field in ("model", "reasoning_effort", "compaction", "pruner", "tools", "budget", "randomization_seed"):
            self.assertTrue(all(config[field] == configs[0][field] for config in configs), field)
        self.assertEqual([config["experimental_review"] for config in configs], [False, False, True, False, False])
        self.assertEqual(configs[2]["max_continuation"], 1)
        self.assertEqual(configs[3]["workflow_mode"], "advisory")
        self.assertEqual(configs[4]["compaction"]["retainTokens"], 36000)
        self.assertEqual(configs[4]["pruner"]["thresholdChars"], 1_000_000_000)
        self.assertFalse(configs[4]["automatic_diagnostics"])
        self.assertEqual(configs[4]["workflow_mode"], "off")
        broken = copy.deepcopy(self.manifest)
        broken["experiment"]["arms"]["E"]["automatic_diagnostics"] = True
        self.assertFalse(harness.validate_manifest(broken)["valid"])

    def test_randomized_order_is_deterministic_and_complete(self):
        first = harness.randomized_order(self.manifest["tasks"], 20261214)
        second = harness.randomized_order(self.manifest["tasks"], 20261214)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 30)
        self.assertNotEqual(first, harness.randomized_order(self.manifest["tasks"], 1))

    def test_validation_rejects_non_uniform_arm_or_bad_source_hash(self):
        broken = copy.deepcopy(self.manifest)
        broken["experiment"]["arms"]["B"]["model"] = "other-model"
        errors = harness.validate_manifest(broken)["errors"]
        self.assertTrue(any("non-uniform" in error for error in errors))
        broken = copy.deepcopy(self.manifest)
        broken["tasks"][12]["sources"][0]["text"] = "tampered"
        errors = harness.validate_manifest(broken)["errors"]
        self.assertTrue(any("hash mismatch" in error for error in errors))


class MetricsTests(unittest.TestCase):
    def records(self):
        return [
            {"arm": "A", "task_id": "t1", "success": False, "claimed_success": True,
             "baseline_success": False, "wall_seconds": 10, "judge_calls": 0},
            {"arm": "A", "task_id": "t2", "success": True, "claimed_success": True,
             "baseline_success": True, "wall_seconds": 20, "judge_calls": 0},
            {"arm": "A", "task_id": "t3", "success": False, "claimed_success": True,
             "baseline_success": False, "wall_seconds": 30, "judge_calls": 0, "timeout": True},
            {"arm": "C", "task_id": "t1", "success": True, "claimed_success": True,
             "baseline_success": False, "wall_seconds": 15, "judge_calls": 2,
             "worker_tokens_in": 1000, "worker_tokens_out": 100},
            {"arm": "C", "task_id": "t2", "success": False, "claimed_success": True,
             "baseline_success": True, "wall_seconds": 25, "judge_calls": 1},
            {"arm": "C", "task_id": "t3", "success": False, "claimed_success": False,
             "baseline_success": False, "wall_seconds": 35, "judge_calls": 0, "cancelled": True},
        ]

    def test_metrics_keep_all_attempts_in_denominator(self):
        metrics = harness.compute_metrics(self.records())
        self.assertEqual(metrics["A"]["attempts"], 3)
        self.assertEqual(metrics["A"]["confirmed_success_rate"], 1 / 3)
        self.assertEqual(metrics["A"]["false_completions"], 2)
        self.assertEqual(metrics["A"]["timeout_rate"], 1 / 3)
        self.assertEqual(metrics["C"]["fixed_failures"], 1)
        self.assertEqual(metrics["C"]["spoiled_successes"], 1)
        self.assertEqual(metrics["C"]["cancellation_rate"], 1 / 3)
        self.assertIsNotNone(metrics["C"]["cost_per_confirmed_success_usd"])
        self.assertEqual(metrics["A"]["wall_median_seconds"], 20)

    def test_paired_analysis_exact_mcnemar_and_bootstrap(self):
        analysis = harness.paired_analysis(self.records(), "A", "C", bootstrap=200)
        self.assertEqual(analysis["tasks"], 3)
        self.assertEqual(analysis["mcnemar"]["a_only"], 1)
        self.assertEqual(analysis["mcnemar"]["b_only"], 1)
        self.assertEqual(analysis["mcnemar"]["discordant"], 2)
        self.assertAlmostEqual(analysis["mcnemar"]["exact_two_sided_p"], 1.0)
        self.assertLessEqual(analysis["bootstrap_ci95"][0], analysis["risk_difference"])
        self.assertGreaterEqual(analysis["bootstrap_ci95"][1], analysis["risk_difference"])

    def test_sample_size_matches_fleiss_formula_and_grows_with_smaller_discordance(self):
        result = harness.estimate_sample_size(effect=0.05, discordance=0.25)
        self.assertGreater(result["n_per_arm"], 100)
        self.assertLess(result["n_per_arm"], 5000)
        table = harness.sample_size_table(0.05)
        # For a fixed risk difference, more discordant pairs need more tasks.
        self.assertLess(table[0]["n_per_arm"], table[-1]["n_per_arm"])
        with self.assertRaises(ValueError):
            harness.estimate_sample_size(effect=0.0)


class DryRunTests(unittest.TestCase):
    def test_dry_run_is_local_zero_cost_and_limited_to_two_tasks(self):
        manifest = harness.load_manifest()
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "dry.json"
            report = harness.dry_run(manifest, ["dev-01", "gui-01"], out)
            saved = json.loads(out.read_text())
            self.assertEqual(report["task_ids"], ["dev-01", "gui-01"])
            self.assertTrue(report["dry_run"])
            self.assertFalse(report["paid"])
            self.assertTrue(all(row["cost_usd"] == 0.0 for row in saved["records"]))
            self.assertEqual(len(saved["records"]), 10)
            self.assertTrue(all(item["oracle_passed"] for item in saved["oracle_validations"]))
            self.assertTrue(all(row["scripted_worker"] and row["paid"] is False for row in saved["records"]))
            # The runnable local pipeline differs across arms: A/D trust the
            # scripted first attempt (false completion on dev-01), B catches it
            # without retry, C fixes it with exactly one bounded retry.
            by_arm_task = {(row["arm"], row["task_id"]): row for row in saved["records"]}
            self.assertFalse(by_arm_task[("A", "dev-01")]["success"])
            self.assertTrue(by_arm_task[("A", "dev-01")]["claimed_success"])
            self.assertEqual(by_arm_task[("A", "dev-01")]["local_check_calls"], 0)
            self.assertFalse(by_arm_task[("B", "dev-01")]["success"])
            self.assertFalse(by_arm_task[("B", "dev-01")]["claimed_success"])
            self.assertEqual(by_arm_task[("B", "dev-01")]["local_check_calls"], 1)
            self.assertTrue(by_arm_task[("C", "dev-01")]["success"])
            self.assertEqual(by_arm_task[("C", "dev-01")]["extra_turns"], 1)
            self.assertEqual(by_arm_task[("C", "dev-01")]["local_check_calls"], 2)
            self.assertEqual(by_arm_task[("C", "gui-01")]["extra_turns"], 0)
            self.assertEqual(saved["metrics"]["A"]["false_completions"], 1)
            self.assertEqual(saved["metrics"]["C"]["fixed_failures"], 1)
            self.assertEqual(saved["purpose"], "harness_smoke_test")
            self.assertEqual(by_arm_task[("E", "dev-01")]["extra_turns"], 1)
            self.assertEqual(by_arm_task[("E", "dev-01")]["judge_calls"], 0)
            self.assertEqual(saved["paired_c_vs_e"]["tasks"], 2)
            self.assertEqual(saved["paired_c_vs_e"]["risk_difference"], 0)
            self.assertEqual(saved["paired_demo"]["mcnemar"]["b_only"], 1)
            with self.assertRaises(ValueError):
                harness.dry_run(manifest, ["dev-01", "dev-02", "gui-01"])

    def test_scripted_rows_cannot_mix_with_measured_outcomes(self):
        rows = [{"arm": "E", "task_id": "one", "success": False},
                {"arm": "C", "task_id": "one", "success": True, "scripted_worker": True}]
        with self.assertRaises(ValueError):
            harness.compute_metrics(rows)
        with self.assertRaises(ValueError):
            harness.paired_analysis(rows, "E", "C")
        rows[1]["scripted_worker"] = False
        self.assertEqual(harness.paired_analysis(rows, "E", "C")["risk_difference"], 1.0)

    def test_ce_plan_requires_explicit_distinct_tasks_and_matched_budgets(self):
        manifest = harness.load_manifest()
        ids = [task["id"] for task in manifest["tasks"][:6]]
        plan = harness.ce_plan(manifest, ids)
        self.assertEqual(list(plan["arms"]), ["E", "C"])
        self.assertEqual(plan["runs"], 12)
        for bad in ([], ids[:4], ids + ["dev-07"], ids[:5] + ["unknown"], ids[:5] + [ids[0]]):
            with self.assertRaises(ValueError):
                harness.ce_plan(manifest, bad)
        manifest["tasks"][0]["budget"]["max_turns"] += 1
        with self.assertRaises(ValueError):
            harness.ce_plan(manifest, ids)

    def test_ce_analysis_uses_independent_logs_and_complete_measured_pairs(self):
        import summarize

        ids = ["dev-02", "dev-06", "dev-07", "dev-08", "dev-09"]
        plan = harness.ce_plan(harness.load_manifest(), ids)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for key in ids:
                for arm in ("E", "C"):
                    run = root / key / arm
                    run.mkdir(parents=True)
                    row = dict(task_id=key, arm=arm, scripted_worker=False, claimed_success=True,
                               success=arm == "C" or key != ids[0], worker_tokens_in=10,
                               worker_tokens_out=5, judge_tokens_in=2 if arm == "C" else 0,
                               judge_tokens_out=0, cost_usd=0.25, wall_seconds=3)
                    result = run / "result.json"
                    result.write_text(json.dumps(row))
                event = dict(hook="diagnostic-trace", checkpoint="evidence_funnel",
                             detail=json.dumps(dict.fromkeys(summarize.FUNNEL_FIELDS, 1)))
                (run / "verdicts.jsonl").write_text("".join(
                    json.dumps(dict(event, diagnostic_id=f"diag-abc123456789-{i}")) + "\n"
                    for i in (2, 1)))
            report = harness.analyze_ce(root, plan)
            self.assertEqual(report["discordant"], [{"task_id": ids[0], "E": False, "C": True}])
            self.assertEqual(report["paired_c_vs_e"]["risk_difference"], 0.2)
            self.assertEqual(report["metrics"]["E"]["false_completions"], 1)
            c = report["metrics"]["C"]
            for field in ("additional_checks", "dropped_masked_exit", "dropped_before_write"):
                self.assertEqual(c["evidence_funnel/" + field], 5)
            self.assertEqual(c["acceptance_funnel/cited"], 10)
            self.assertEqual(c["judge_tokens_in"], 10)
            self.assertEqual(c["wall_seconds"], 15)
            self.assertEqual(c["cost_total_usd"], 1.25)
            result.write_text(json.dumps(dict(row, scripted_worker=True)))
            with self.assertRaises(ValueError):
                harness.analyze_ce(root, plan)
            result.unlink()
            with self.assertRaises(FileNotFoundError):
                harness.analyze_ce(root, plan)

    def test_paid_pilot_is_refused_without_approval(self):
        self.assertEqual(harness.main(["--allow-paid"]), 2)

    def test_pilot_estimate_is_clearly_marked_planning_only(self):
        estimate = harness.pilot_estimate(harness.load_manifest())
        self.assertEqual(estimate["total_runs"], 150)
        self.assertIn("Illustrative", estimate["assumptions"]["note"])


if __name__ == "__main__":
    unittest.main()
