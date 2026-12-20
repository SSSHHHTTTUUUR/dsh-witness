"""Tests for research/summarize.py lifecycle counters."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

MODULE_PATH = Path(__file__).with_name("summarize.py")
SPEC = importlib.util.spec_from_file_location("summarize_under_test", MODULE_PATH)
summarize = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(summarize)

INFRASTRUCTURE_CODES = (
    "AUTH",
    "MISSING_CREDENTIAL",
    "SERVER",
    "TIMEOUT",
    "TRANSPORT",
    "STREAM_CLOSED",
    "RATE_LIMIT",
    "EMPTY_RESPONSE",
    "HTTP_401",
    "HTTP_503",
)
OTHER_ERROR_CODES = ("PI_AI_ERROR", "INVALID_REQUEST", "UNKNOWN")


class TurnEndClassificationTests(unittest.TestCase):
    def assertCounters(self, reason, expected):
        self.assertEqual(summarize.classify_turn_end({"reason": reason}), expected)

    def test_completed_is_a_lifecycle_count(self):
        self.assertCounters({"kind": "completed"}, ("completed",))

    def test_aborted_user(self):
        self.assertCounters(
            {"kind": "aborted", "reason": {"kind": "user"}},
            ("aborted", "abort_user"),
        )

    def test_aborted_other(self):
        for nested in ({"kind": "disposed"}, {"kind": "timeout"}, {}, None):
            with self.subTest(nested=nested):
                reason = {"kind": "aborted", "reason": nested}
                if nested is None:
                    del reason["reason"]
                self.assertCounters(reason, ("aborted", "abort_other"))

    def test_error_infrastructure(self):
        for code in INFRASTRUCTURE_CODES:
            with self.subTest(code=code):
                reason = {"kind": "error", "error": {"code": code, "message": "hidden"}}
                self.assertCounters(reason, ("error", "error_infrastructure"))

    def test_error_infrastructure_ignores_status(self):
        reason = {
            "kind": "error",
            "error": {"code": "TIMEOUT", "message": "hidden"},
            "status": 504,
        }
        self.assertCounters(reason, ("error", "error_infrastructure"))

    def test_error_other(self):
        for code in OTHER_ERROR_CODES:
            with self.subTest(code=code):
                reason = {"kind": "error", "error": {"code": code, "message": "hidden"}}
                self.assertCounters(reason, ("error", "error_other"))
        self.assertCounters(
            {"kind": "error", "error": {"message": "hidden"}},
            ("error", "error_other"),
        )
        self.assertCounters({"kind": "error"}, ("error", "error_other"))

    def test_unknown_turn_end_is_ignored(self):
        self.assertCounters({"kind": "unknown"}, ())
        self.assertEqual(summarize.classify_turn_end({}), ())

    def test_blocked_token_limit_interrupted_and_forked_are_counted(self):
        for reason, expected in (
            ({"kind": "blocked"}, ("blocked",)),
            ({"kind": "max-tokens"}, ("max_tokens",)),
            ({"kind": "interrupted"}, ("interrupted",)),
            ({"kind": "forked"}, ("forked",)),
        ):
            with self.subTest(reason=reason):
                self.assertCounters(reason, expected)

    def test_module_docstring_marks_completed_as_lifecycle(self):
        self.assertIn("lifecycle", summarize.__doc__)


class SessionsIntegrationTests(unittest.TestCase):
    def test_sessions_uses_the_shared_classification(self):
        events = [
            {"type": "session", "data": {}},
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
            {
                "type": "turn/end",
                "data": {"reason": {"kind": "aborted", "reason": {"kind": "user"}}},
            },
            {
                "type": "turn/end",
                "data": {"reason": {"kind": "aborted", "reason": {"kind": "disposed"}}},
            },
            {"type": "turn/end", "data": {"reason": {"kind": "aborted"}}},
            {
                "type": "turn/end",
                "data": {
                    "reason": {
                        "kind": "error",
                        "error": {"code": "HTTP_500", "message": "hidden"},
                        "status": 500,
                    }
                },
            },
            {
                "type": "turn/end",
                "data": {
                    "reason": {
                        "kind": "error",
                        "error": {"code": "PI_AI_ERROR", "message": "hidden"},
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "error"}}},
            {"type": "turn/end", "data": {"reason": {"kind": "blocked"}}},
            {"type": "turn/end", "data": {"reason": {"kind": "max-tokens"}}},
            {"type": "turn/end", "data": {"reason": {"kind": "interrupted"}}},
            {"type": "turn/end", "data": {"reason": {"kind": "forked"}}},
        ]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(json.dumps(event).encode() + b"\n" for event in events)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "journal.zstd").write_bytes(b"")
            with mock.patch.object(summarize.subprocess, "Popen", FakePopen):
                counts = summarize.sessions(root)

        self.assertEqual(counts["journals"], 1)
        self.assertEqual(counts["completed"], 1)
        self.assertEqual(counts["aborted"], 3)
        self.assertEqual(counts["abort_user"], 1)
        self.assertEqual(counts["abort_other"], 2)
        self.assertEqual(counts["error"], 3)
        self.assertEqual(counts["error_infrastructure"], 1)
        self.assertEqual(counts["error_other"], 2)
        self.assertEqual(counts["blocked"], 1)
        self.assertEqual(counts["max_tokens"], 1)
        self.assertEqual(counts["interrupted"], 1)
        self.assertEqual(counts["forked"], 1)
        self.assertNotIn("completed_with_edit", counts)

    def test_sessions_counts_completed_edits_and_check_patterns(self):
        events = [
            {"type": "session", "data": {}},
            {"type": "turn/start", "data": {}},
            {
                "type": "tool/call",
                "data": {
                    "callId": "edit-1",
                    "name": "edit",
                    "arguments": {"file_path": "docs/audit.md"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "edit-1",
                        "isError": False,
                        "content": "edited",
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
            {"type": "turn/start", "data": {}},
            {
                "type": "tool/call",
                "data": {
                    "callId": "edit-2",
                    "name": "edit",
                    "arguments": {"file_path": "docs/audit.md"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "edit-2",
                        "isError": False,
                        "content": "edited",
                    }
                },
            },
            {
                "type": "tool/call",
                "data": {
                    "callId": "check-1",
                    "name": "bash",
                    "arguments": {"command": "cargo test"},
                },
            },
            {
                "type": "tool/result",
                "data": {
                    "message": {
                        "toolCallId": "check-1",
                        "isError": False,
                        "content": "ok",
                    }
                },
            },
            {"type": "turn/end", "data": {"reason": {"kind": "completed"}}},
        ]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(json.dumps(event).encode() + b"\n" for event in events)

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "journal.zstd").write_bytes(b"")
            with mock.patch.object(summarize.subprocess, "Popen", FakePopen):
                counts = summarize.sessions(root)

        self.assertEqual(counts["journals"], 1)
        self.assertEqual(counts["completed"], 2)
        self.assertEqual(counts["completed_with_edit"], 2)
        self.assertEqual(counts["completed_with_edit_and_check_pattern"], 1)


class VerdictAggregationTests(unittest.TestCase):
    def write_rows(self, directory, rows):
        path = Path(directory) / "verdicts.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return path

    def test_course_check_spellings_share_one_counter(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_rows(directory, [
                {"checkpoint": "course-check", "choice": "aligned", "reasoning_effort": "max"},
                {"checkpoint": "course_check", "choice": "misaligned"},
                {"checkpoint": "course_check", "action": "uncertain"},
                {"checkpoint": "course-check", "action": "unavailable"},
            ])
            counts = summarize.verdicts(path)
        self.assertEqual(counts["course-check/aligned"], 1)
        self.assertEqual(counts["course-check/misaligned"], 1)
        self.assertEqual(counts["course-check/uncertain"], 1)
        self.assertEqual(counts["course-check/unavailable"], 1)
        self.assertEqual(counts["max_effort_rows"], 1)

    def test_diagnostic_outcomes_are_differentiated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_rows(directory, [
                {"hook": "diagnostic", "checkpoint": "acceptance", "action": status}
                for status in ("verified", "failed", "unverified", "not_applicable", "unavailable", "stale")
            ])
            counts = summarize.verdicts(path)
        self.assertEqual(counts["diagnostics"], 6)
        self.assertEqual(counts["diagnostic_outcome/verified"], 1)
        self.assertEqual(counts["diagnostic_outcome/unverified"], 1)
        self.assertEqual(counts["diagnostic/acceptance/stale"], 1)

    def test_segment_counts_require_known_labels(self):
        def row(label):
            return {"hook": "diagnostic-trace", "checkpoint": "evidence_segments",
                    "detail": "detail=" + json.dumps({label: 2})}

        with tempfile.TemporaryDirectory() as directory:
            counts = summarize.verdicts(self.write_rows(directory, [row("test.masked_exit"), row("private")]))
        self.assertEqual(counts["evidence_segments/test.masked_exit"], 2)
        self.assertEqual(counts["evidence_segments/invalid"], 1)
        self.assertNotIn("private", str(counts))

    def test_funnel_counts_latest_task_snapshot_and_all_attempts(self):
        def row(seq, **extra):
            values = dict(tool_results=5, eligible=4, recorded=3, current=2, selected=1,
                          cited=1, dropped_non_proof=1, dropped_aborted=1,
                          invalidated_stale=1, evicted_budget=1)
            values.update(extra)
            return {"hook": "diagnostic-trace", "checkpoint": "evidence_funnel",
                    "diagnostic_id": f"diag-abc123456789-{seq}",
                    "detail": "event=evidence_funnel kind=acceptance trigger=tool_call reason= detail="
                              + json.dumps(values)}

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_rows(directory, [
                row(3, seg_test=2), row(2, cited=0), row(4, secret="private"), row(5, cited=-1),
                row(6, dropped_masked_exit=True),
            ])
            counts = summarize.verdicts(path)
        self.assertEqual(counts["evidence_funnel/acceptances"], 2)
        self.assertEqual(counts["evidence_funnel/tasks"], 1)
        self.assertEqual(counts["evidence_funnel/seg_test"], 2)
        self.assertEqual(counts["evidence_funnel/tool_results"], 5)
        self.assertEqual(counts["evidence_funnel/cited"], 1)
        self.assertEqual(counts["acceptance_funnel/selected"], 2)
        self.assertEqual(counts["evidence_funnel/invalid"], 3)
        self.assertNotIn("private", str(counts))
        self.assertEqual(counts["evidence_funnel/dropped_masked_exit"], 0)
        with tempfile.TemporaryDirectory() as directory:
            current = row(4, dropped_non_proof=0, dropped_masked_exit=1,
                          dropped_before_write=2, additional_checks=2)
            legacy = dict(row(1), diagnostic_id="diag-123456789abc-1")
            counts = summarize.verdicts(self.write_rows(directory, [current, row(3), legacy]))
        self.assertEqual(counts["evidence_funnel/tasks"], 2)
        self.assertEqual(counts["evidence_funnel/dropped_masked_exit"], 1)
        self.assertEqual(counts["evidence_funnel/dropped_non_proof"], 1)
        self.assertEqual(counts["evidence_funnel/dropped_before_write"], 2)
        self.assertEqual(counts["evidence_funnel/additional_checks"], 2)

    def test_diagnostic_trace_lifecycle_events_are_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_rows(directory, [
                {"hook": "diagnostic-trace", "checkpoint": "notice_set", "action": "plan-review"},
                {"hook": "diagnostic-trace", "checkpoint": "notice_delivered", "action": "acceptance"},
                {"hook": "diagnostic-trace", "checkpoint": "notice_delivered", "action": "acceptance"},
                {"hook": "diagnostic-trace", "checkpoint": "next_step", "action": "plan-review"},
            ])
            counts = summarize.verdicts(path)
        self.assertEqual(counts["diagnostic_traces"], 4)
        self.assertEqual(counts["diagnostic_trace/notice-delivered"], 2)
        self.assertEqual(counts["diagnostic_trace/next-step/plan-review"], 1)
        self.assertEqual(counts.get("diagnostics", 0), 0)

    def test_interrupted_session_accounts_for_unfinished_edits(self):
        events = [
            {"type": "session", "data": {}},
            {"type": "turn/start", "data": {}},
            {"type": "tool/call", "data": {"callId": "e1", "name": "edit", "arguments": {"file_path": "x"}}},
            {"type": "tool/result", "data": {"message": {"toolCallId": "e1", "isError": False, "content": "ok"}}},
            {"type": "turn/end", "data": {"reason": {"kind": "interrupted"}}},
        ]

        class FakePopen:
            def __init__(self, *args, **kwargs):
                self.stdout = iter(json.dumps(event).encode() + b"\n" for event in events)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def wait(self):
                return 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "journal.zstd").write_bytes(b"")
            with mock.patch.object(summarize.subprocess, "Popen", FakePopen):
                counts = summarize.sessions(root)
        self.assertEqual(counts["interrupted"], 1)
        self.assertEqual(counts["unfinished_with_edit"], 1)
        self.assertNotIn("completed_with_edit", counts)


if __name__ == "__main__":
    unittest.main()
