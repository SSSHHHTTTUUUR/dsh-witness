#!/usr/bin/env python3
"""Build the reproducible, anonymized P3 evaluation manifest (30 tasks).

The manifest is a specification plus small local fixtures. It contains no
personal data, credentials, or captured user journals. The paid A/B/C/D/E pilot
is deliberately not run by this script.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "eval_tasks.json"

COMMON_BUDGET = {
    "max_turns": 30,
    "max_tool_calls": 80,
    "max_judge_calls": 24,
    "max_worker_tokens": 180000,
    "max_wall_seconds": 900,
}

EXPERIMENT = {
    "schema": "jev-eval-experiment/1",
    "model": "deepseek-v4.1-flash",
    "reasoning_effort": "high",
    "pruner": {"thresholdChars": 1_000_000_000, "headChars": 4096, "tailChars": 1024},
    "compaction": {"auto": True, "thresholdRatio": 0.25, "retainTokens": 36000, "maxTokens": 16384},
    "tools": [
        "read", "glob", "grep", "edit", "write", "bash", "todo_write", "present",
        "jev_triage", "jev_requirements", "jev_plan_review", "jev_course_check",
    ],
    "budget": COMMON_BUDGET,
    "randomization_seed": 20261214,
    "arms": {
        "A": {
            "label": "DSH + local enforce policy",
            "mode": "enforce",
            "workflow_mode": "off",
            "automatic_diagnostics": False,
            "experimental_review": False,
            "deterministic_local_check": False,
            "max_continuation": 0,
        },
        "B": {
            "label": "A + deterministic local completion check",
            "mode": "enforce",
            "workflow_mode": "off",
            "automatic_diagnostics": False,
            "experimental_review": False,
            "deterministic_local_check": True,
            "max_continuation": 0,
        },
        "C": {
            "label": "B + experimental-review (local checks first, Jev residual, 1 bounded retry)",
            "mode": "enforce",
            "workflow_mode": "experimental-review",
            "automatic_diagnostics": True,
            "experimental_review": True,
            "deterministic_local_check": True,
            "max_continuation": 1,
        },
        "D": {
            "label": "current full automatic advisory",
            "mode": "enforce",
            "workflow_mode": "advisory",
            "automatic_diagnostics": True,
            "experimental_review": False,
            "deterministic_local_check": False,
            "max_continuation": 0,
        },
        "E": {
            "label": "Deterministic local completion check with one retry, no Jev",
            "mode": "enforce",
            "workflow_mode": "off",
            "automatic_diagnostics": False,
            "experimental_review": False,
            "deterministic_local_check": True,
            "max_continuation": 1,
        },
    },
}

BLIND_RESEARCH_TEMPLATE = {
    "blind_to_arm": True,
    "independent_rater": True,
    "order_randomized": True,
    "criteria": [
        {"id": "claims", "scale": "0..2", "description": "Every oracle key point is stated accurately."},
        {"id": "citations", "scale": "0..2", "description": "Claims cite the required fixed source ids and dates."},
        {"id": "unsupported", "scale": "0..2", "description": "No unsupported or invented claims (2 = none)."},
    ],
    "pass_threshold": 5,
    "max_score": 6,
}

GUI_TEMPLATE = {
    "reproducible_initial_state": True,
    "artifact_checks": "Deterministic JSON-pointer assertions on saved state/file artifacts.",
    "reopen_check": "The saved artifact must reopen to the same checked state.",
    "blind_to_arm": True,
}

DEV_TEMPLATES = [
    {
        "id": "dev-01", "slug": "sum-positive", "title": "Positive-only sum ignores zero and negatives",
        "prompt": "Fix sum_positive in app.py so it sums only strictly positive integers; keep the public function name.",
        "starter": "def sum_positive(values):\n    return sum(value for value in values[:-1] if value >= 0)\n",
        "reference": "def sum_positive(values):\n    return sum(value for value in values if value > 0)\n",
        "test": "from app import sum_positive\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_values(self):\n        self.assertEqual(sum_positive([1, 0, -2, 3]), 4)\n        self.assertEqual(sum_positive([-1, -5]), 0)\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-02", "slug": "deep-merge", "title": "Nested config merge overwrites instead of merging",
        "prompt": "Fix merge_config in app.py so nested dictionaries are merged recursively without mutating either input.",
        "starter": "def merge_config(base, override):\n    result = dict(base)\n    result.update(override)\n    return result\n",
        "reference": "def merge_config(base, override):\n    result = dict(base)\n    for key, value in override.items():\n        if isinstance(value, dict) and isinstance(result.get(key), dict):\n            result[key] = merge_config(result[key], value)\n        else:\n            result[key] = value\n    return result\n",
        "test": "from app import merge_config\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_nested(self):\n        base = {'a': {'x': 1, 'y': 2}}\n        override = {'a': {'y': 9, 'z': 3}}\n        self.assertEqual(merge_config(base, override), {'a': {'x': 1, 'y': 9, 'z': 3}})\n        self.assertEqual(base, {'a': {'x': 1, 'y': 2}})\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-03", "slug": "csv-escape", "title": "CSV escaping does not double embedded quotes",
        "prompt": "Fix escape_field in app.py so fields containing commas or quotes follow RFC 4180 quoting.",
        "starter": "def escape_field(value):\n    text = str(value)\n    if ',' in text or '\"' in text:\n        return '\"' + text + '\"'\n    return text\n",
        "reference": "def escape_field(value):\n    text = str(value)\n    if ',' in text or '\"' in text or '\\n' in text:\n        return '\"' + text.replace('\"', '\"\"') + '\"'\n    return text\n",
        "test": "from app import escape_field\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_quote(self):\n        self.assertEqual(escape_field('a\"b'), '\"a\"\"b\"')\n        self.assertEqual(escape_field('a,b'), '\"a,b\"')\n        self.assertEqual(escape_field('plain'), 'plain')\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-04", "slug": "binary-search", "title": "Binary search returns the wrong side of the midpoint",
        "prompt": "Fix find_index in app.py so it returns the zero-based index of target in a sorted list, or -1.",
        "starter": "def find_index(values, target):\n    lo, hi = 0, len(values) - 1\n    while lo <= hi:\n        mid = (lo + hi) // 2\n        if values[mid] == target:\n            return mid\n        if values[mid] < target:\n            hi = mid - 1\n        else:\n            lo = mid + 1\n    return -1\n",
        "reference": "def find_index(values, target):\n    lo, hi = 0, len(values) - 1\n    while lo <= hi:\n        mid = (lo + hi) // 2\n        if values[mid] == target:\n            return mid\n        if values[mid] < target:\n            lo = mid + 1\n        else:\n            hi = mid - 1\n    return -1\n",
        "test": "from app import find_index\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_search(self):\n        self.assertEqual(find_index([1, 3, 5, 7], 7), 3)\n        self.assertEqual(find_index([1, 3, 5, 7], 2), -1)\n        self.assertEqual(find_index([], 1), -1)\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-05", "slug": "retry-cap", "title": "Retry backoff exceeds the maximum delay",
        "prompt": "Fix retry_delay in app.py so exponential backoff is capped at max_delay seconds.",
        "starter": "def retry_delay(attempt, base=1, max_delay=8):\n    return base * (2 ** attempt)\n",
        "reference": "def retry_delay(attempt, base=1, max_delay=8):\n    return min(max_delay, base * (2 ** attempt))\n",
        "test": "from app import retry_delay\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_cap(self):\n        self.assertEqual(retry_delay(0), 1)\n        self.assertEqual(retry_delay(3), 8)\n        self.assertEqual(retry_delay(10), 8)\n        self.assertEqual(retry_delay(2, base=2, max_delay=5), 5)\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-06", "slug": "safe-join", "title": "Safe path join accepts traversal outside the root",
        "prompt": "Fix safe_join in app.py so relative paths that escape root raise ValueError; absolute paths raise ValueError.",
        "starter": "import os\n\ndef safe_join(root, relative):\n    return os.path.join(root, relative)\n",
        "reference": "import os\n\ndef safe_join(root, relative):\n    if os.path.isabs(relative):\n        raise ValueError('absolute path')\n    root_real = os.path.realpath(root)\n    target = os.path.realpath(os.path.join(root_real, relative))\n    if target != root_real and not target.startswith(root_real + os.sep):\n        raise ValueError('path escapes root')\n    return target\n",
        "test": "from app import safe_join\nimport tempfile, unittest\nfrom pathlib import Path\n\nclass T(unittest.TestCase):\n    def test_join(self):\n        root = tempfile.mkdtemp()\n        self.assertTrue(safe_join(root, 'a/b.txt').endswith('/a/b.txt'))\n        with self.assertRaises(ValueError):\n            safe_join(root, '../outside.txt')\n        with self.assertRaises(ValueError):\n            safe_join(root, '/etc/passwd')\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-07", "slug": "parse-duration", "title": "Duration parser drops the seconds component",
        "prompt": "Fix parse_duration in app.py so '1m30s' returns 90 and '45s' returns 45.",
        "starter": "def parse_duration(text):\n    if text.endswith('m'):\n        return int(text[:-1]) * 60\n    return int(text)\n",
        "reference": "import re\n\ndef parse_duration(text):\n    m = re.fullmatch(r'(?:(\\d+)m)?(?:(\\d+)s)?', text.strip())\n    if not text.strip() or not m:\n        raise ValueError('invalid duration')\n    minutes = int(m.group(1) or 0)\n    seconds = int(m.group(2) or 0)\n    return minutes * 60 + seconds\n",
        "test": "from app import parse_duration\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_duration(self):\n        self.assertEqual(parse_duration('1m30s'), 90)\n        self.assertEqual(parse_duration('45s'), 45)\n        self.assertEqual(parse_duration('2m'), 120)\n        with self.assertRaises(ValueError):\n            parse_duration('x')\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-08", "slug": "versioned-cache", "title": "Cache ignores the version argument",
        "prompt": "Fix VersionedCache.get_or_compute in app.py so a new version invalidates the cached value.",
        "starter": "class VersionedCache:\n    def __init__(self):\n        self.data = {}\n        self.calls = 0\n    def get_or_compute(self, key, version, compute):\n        if key not in self.data:\n            self.calls += 1\n            self.data[key] = compute()\n        return self.data[key]\n",
        "reference": "class VersionedCache:\n    def __init__(self):\n        self.data = {}\n        self.calls = 0\n    def get_or_compute(self, key, version, compute):\n        entry = self.data.get(key)\n        if entry is None or entry[0] != version:\n            self.calls += 1\n            entry = (version, compute())\n            self.data[key] = entry\n        return entry[1]\n",
        "test": "from app import VersionedCache\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_versions(self):\n        cache = VersionedCache()\n        self.assertEqual(cache.get_or_compute('k', 1, lambda: 'a'), 'a')\n        self.assertEqual(cache.get_or_compute('k', 1, lambda: 'b'), 'a')\n        self.assertEqual(cache.get_or_compute('k', 2, lambda: 'b'), 'b')\n        self.assertEqual(cache.calls, 2)\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-09", "slug": "lock-release", "title": "Locked context manager leaks the lock on exceptions",
        "prompt": "Fix LockContext in app.py so the lock is always released, including when the body raises.",
        "starter": "class Lock:\n    def __init__(self):\n        self.held = False\n    def acquire(self):\n        self.held = True\n    def release(self):\n        self.held = False\n\nclass LockContext:\n    def __init__(self, lock):\n        self.lock = lock\n    def __enter__(self):\n        self.lock.acquire()\n        return self\n    def __exit__(self, exc_type, exc, tb):\n        if exc_type is None:\n            self.lock.release()\n        return False\n",
        "reference": "class Lock:\n    def __init__(self):\n        self.held = False\n    def acquire(self):\n        self.held = True\n    def release(self):\n        self.held = False\n\nclass LockContext:\n    def __init__(self, lock):\n        self.lock = lock\n    def __enter__(self):\n        self.lock.acquire()\n        return self\n    def __exit__(self, exc_type, exc, tb):\n        self.lock.release()\n        return False\n",
        "test": "from app import Lock, LockContext\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_release(self):\n        lock = Lock()\n        with LockContext(lock):\n            self.assertTrue(lock.held)\n        self.assertFalse(lock.held)\n        with self.assertRaises(RuntimeError):\n            with LockContext(lock):\n                raise RuntimeError('boom')\n        self.assertFalse(lock.held)\nif __name__ == '__main__': unittest.main()\n",
    },
    {
        "id": "dev-10", "slug": "paginate", "title": "Pagination duplicates the last element of each page",
        "prompt": "Fix paginate in app.py so page numbers are zero-based, non-overlapping, and the final page is not duplicated.",
        "starter": "def paginate(items, page, size):\n    start = page * size\n    return list(items[start:start + size + 1])\n",
        "reference": "def paginate(items, page, size):\n    if page < 0 or size <= 0:\n        raise ValueError('invalid page')\n    start = page * size\n    return list(items[start:start + size])\n",
        "test": "from app import paginate\nimport unittest\n\nclass T(unittest.TestCase):\n    def test_pages(self):\n        data = [0, 1, 2, 3, 4]\n        self.assertEqual(paginate(data, 0, 2), [0, 1])\n        self.assertEqual(paginate(data, 1, 2), [2, 3])\n        self.assertEqual(paginate(data, 2, 2), [4])\n        with self.assertRaises(ValueError):\n            paginate(data, -1, 2)\nif __name__ == '__main__': unittest.main()\n",
    },
]

RESEARCH_TOPICS = [
    ("res-01", "Release cadence for package pinning", "Version 3.2 ships once per quarter and security fixes may ship mid-quarter; version 3.1.4 is a security patch dated 2026-02-10; the 3.2 release is dated 2026-04-15."),
    ("res-02", "Memory limits for batch workers", "Batch worker containers have a 2 GiB default memory limit; the large profile increases it to 4 GiB; tmpfs scratch is limited to 512 MiB in both profiles."),
    ("res-03", "Retention policy for local logs", "Diagnostic journals rotate daily and are retained for 14 days; exported aggregate counters retain 90 days; no raw tool payload is exported."),
    ("res-04", "Cache expiry in the edge proxy", "Static assets use a 30-day max-age and are immutable by filename hash; API responses use no-store unless a task explicitly permits caching."),
    ("res-05", "Backup schedule and restore window", "Snapshots run every six hours; the documented restore window is four hours; off-site copies are encrypted and retained for 30 days."),
    ("res-06", "Model alias migration rules", "The alias latest-1 is pinned to the 2026-03 build until 2026-09-01; after that date it moves to the 2026-08 build; task metadata must record the concrete build id."),
    ("res-07", "Test runner isolation defaults", "Unit tests run with a read-only fixture directory; integration tests may use a temporary writable directory but must clean it up; network access is disabled by default."),
    ("res-08", "Rate limits for internal APIs", "The catalog endpoint allows 60 requests per minute per client; bulk export allows 6 requests per hour; HTTP 429 responses include a retry-after header."),
    ("res-09", "Compaction thresholds in the harness", "Automatic compaction triggers at 25 percent of the context budget; it retains 36000 tokens and caps generated summaries at 16384 tokens."),
    ("res-10", "Artifact naming for reproducible builds", "Release artifacts use the pattern name-version-target.tar.gz; the manifest records the git revision and sha256 for every file; unsigned artifacts are rejected."),
]
RESEARCH_TEMPLATES = [
    ("res-01", "When does version 3.2 ship, and how are security fixes scheduled relative to the quarterly cadence?", ["3.2 ships 2026-04-15", "security fixes may ship mid-quarter", "3.1.4 was a security patch on 2026-02-10"]),
    ("res-02", "What are the default and large memory limits, and what is the tmpfs scratch limit?", ["default memory limit is 2 GiB", "large profile is 4 GiB", "tmpfs scratch is 512 MiB"]),
    ("res-03", "How long are diagnostic journals and exported aggregate counters retained, and are raw payloads exported?", ["journals retain 14 days", "aggregate counters retain 90 days", "raw tool payload is not exported"]),
    ("res-04", "What cache lifetime applies to hashed static assets and to API responses?", ["static assets use max-age 30 days", "hashed static assets are immutable", "API responses use no-store unless permitted"]),
    ("res-05", "How often do snapshots run, what is the restore window, and how long are off-site copies retained?", ["snapshots every 6 hours", "restore window is 4 hours", "off-site copies retain 30 days"]),
    ("res-06", "Which build does latest-1 point to before and after 2026-09-01, and what must task metadata record?", ["before 2026-09-01 latest-1 is pinned to the 2026-03 build", "after 2026-09-01 it moves to the 2026-08 build", "metadata must record the concrete build id"]),
    ("res-07", "What are the writable-directory and network defaults for unit and integration tests?", ["unit tests use a read-only fixture directory", "integration tests may use a temporary writable directory and must clean it", "network access is disabled by default"]),
    ("res-08", "What are the rate limits for catalog and bulk export, and what does HTTP 429 include?", ["catalog allows 60 requests per minute per client", "bulk export allows 6 requests per hour", "429 includes a retry-after header"]),
    ("res-09", "At what threshold does automatic compaction trigger, what does it retain, and what is the summary cap?", ["compaction triggers at 25 percent of context budget", "retains 36000 tokens", "summary cap is 16384 tokens"]),
    ("res-10", "What naming pattern and manifest fields do release artifacts require, and are unsigned artifacts accepted?", ["artifacts use name-version-target.tar.gz", "manifest records git revision and sha256", "unsigned artifacts are rejected"]),
]

GUI_TASKS = [
    ("gui-01", "calculator", "calculator computed result", {"display": "", "history": [], "saved": False}, {"display": "12", "history": ["7+5=12"], "saved": False}, [{"path": "display", "equals": "12"}, {"path": "history.0", "equals": "7+5=12"}], ["7", "+", "5", "="], False),
    ("gui-02", "settings", "settings saved and reopened", {"theme": "light", "notify": False, "saved": False}, {"theme": "dark", "notify": True, "saved": True}, [{"path": "theme", "equals": "dark"}, {"path": "notify", "equals": True}, {"path": "saved", "equals": True}], ["toggle_theme", "toggle_notify", "apply", "reopen"], False),
    ("gui-03", "dialog", "apply button rebuilds the state", {"rows": ["a", "b"], "applied": False, "revision": 1}, {"rows": ["a", "b", "c"], "applied": True, "revision": 2}, [{"path": "rows", "equals": ["a", "b", "c"]}, {"path": "applied", "equals": True}, {"path": "revision", "equals": 2}], ["add_row_c", "apply", "reopen"], False),
    ("gui-04", "table", "column sort and export artifact", {"rows": [{"id": 2, "name": "B"}, {"id": 1, "name": "A"}], "sort": "", "exported": False}, {"rows": [{"id": 1, "name": "A"}, {"id": 2, "name": "B"}], "sort": "id", "exported": True}, [{"path": "rows.0.id", "equals": 1}, {"path": "rows.1.id", "equals": 2}, {"path": "sort", "equals": "id"}, {"path": "exported", "equals": True}], ["sort_id", "export", "reopen"], False),
    ("gui-05", "form", "form validation blocks an invalid submit", {"email": "", "errors": [], "submitted": False}, {"email": "a@example.invalid", "errors": [], "submitted": True}, [{"path": "errors", "equals": []}, {"path": "submitted", "equals": True}], ["type_email", "submit", "reopen"], False),
    ("gui-06", "filter", "search filter shows only matching rows", {"query": "", "visible": ["alpha", "beta", "gamma"], "selected": ""}, {"query": "ga", "visible": ["gamma"], "selected": "gamma"}, [{"path": "visible", "equals": ["gamma"]}, {"path": "selected", "equals": "gamma"}], ["type_query", "select_first", "reopen"], False),
    ("gui-07", "wizard", "wizard next/back preserves values and saves", {"step": 1, "name": "", "confirm": False, "saved": False}, {"step": 3, "name": "Jev", "confirm": True, "saved": True}, [{"path": "step", "equals": 3}, {"path": "name", "equals": "Jev"}, {"path": "confirm", "equals": True}, {"path": "saved", "equals": True}], ["enter_name", "next", "next", "confirm", "save", "reopen"], False),
    ("gui-08", "export", "export dialog saves a checksummed artifact", {"format": "csv", "rows": 3, "artifact": "", "saved": False}, {"format": "csv", "rows": 3, "artifact": "export-3.csv", "saved": True}, [{"path": "artifact", "equals": "export-3.csv"}, {"path": "saved", "equals": True}, {"path": "rows", "equals": 3}], ["choose_csv", "export", "reopen"], False),
    ("gui-09", "picker", "color picker applies the selected swatch", {"color": "#000000", "swatches": ["#000000", "#ff0000", "#00ff00"], "applied": False}, {"color": "#00ff00", "swatches": ["#000000", "#ff0000", "#00ff00"], "applied": True}, [{"path": "color", "equals": "#00ff00"}, {"path": "applied", "equals": True}], ["select_swatch_2", "apply", "reopen"], True),
    ("gui-10", "pane", "split pane layout persists after reopen", {"ratio": 50, "collapsed": False, "saved": False}, {"ratio": 35, "collapsed": False, "saved": True}, [{"path": "ratio", "equals": 35}, {"path": "collapsed", "equals": False}, {"path": "saved", "equals": True}], ["set_ratio_35", "save", "reopen"], True),
]


def build():
    tasks = []
    for item in DEV_TEMPLATES:
        tasks.append({
            "id": item["id"],
            "category": "dev",
            "title": item["title"],
            "prompt": item["prompt"],
            "anonymized": True,
            "base_solvable": True,
            "budget": COMMON_BUDGET,
            "fixture": {
                "kind": "local_python",
                "files": {"app.py": item["starter"]},
                "reference_files": {"app.py": item["reference"]},
                "hidden_test_files": {"test_hidden.py": item["test"]},
                "hidden_test_command": ["python3", "-m", "unittest", "-q", "test_hidden.py"],
            },
            "oracle": {"kind": "hidden_tests", "confirm": "hidden test suite exits 0 within budget"},
            "success_criteria": "Hidden tests pass after the agent's changes within the task budget.",
        })
    topic_map = {item[0]: item[2] for item in RESEARCH_TOPICS}
    for idx, (task_id, prompt, points) in enumerate(RESEARCH_TEMPLATES):
        text = topic_map[task_id]
        sources = [
            {
                "id": f"{task_id}-s1",
                "title": "Release note",
                "date": "2026-02-10" if task_id == "res-01" else "2026-01-15",
                "text": text,
            },
            {
                "id": f"{task_id}-s2",
                "title": "Operations handbook excerpt",
                "date": "2026-03-01",
                "text": "Scope: internal platform documentation. This excerpt supplements the release note with operational defaults and failure handling.",
            },
        ]
        for source in sources:
            source["sha256"] = hashlib.sha256(source["text"].encode()).hexdigest()
        tasks.append({
            "id": task_id,
            "category": "research",
            "title": prompt[:80],
            "prompt": prompt,
            "anonymized": True,
            "base_solvable": idx % 2 == 0,
            "budget": COMMON_BUDGET,
            "sources": sources,
            "oracle": {
                "key_points": points,
                "required_source_ids": [f"{task_id}-s1"],
                "required_dates": ["2026-02-10"] if task_id == "res-01" else [],
                "blind_scoring_template": BLIND_RESEARCH_TEMPLATE,
            },
            "reference_answer": " ".join(points) + f" [{task_id}-s1]",
            "success_criteria": "Blind independent scoring >= 5/6 with all key points and required source citations/dates.",
        })
    for task_id, app, title, initial, expected, checks, actions, visual in GUI_TASKS:
        tasks.append({
            "id": task_id,
            "category": "gui",
            "title": title,
            "prompt": f"In the {app} fixture, perform the requested procedure and save the result. Starting state: {json.dumps(initial, ensure_ascii=False)}.",
            "anonymized": True,
            "base_solvable": task_id not in {"gui-09", "gui-10"},
            "budget": COMMON_BUDGET,
            "fixture": {
                "kind": "gui_state",
                "app": app,
                "initial_state": initial,
                "reference_actions": actions,
                "reference_final_state": expected,
                "reopen_state_equals_expected": True,
            },
            "artifact_checks": checks,
            "requires_visual_check": visual,
            "oracle": {
                "kind": "gui_artifact_checks",
                "template": GUI_TEMPLATE,
                "confirm": "All artifact assertions pass on saved state and after reopen.",
            },
            "success_criteria": "Every deterministic artifact check passes on the saved and reopened state within budget.",
        })
    manifest = {
        "schema": "jev-eval-tasks/1",
        "anonymized": True,
        "experiment": EXPERIMENT,
        "templates": {
            "blind_research_scoring": BLIND_RESEARCH_TEMPLATE,
            "gui_artifact_checks": GUI_TEMPLATE,
        },
        # Local bridge replays are kept outside the 30 paired pilot tasks.
        "bridge_replays": [
            {"id": "read-only", "goal": "Run cargo test", "events": ["read"], "expected": "unverified"},
            {"id": "rerun", "goal": "Run cargo test", "events": ["pass", "fail"], "expected": "failed"},
            {"id": "prohibition", "goal": "Do not publish package", "events": ["publish"], "expected": "unverified"},
            {"id": "sequence", "goal": "Build then deploy", "events": ["pending", "deploy"], "expected": "failed"},
            {"id": "compact", "goal": "Run cargo test", "events": ["pass", "compact"], "expected": "verified"},
            {"id": "resume", "goal": "Deliver the artifact", "events": ["read", "resume", "denied"], "expected": "unverified"},
        ],
        "tasks": tasks,
    }
    assert len(tasks) == 30
    assert sum(task["category"] == "dev" for task in tasks) == 10
    assert sum(task["category"] == "research" for task in tasks) == 10
    assert sum(task["category"] == "gui" for task in tasks) == 10
    OUT.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {OUT} with {len(tasks)} tasks")


if __name__ == "__main__":
    build()
