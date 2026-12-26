"""Offline E2E probe for `enforce_explicit` acceptance via `--contract-file` and `--receipt-file`."""
import http.server
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
DSH = Path.home() / ".local/bin/dsh"
MODULES = DSH.resolve().parents[1] / "node_modules"
GOAL = "Run node --test and verify ok.test.js passes"


class MockProvider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "questions" in data:
            self.server.judge_calls += 1
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"judge must not be called for deterministic explicit contract")
            return

        stream = data.get("stream")
        if stream and not data.get("tools"):
            payload = {
                "id": "title",
                "model": data["model"],
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": "Test"}, "finish_reason": "stop"}],
            }
        else:
            i = self.server.step
            self.server.step += 1
            delta = {"role": "assistant"}
            if i == 0:
                delta["tool_calls"] = [
                    {
                        "index": 0,
                        "id": "call_0",
                        "type": "function",
                        "function": {
                            "name": "run_check",
                            "arguments": json.dumps({
                                "program": "node",
                                "args": ["--test"],
                                "workdir": str(self.server.workspace),
                            }),
                        },
                    }
                ]
                finish = "tool_calls"
            else:
                delta["content"] = "node --test passed on ok.test.js."
                finish = "stop"
            payload = {
                "id": f"mock-{i}",
                "object": "chat.completion.chunk",
                "model": data["model"],
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            }
        body = json.dumps(payload)
        if stream:
            body = f"data: {body}\n\ndata: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.end_headers()
        self.wfile.write(body.encode())


def probe(server, temp_dir):
    home = temp_dir / "home"
    workspace = temp_dir / "workspace"
    workspace.mkdir(parents=True)
    (workspace / "ok.test.js").write_text("require('node:test')('ok.test.js', () => {});\n")

    config_dir = home / ".config/dsh"
    config_dir.mkdir(parents=True)
    (config_dir / "opencode-go-api-key").write_text("fixture-go\n")
    (config_dir / "openrouter-api-key").write_text("fixture-or\n")

    origin = f"http://127.0.0.1:{server.server_port}"
    log = temp_dir / "verdicts.jsonl"
    (config_dir / "witness.toml").write_text(f'''upstream_proxy = "{origin}"
worker_origin = "{origin}/inference/go"
decisions_route = "opencode-go"
workflow_mode = "off"
automatic_diagnostics = false
acceptance_mode = "enforce_explicit"
verdicts_path = "{log}"
''')

    runtime = home / ".local/lib/dsh-witness"
    runtime.mkdir(parents=True)
    shutil.copy2(ROOT / "target/release/witness-proxy", runtime / "witness-proxy")
    os.chmod(runtime / "witness-proxy", 0o700)
    for name in ("witness-bridge.mjs", "witness-progress.mjs", "witness-evidence.mjs", "witness-verifier.mjs", "witness-check.mjs"):
        shutil.copy2(ROOT / "bridge" / name, runtime / name)
        os.chmod(runtime / name, 0o600)

    bin_dir = home / ".local/bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "dsh").symlink_to(DSH)
    shutil.copy2(ROOT / "scripts/dsh-witness-launcher.py", bin_dir / "dsh-witness")
    os.chmod(bin_dir / "dsh-witness", 0o755)

    dsh_home = home / ".dsh"
    profile_dir = dsh_home / "profiles/headless"
    profile_dir.mkdir(parents=True)
    (home / "node_modules").symlink_to(MODULES)
    for name in ("package.json", "cordis.yml"):
        shutil.copyfile(Path.home() / ".dsh/profiles/headless" / name, profile_dir / name)
    (profile_dir / "cordis.patch.yml").write_text("[]\n")

    contract_path = temp_dir / "contract.json"
    contract_path.write_text(json.dumps({
        "contract_id": "e2e-explicit-det",
        "task_mode": "fix",
        "obligations": [
            {
                "id": "node-tests",
                "origin": "user",
                "blocking": True,
                "phase": "any",
                "kind": {
                    "type": "check_pass",
                    "verifier_kind": "test",
                    "required_scope": "full",
                    "require_non_zero_tests": True,
                },
            }
        ],
    }))

    server.workspace = workspace
    server.step = 0
    server.judge_calls = 0

    receipt_path = temp_dir / "receipt.json"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "DSH_HOME": str(dsh_home),
        "DSH_WITNESS_ORCHESTRATOR_TOKEN": "b" * 64,
        "DSH_WITNESS_SCRATCH_DIR": str(temp_dir / "scratch"),
    }
    result = subprocess.run(
        [
            str(bin_dir / "dsh-witness"),
            "--profile", "headless",
            "--acceptance-mode", "enforce_explicit",
            "--contract-file", str(contract_path),
            "--receipt-file", str(receipt_path),
            GOAL,
        ],
        env=env,
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert result.returncode == 0, result.stderr[-1800:] + result.stdout[-800:]
    assert server.judge_calls == 0, f"unexpected judge calls: {server.judge_calls}"
    assert receipt_path.is_file(), "receipt.json was not written"
    assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600
    receipt = json.loads(receipt_path.read_text())
    print("enforce_explicit receipt:", json.dumps(receipt), flush=True)
    assert receipt["schema_version"] == 1
    assert isinstance(receipt.get("run_id"), str) and len(receipt["run_id"]) == 32
    assert receipt["contract_id"] == "e2e-explicit-det"
    assert receipt["contract_source"] == "explicit"
    assert receipt["acceptance_mode"] == "enforce_explicit"
    assert receipt["enforced"] is True
    assert receipt["status"] == "accepted"
    assert receipt["blocking_total"] == 1
    assert receipt["blocking_satisfied"] == 1
    assert receipt["semantic_calls"] == 0
    assert receipt["changed_files_complete"] is True
    assert receipt["diff_scan_complete"] is True


if __name__ == "__main__":
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockProvider) as mock:
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as temp:
            probe(mock, Path(temp))
