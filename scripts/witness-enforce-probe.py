"""Offline E2E probe for `enforce_explicit` acceptance and `--receipt-file`."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import tempfile
import threading
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DSH = Path.home() / ".local/bin/dsh"
MODULES = DSH.resolve().parents[1] / "node_modules"
LAUNCH = runpy.run_path(str(ROOT / "scripts/dsh-witness-launcher.py"))
GOAL = "Run node --test and verify ok.test.js passes"


class MockProvider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/__probe/register":
            # Register an explicit deterministic-only contract via orchestrator token.
            task_id = hashlib.sha256(
                f"{data['session']}\0{data['agent']}\0{GOAL}\0".encode("utf-8") + b"1"
            ).hexdigest()[:16]
            contract = {
                "expected_revision": 0,
                "task_id": task_id,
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
            }
            req = urllib.request.Request(
                f"{self.server.proxy_base}/witness/contracts",
                data=json.dumps(contract).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "x-witness-control-token": self.server.orch_token,
                    "x-witness-session": data["session"],
                    "x-witness-agent": data["agent"],
                },
                method="POST",
            )
            local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with local.open(req, timeout=5) as resp:
                assert resp.status == 200
            self.server.registered_task_id = task_id
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")
            return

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

    # Probe-only helper plugin registers the explicit contract before turn stop.
    plugin = temp_dir / "register-contract.mjs"
    plugin.write_text(f"""
export function apply(ctx) {{
  let done = false;
  ctx.on("agent/pre-step", async ({{ agent }}, next) => {{
    if (!done && agent?.session?.id) {{
      done = true;
      await fetch("{origin}/__probe/register", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{ session: agent.session.id, agent: agent.id || agent.session.id }}),
      }});
    }}
    return next();
  }});
}}
""")

    bin_dir = home / ".local/bin"
    bin_dir.mkdir(parents=True)
    real_dsh = bin_dir / "dsh"
    # Tiny shim injects only the probe-only contract-registration plugin into the patch JSON.
    real_dsh.write_text(f"""#!/usr/bin/python3
import json, os, sys
args = sys.argv[1:]
idx = args.index("--patch") + 1
patches = json.loads(open(args[idx]).read())
patches.append({{"insert": [{{"id": "probe-contract", "name": {json.dumps(plugin.as_uri())}}}]}})
merged = r"{temp_dir}/merged-patch.yml"
open(merged, "w").write(json.dumps(patches))
args[idx] = merged
os.execv(r"{DSH}", [r"{DSH}", *args])
""")
    real_dsh.chmod(0o755)

    dsh_home = home / ".dsh"
    profile_dir = dsh_home / "profiles/headless"
    profile_dir.mkdir(parents=True)
    (home / "node_modules").symlink_to(MODULES)
    for name in ("package.json", "cordis.yml"):
        shutil.copyfile(Path.home() / ".dsh/profiles/headless" / name, profile_dir / name)
    (profile_dir / "cordis.patch.yml").write_text("[]\n")

    orch_token = "b" * 64
    server.workspace = workspace
    server.step = 0
    server.judge_calls = 0
    server.orch_token = orch_token
    server.registered_task_id = None

    receipt_path = temp_dir / "receipt.json"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "DSH_HOME": str(dsh_home),
        "DSH_WITNESS_ORCHESTRATOR_TOKEN": orch_token,
        "DSH_WITNESS_SCRATCH_DIR": str(temp_dir / "scratch"),
    }
    # Intercept proxy startup URL once port exists by using a small wrapper launcher.
    launcher_code = f"""
import runpy, sys
from pathlib import Path
ns = runpy.run_path(r"{ROOT / 'scripts/dsh-witness-launcher.py'}")
orig = ns["endpoint"]
def wrapped(*a, **kw):
    base, cfg = orig(*a, **kw)
    Path(r"{temp_dir / 'proxy-url'}").write_text(base)
    return base, cfg
ns["main"].__globals__["endpoint"] = wrapped
ns["main"].__globals__["HOME"] = Path(r"{home}")
ns["main"].__globals__["RUNTIME"] = Path(r"{runtime}")
ns["main"].__globals__["CONFIG"] = Path(r"{config_dir}")
ns["main"].__globals__["DSH"] = Path(r"{real_dsh}")
ns["main"].__globals__["TUI_HOME"] = Path(r"{home / '.local/state/dsh-witness/tui-home'}")
sys.exit(ns["main"](["--profile", "headless", "--acceptance-mode", "enforce_explicit", "--receipt-file", r"{receipt_path}", r"{GOAL}"]))
"""
    proxy_url_file = temp_dir / "proxy-url"

    def feed_proxy_url():
        import time
        for _ in range(100):
            if proxy_url_file.is_file():
                server.proxy_base = proxy_url_file.read_text().strip()
                return
            time.sleep(0.05)

    feeder = threading.Thread(target=feed_proxy_url, daemon=True)
    feeder.start()

    result = subprocess.run(
        ["python3", "-B", "-c", launcher_code],
        env=env,
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert result.returncode == 0, result.stderr[-1800:] + result.stdout[-800:]
    assert server.judge_calls == 0, f"unexpected judge calls: {server.judge_calls}"
    assert server.registered_task_id is not None, "contract registration plugin never fired"
    assert receipt_path.is_file(), "receipt.json was not written"
    assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600
    receipt = json.loads(receipt_path.read_text())
    print("enforce_explicit receipt:", json.dumps(receipt), flush=True)
    assert receipt["schema_version"] == 1
    assert receipt["task_id"] == server.registered_task_id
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
