"""Offline smoke probe for the installed dsh driver and local release proxy."""
import http.server
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
DSH = Path.home() / ".local/bin/dsh"
MODULES = DSH.resolve().parents[1] / "node_modules"
PACKAGES = MODULES / "@deepseek-ai"
LAUNCH = runpy.run_path(str(ROOT / "scripts/dsh-witness-launcher.py"))


class Provider(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        stream = data.get("stream")
        if "questions" in data:
            payload = {"answers": {q: {"type": "choice", "choice": "complete" if q == "coverage" else "e0",
                                       "confidence": 0.95} for q in data["questions"]}}
        elif stream and not data.get("tools"):
            payload = {"id":"title", "model":data["model"], "choices":[{"index":0,"delta":{"role":"assistant","content":"Test"},"finish_reason":"stop"}]}
        elif not stream:
            content = json.dumps({"requirements": ["Run node --test"], "plan": "Run tests"})
            payload = {"choices": [{"message": {"role": "assistant", "content": content}}]}
        else:
            tools = {t["function"]["name"] for t in data["tools"]}
            assert {"run_check", "read_check_log", "witness_goals"} <= tools
            text = json.dumps([m["content"] for m in data["messages"] if m["role"] == "tool"])
            self.server.results = text
            match = re.search(r"check-[a-zA-Z0-9_-]+-\d+", text)
            actions = [
                ("run_check", {"program": "node", "args": ["--test"], "workdir": str(self.server.workspace)}),
                ("read_check_log", {"check_id": match[0] if match else "missing"}),
                ("witness_goals", {"full": True}),
            ]
            i = self.server.step
            self.server.step += 1
            delta = {"role": "assistant"}
            if i < len(actions):
                name, args = actions[i]
                delta["tool_calls"] = [{"index": 0, "id": f"call_{i}", "type": "function",
                                       "function": {"name": name, "arguments": json.dumps(args)}}]
            else:
                delta["content"] = "One test passed."
            payload = {"id": f"mock-{i}", "object": "chat.completion.chunk", "model": data["model"],
                       "choices": [{"index": 0, "delta": delta, "finish_reason": "tool_calls" if i < 3 else "stop"}]}
        body = json.dumps(payload)
        if stream:
            body = f"data: {body}\n\ndata: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.end_headers()
        self.wfile.write(body.encode())


def profile_patch(home, profile):
    # Stock headless has no preset selection. Mount the actual preset in
    # a disposable copy of its setup callback using the registry API.
    if profile == "headless":
        return ""
    lib = PACKAGES / "dsh-headless/lib"
    driver = (lib / "index.js").read_text().replace('from "./', f'from "{lib.as_uri()}/')
    driver = driver.replace("const setup = (agentCtx, agent) => {", "const setup = async (agentCtx, agent) => {")
    driver = driver.replace("installModelSelection(agentCtx);", f"""
        const registry = requirePresets(ctx);
        await registry.mount(agentCtx, "{profile}");
        if (registry.composedPreset(agentCtx) !== "{profile}") throw Error("wrong preset");
        console.error("mounted-{profile}");
        installModelSelection(agentCtx);""")
    (home / "runner.mjs").write_text(driver)
    if profile == "standard":
        preset = (PACKAGES / "dsh-web-app/presets/standard.patch.yml").read_text()
    else:
        plugins = (ROOT / "bridge/lean/agent.cordis.yml").read_text()
        preset = """- insert:
    - id: preset-lean
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: lean
        plugins:
""" + "\n".join("          " + line for line in plugins.splitlines())
    return preset + f"""
- id: headless-runner
  disabled: true
- insert:
    - id: cordis-host-runner
      name: '@deepseek-ai/dsh-cordis-host-runner'
    - id: witness-probe-runner
      name: {(home / "runner.mjs").as_uri()}
      inject: [headlessStartup]
      config:
        task: !!js ctx.headlessStartup.task
"""


def probe(server, home, profile):
    workspace = home / "workspace"
    workspace.mkdir()
    (workspace / "ok.test.js").write_text("require('node:test')('ok.test.js', () => {});")
    server.workspace, server.step = workspace, 0
    (home / "node_modules").symlink_to(MODULES)
    directory = home / ".dsh/profiles" / profile
    directory.mkdir(parents=True)
    for name in ("package.json", "cordis.yml"):
        shutil.copyfile(Path.home() / ".dsh/profiles/headless" / name, directory / name)
    (directory / "cordis.patch.yml").write_text(profile_patch(home, profile) or "[]")
    env = dict(PATH=os.environ["PATH"], HOME=str(home), DSH_HOME=str(home / ".dsh"),
               OPENCODE_API_KEY="fixture", DSH_WITNESS_CHECK_LOG_DIR=str(home / "checks"))
    origin = f"http://127.0.0.1:{server.server_port}"
    config = home / "witness.toml"
    log = home / "verdicts.jsonl"
    config.write_text(f'''upstream_proxy = "{origin}"
worker_origin = "{origin}/inference/go"
decisions_route = "opencode-go"
workflow_mode = "advisory"
automatic_diagnostics = true
experimental_review = true
verdicts_path = "{log}"
''')
    token = home / "control"
    token.write_text("fixture-host")
    port = home / "port"
    proxy = subprocess.Popen([ROOT / "target/release/witness-proxy", "--config", config,
                              "--port-file", port, "--control-token-file", token],
                             cwd=workspace, env=dict(env, OPENCODE_GO_API_KEY="fixture"))
    try:
        base, flags = LAUNCH["endpoint"](proxy, port, None)
        overlay = LAUNCH["overlay"]
        overlay.__globals__["RUNTIME"] = ROOT / "bridge"
        patches = overlay(base, token.read_text(), "headless", flags)
        patch = home / "patch.yml"
        patch.write_text(json.dumps(patches))
        result = subprocess.run([DSH, "--profile", profile, "--patch", patch, "Inspect the repository read-only and run node --test"],
                                env=env, cwd=workspace, capture_output=True, timeout=40, text=True)
        assert result.returncode == 0, result.stderr[-1800:]
        assert profile == "headless" or "mounted-" + profile in result.stderr, result.stderr[-1200:]
        shadows = [row["shadow_acceptance"] for row in map(json.loads, log.read_text().splitlines())
                   if row.get("shadow_acceptance")]
        print(profile, server.step, shadows, flush=True)
        assert server.step == 4 and len(shadows) == 1
        assert shadows[0]["ledger_events_count"] == 5 and shadows[0]["status"] == "accepted"
        assert shadows[0]["evaluation_source"] == "local_precheck"
        assert "contract_revision" in server.results and "log_complete=true" in server.results and server.results.count("ok.test.js") == 2, server.results[:1200]
    finally:
        LAUNCH["stop"](proxy)


if __name__ == "__main__":
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as mock:
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        for name in ("headless", "standard", "lean"):
            with tempfile.TemporaryDirectory() as temp:
                probe(mock, Path(temp), name)
