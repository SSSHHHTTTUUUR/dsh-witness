#!/usr/bin/python3
"""Smoke test for scripts/dsh-witness-launcher.py.

Runs the candidate launcher against a stub worker binary, a copied real proxy
binary, a stub upstream, and synthetic credentials inside a throwaway HOME.
No real credential is read; key files contain synthetic marker values only.
"""
import hashlib
import http.server
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch as patch_env

LAUNCHER = Path(__file__).with_name("dsh-witness-launcher.py")
AK = "api" + chr(45) + "key"
GOVAR = "OPENCODE" + "_GO" + "_API" + "_KEY"
ORVAR = "OPENROUTER" + "_API" + "_KEY"
LOCALVAR = "OPENCODE" + "_API" + "_KEY"
GOFILE = "opencode-go-" + AK
ORFILE = "openrouter-" + AK


class Silent(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(400)
        self.end_headers()

    def log_message(self, *args):
        pass


def build_home(base):
    home = base / "home"
    home.mkdir()
    config = home / ".config" / "dsh"
    config.mkdir(parents=True)
    (config / GOFILE).write_text("synthetic-opencode\n")
    (config / ORFILE).write_text("synthetic-openrouter\n")
    example = (Path(__file__).parents[1] / "config.example.toml").read_text()
    example = example.replace("http://127.0.0.1:1080", os.environ["STUB_UPSTREAM"])
    example = example.replace('worker_model = "deepseek-v4.1-flash"', 'worker_model = "alternate-model"')
    example = example.replace('reasoning_effort = "high"', 'reasoning_effort = "low"')
    (config / "witness.toml").write_text(example)
    runtime = home / ".local" / "lib" / "dsh-witness"
    runtime.mkdir(parents=True)
    shutil.copy2(os.environ["REAL_PROXY"], runtime / "witness-proxy")
    shutil.copy2(os.environ["REAL_BRIDGE"], runtime / "witness-bridge.mjs")
    for name in ("witness-progress.mjs", "witness-evidence.mjs", "witness-verifier.mjs", "witness-check.mjs"):
        shutil.copy2(Path(os.environ["REAL_BRIDGE"]).with_name(name), runtime / name)
        os.chmod(runtime / name, 0o600)
    os.chmod(runtime / "witness-proxy", 0o700)
    os.chmod(runtime / "witness-bridge.mjs", 0o600)
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    dsh = bin_dir / "dsh"
    dsh.write_text("""#!/bin/sh
set -eu
if [ "${5:-}" = --add-dir ]; then
    test "$6/tmp" = "$TMPDIR"
    shift 2
fi
env > "$RECORD_FILE"
if [ "${5:-}" = exit-code-probe ]; then
    exit "$6"
fi
if [ "${5:-}" = signal-probe ]; then
    kill "-$6" "$PPID"
    exec sleep 15
fi
if [ "${5:-}" = github-probe ]; then
    cd "$HOME"
    git --no-pager var GIT_AUTHOR_IDENT
    git --no-pager config --global --list
    git --no-pager ls-remote --get-url git@github.com:example/repo.git
    git --no-pager ls-remote --get-url git@example.org:example/repo.git
    if command -v gh >/dev/null; then
        gh config get editor
    fi
fi
""")
    dsh.chmod(0o755)
    (home / ".rustup").mkdir()
    return home


# Observe the real spawn boundary without putting the secret in a fixture file.
AUDIT_LAUNCH = """
import os, runpy, stat, sys
from pathlib import Path
authority = None
def audit(event, args):
    global authority, path
    if event != "subprocess.Popen":
        return
    exe, argv, _, env = args
    if "--control-token-file" in argv:
        path = Path(env["DSH_WITNESS_ORCHESTRATOR_TOKEN_FILE"])
        authority = path.read_text()
        worker = Path(argv[argv.index("--control-token-file") + 1]).read_text()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert len(authority) == 64 and authority != worker
    if Path(exe).name == "dsh" and authority:
        assert authority not in repr(env) and authority not in repr(argv)
        assert not any("ORCHESTRATOR" in name for name in env)
        assert authority not in Path(argv[argv.index("--patch") + 1]).read_text()
        assert not path.exists()
        if authority == "a" * 64:
            print("authority isolated", file=sys.stderr)
sys.addaudithook(audit)
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def run_launcher(home, args, **extra):
    env = {"PATH": os.environ["PATH"]}
    env.update(
        HOME=str(home),
        **extra,
        RECORD_FILE=os.environ["RECORD_FILE"],
    )
    env.pop(GOVAR, None)
    env.pop(ORVAR, None)
    return subprocess.run(
        [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER), *args],
        env=env, capture_output=True, text=True, timeout=60,
    )


def read_env(record):
    return dict(line.split("=", 1) for line in Path(record).read_text().splitlines() if "=" in line)


POLICY_KEYS = {
    "thresholdRatio", "headroomTokens", "retainRatio", "retainTokens",
    "summarizationProvider", "summarizationModel", "maxTokens",
    "compactionRetries", "maxOverflowRetries",
}
COMPACTION_KEYS = POLICY_KEYS | {"auto", "modelPolicies"}
MODEL_POLICY_KEYS = {"provider", "model"} | POLICY_KEYS
PRUNER_KEYS = {"thresholdChars", "headChars", "tailChars"}
PRUNE_MARKER = "\n\n[... tool result middle pruned ...]\n\n"


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def is_ratio(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value <= 1


def policy_errors(config, name, errors):
    if "thresholdRatio" in config and not is_ratio(config["thresholdRatio"]):
        errors.append(f"{name}.thresholdRatio must be in (0, 1]")
    if "headroomTokens" in config and not (is_int(config["headroomTokens"]) and config["headroomTokens"] >= 0):
        errors.append(f"{name}.headroomTokens must be a non-negative integer")
    if "retainRatio" in config and not is_ratio(config["retainRatio"]):
        errors.append(f"{name}.retainRatio must be in (0, 1]")
    if "retainTokens" in config and not (is_int(config["retainTokens"]) and config["retainTokens"] >= 0):
        errors.append(f"{name}.retainTokens must be a non-negative integer")
    if "retainRatio" in config and "retainTokens" in config:
        errors.append(f"{name}: retainRatio and retainTokens are mutually exclusive")
    if "maxTokens" in config and not (is_int(config["maxTokens"]) and config["maxTokens"] > 0):
        errors.append(f"{name}.maxTokens must be a positive integer")
    for key in ("compactionRetries", "maxOverflowRetries"):
        if key in config and not (is_int(config[key]) and config[key] >= 0):
            errors.append(f"{name}.{key} must be a non-negative integer")
    provider = config.get("summarizationProvider")
    model = config.get("summarizationModel")
    for key, value in (("summarizationProvider", provider), ("summarizationModel", model)):
        if key in config and not isinstance(value, str):
            errors.append(f"{name}.{key} must be a string")
    if ("summarizationProvider" in config) != ("summarizationModel" in config):
        errors.append(f"{name}: summarizationProvider and summarizationModel must be set together")
    elif isinstance(provider, str) and isinstance(model, str) and (not provider) != (not model):
        errors.append(f"{name}: summarizationProvider and summarizationModel must both be empty or non-empty")
    threshold = config.get("thresholdRatio", 0.8)
    retain = config.get("retainRatio")
    if is_ratio(threshold) and is_ratio(retain) and retain >= threshold:
        errors.append(f"{name}: retainRatio must be less than thresholdRatio")


def compaction_errors(config):
    errors = []
    if not isinstance(config, dict):
        return ["BasicCompactionConfig must be an object"]
    unknown = sorted(set(config) - COMPACTION_KEYS)
    if unknown:
        errors.append(f"BasicCompactionConfig: unknown keys {unknown}")
    if "auto" in config and not isinstance(config["auto"], bool):
        errors.append("BasicCompactionConfig.auto must be a boolean")
    policy = {key: value for key, value in config.items() if key in POLICY_KEYS}
    policy_errors(policy, "BasicCompactionConfig", errors)
    if "modelPolicies" in config:
        policies = config["modelPolicies"]
        if not isinstance(policies, list):
            errors.append("BasicCompactionConfig.modelPolicies must be an array")
        else:
            seen = set()
            for index, item in enumerate(policies):
                name = f"BasicCompactionConfig.modelPolicies[{index}]"
                if not isinstance(item, dict):
                    errors.append(f"{name} must be an object")
                    continue
                extra = sorted(set(item) - MODEL_POLICY_KEYS)
                if extra:
                    errors.append(f"{name}: unknown keys {extra}")
                for key in ("provider", "model"):
                    if not isinstance(item.get(key), str) or not item.get(key):
                        errors.append(f"{name}.{key} must be a non-empty string")
                key = (item.get("provider"), item.get("model"))
                if key in seen:
                    errors.append(f"BasicCompactionConfig: duplicate model policy for {key[0]}/{key[1]}")
                seen.add(key)
                policy_errors({k: v for k, v in item.items() if k in POLICY_KEYS}, name, errors)
    return errors


def pruner_errors(config):
    errors = []
    if not isinstance(config, dict):
        return ["ToolResultPruneConfig must be an object"]
    unknown = sorted(set(config) - PRUNER_KEYS)
    if unknown:
        errors.append(f"ToolResultPruneConfig: unknown keys {unknown}")
    threshold = config.get("thresholdChars", 8192)
    head = config.get("headChars", 4096)
    tail = config.get("tailChars", 1024)
    if not (is_int(threshold) and threshold > 0):
        errors.append("ToolResultPruneConfig.thresholdChars must be a positive integer")
    for key, value in (("headChars", head), ("tailChars", tail)):
        if not (is_int(value) and value >= 0):
            errors.append(f"ToolResultPruneConfig.{key} must be a non-negative integer")
    if is_int(threshold) and threshold > 0 and is_int(head) and head >= 0 and is_int(tail) and tail >= 0:
        emitted = head + len(PRUNE_MARKER) + tail
        if emitted > threshold:
            errors.append(f"ToolResultPruneConfig: headChars + marker + tailChars ({emitted}) > thresholdChars ({threshold})")
    return errors


def main():
    with tempfile.TemporaryDirectory(prefix="dsh-witness-test-") as td, patch_env.dict(os.environ, HOME=td):
        return run_tests(Path(td))


def run_tests(root):
    failures = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Silent)
    upstream_port = server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["STUB_UPSTREAM"] = f"http://127.0.0.1:{upstream_port}"
    record = os.environ["RECORD_FILE"]

    def check(name, cond, detail=""):
        print(("PASS" if cond else "FAIL"), name, ("" if cond else detail))
        if not cond:
            failures.append(name)

    make_overlay = runpy.run_path(str(LAUNCHER))["overlay"]
    config = {"worker_model": "alternate-model", "reasoning_effort": "low",
              "host_policy": {"blocked_paths": ["/srv/private"], "blocked_commands": []}}

    def overlay(url, token, profile):
        return make_overlay(url, token, profile, config)

    expected_compaction = {"auto": True, "thresholdRatio": 0.25, "retainTokens": 36000, "maxTokens": 16384}
    expected_pruner = {"thresholdChars": 1_000_000_000, "headChars": 4096, "tailChars": 1024}
    headless = overlay("http://localhost", "stub", "headless")
    check("headless compaction",
          [p["config"] for p in headless if p.get("id") == "compaction-basic"] == [expected_compaction])
    check("headless pruner",
          [p["config"] for p in headless if p.get("id") == "tool-result-pruner"] == [expected_pruner])
    headless_metadata = [item.get("config", {}).get("metadata", {})
                         for patch in headless for item in patch.get("insert", [])
                         if item.get("id") == "witness-bridge"]
    check("headless metadata logs compaction and pruner",
          len(headless_metadata) == 1
          and headless_metadata[0].get("compaction") == expected_compaction
          and headless_metadata[0].get("pruner") == expected_pruner,
          repr(headless_metadata))
    modules = root / ".local/state/dsh-witness/tui-home/.dsh/profiles/dsh-tui/node_modules"
    agent = modules / "@deepseek-harness-tui/dsh-tui/presets/liangshen/agent.cordis.yml"
    agent.parent.mkdir(parents=True)
    agent.write_text("name: '@deepseek-ai/dsh-tool-subagent-control/list-agents'")
    control = root / ".local/node_modules/@deepseek-ai/dsh-tool-subagent-control/package.json"
    control.parent.mkdir(parents=True)
    control.write_text('{"exports": {"./list-agents": "./list.js"}}')
    tui = overlay("http://localhost", "stub", "dsh-tui")
    for patches in (headless, tui):
        defaults = next(p["config"] for p in patches if p.get("id") == "agent-default-model")
        check("configured model and effort", defaults["model"] == "alternate-model"
              and defaults["reasoningEffort"] == "low")
    tui_config = next(p["config"] for p in tui if p.get("id") == "dsh-tui")
    check("TUI model and effort", tui_config["model"] == "alternate-model" and tui_config["effort"] == tui_config["effortDefault"] == "low")
    presets = {item["config"]["preset"]: item["config"]["config"]
               for patch in tui for item in patch.get("insert", [])
               if item["id"].startswith("witness-compaction-")}
    preset_names = ("standard", "ptc", "minimal", "cordis", "liangshen")
    check("tui presets covered", set(presets) == set(preset_names))
    role = "You are a coding agent powered by the {{model}} model."
    prompt = next(p["config"] for p in headless if p.get("id") == "system-prompt")
    block = prompt["personaSuffix"]
    encoded = block.encode("utf-8")
    check("exact static brief", hashlib.sha256(encoded).hexdigest() ==
          "3d03d31fd807f5f7c085b04122d8961e822e03297a747991451071ca9abf5dca")
    check("prompt budget and no template variables", len(encoded) <= 2000 and "{{" not in block)
    check("headless keeps deployment role", prompt == {"personaPrefix": role, "personaSuffix": block})
    for name, cfg in presets.items():
        persona = {"prefix": role}
        if name == "cordis":
            persona["prefix"] += " You help the user customize DeepSeek Harness itself."
        if name in ("minimal", "liangshen"):
            persona = {"prefix": "You are a helpful software engineer assistant.",
                       "complete": True, "includeRuntimeContext": False}
        persona["prefix"] += "\n\n" + block
        expected = {"compaction-basic": expected_compaction, "persona": persona}
        if name != "minimal":
            expected["tool-result-pruner"] = expected_pruner
        check(f"{name} persona, compaction and pruner", cfg == expected)
    for profile in ("headless", "dsh-tui"):
        fresh = overlay("http://localhost:9000", "different-token", profile)
        if profile == "headless":
            check("headless prompt stable",
                  [p["config"] for p in fresh if p.get("id") == "system-prompt"] == [prompt])
        else:
            check("all preset prompts stable", [item["config"]["config"] for patch in fresh
                  for item in patch.get("insert", []) if item["id"].startswith("witness-compaction-")]
                  == list(presets.values()))
    control.write_text('{"exports": {".": "./index.js"}}')
    compat = [item for p in overlay("http://localhost", "stub", "dsh-tui") for item in p.get("insert", [])]
    declared = [item["config"] for item in compat if item.get("name") == "@deepseek-ai/dsh-agent-preset"]
    check("no duplicate liangshen", len(declared) == 1 and declared[0]["id"] == "liangshen"
          and not any(item["config"].get("preset") == "liangshen" for item in compat))
    include = declared[0]["plugins"][0]["config"]
    check("liangshen disables only redundant list-agents", include["path"] == agent.as_uri()
          and include["patches"] == [{"id": k, "config": v} for k, v in presets["liangshen"].items()]
          + [{"id": "tool-subagent-list-agents", "disabled": True}])
    agent.unlink()
    check("removed liangshen gets no patch", not any("liangshen" in item["id"]
          for p in overlay("http://localhost", "stub", "dsh-tui") for item in p.get("insert", [])))
    compaction_configs = [expected_compaction] + [cfg.get("compaction-basic") for cfg in presets.values()]
    pruner_configs = [expected_pruner] + [cfg.get("tool-result-pruner") for name, cfg in presets.items()
                                          if name != "minimal"]
    compaction_errors_found = [error for cfg in compaction_configs for error in compaction_errors(cfg)]
    pruner_errors_found = [error for cfg in pruner_configs for error in pruner_errors(cfg)]
    check("compaction config compatible", not compaction_errors_found, "; ".join(compaction_errors_found))
    check("pruner config compatible", not pruner_errors_found, "; ".join(pruner_errors_found))
    check("validator rejects unknown compaction field",
          bool(compaction_errors({**expected_compaction, "summarizationPrompt": "x"})))
    check("validator rejects unknown pruner field",
          bool(pruner_errors({**expected_pruner, "enabled": False})))

    with tempfile.TemporaryDirectory(prefix="dsh-witness-test-") as td:
        base = Path(td)
        home = build_home(base)
        tui_home = home / ".local" / "state" / "dsh-witness" / "tui-home"

        real = home / ".dsh"
        isolated = tui_home / ".dsh"
        profiles = isolated / "profiles"
        for root in (real, isolated):
            (root / "sessions").mkdir(parents=True)
            (root / ".credentials.yaml").write_text(root.parent.name)
        (real / "profiles/dsh-tui").mkdir(parents=True)
        (real / "profiles/dsh-tui/package.json").write_text("shared")
        result = run_launcher(home, ["--profile", "headless", "probe", "task"],
                              DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
                              DSH_WITNESS_ORCHESTRATOR_TOKEN_FILE="synthetic-path")
        check("headless run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("private distinct 0600 orchestrator token absent from worker",
              "authority isolated" in result.stderr and not any("ORCHESTRATOR" in name for name in env))
        check("headless HOME substituted", env.get("HOME") == str(tui_home))
        check("headless DSH_HOME isolated", env.get("DSH_HOME") == str(tui_home / ".dsh"))
        check("persistent diagnostics outside scratch", env.get("DSH_WITNESS_DIAGNOSTIC_DIR") == str(tui_home.parent / "diagnostics"))
        check("synthetic worker token present", env.get(LOCALVAR) == "witness-proxy-local")
        check("real worker key absent", GOVAR not in env)
        check("XDG cache redirected", env.get("XDG_CACHE_HOME", "").endswith("/scratch/cache"))
        check("cargo home redirected", env.get("CARGO_HOME", "").endswith("/scratch/cargo"))
        check("git config redirected", env.get("GIT_CONFIG_GLOBAL", "").endswith("/scratch/gitconfig"))
        check("npm cache redirected", env.get("npm_config_cache", "").endswith("/scratch/npm-cache"))
        check("rustup passed through read-only", env.get("RUSTUP_HOME") == str(home / ".rustup"))
        check("disk scratch", env["TMPDIR"].startswith("/var/tmp/dsh-witness-"))
        check_log_dir = Path(env.get("DSH_WITNESS_CHECK_LOG_DIR", "/nonexistent"))
        scratch_dir = Path(env.get("TMPDIR", "/nonexistent")).parent
        check("check log dir private outside scratch",
              check_log_dir.is_dir()
              and check_log_dir.lstat().st_uid == os.getuid()
              and stat.S_IMODE(check_log_dir.lstat().st_mode) == 0o700
              and check_log_dir != scratch_dir
              and scratch_dir not in check_log_dir.parents)
        check("scratch cleaned after exit", not Path(env.get("XDG_CACHE_HOME", "/nonexistent")).exists())
        check("no host gh config by default", "GH_CONFIG_DIR" not in env)

        (home / ".gitconfig").write_text(
            '[user]\nname = Example Dev\nemail = test@example.invalid\nsigningkey = ~/fixture.pub\n'
            '[gpg]\nformat = ssh\n[commit]\ngpgsign = true\n'
            '[alias]\nunsafe = !false\n[credential]\nhelper = store\n')
        for profile in ("headless", "tui"):
            gh_dir = home / (".config/gh" if profile == "headless" else "custom-gh")
            gh_dir.mkdir(parents=True)
            (gh_dir / "config.yml").write_text("editor: fixture-editor\n")
            extra = {} if profile == "headless" else {"GH_CONFIG_DIR": str(gh_dir)}
            result = run_launcher(home, [profile, "--github", "github-probe"], **extra)
            check(f"{profile} GitHub worker", result.returncode == 0, result.stderr[-400:])
            env = read_env(record)
            check(f"{profile} gh login path with isolated home", env.get("GH_CONFIG_DIR") == str(gh_dir)
                  and env.get("HOME") == str(tui_home) and env.get("DSH_HOME") == str(isolated)
                  and env.get("GH_PROMPT_DISABLED") == "1" and env.get("GIT_TERMINAL_PROMPT") == "0")
            if shutil.which("gh"):
                check(f"{profile} gh reads config offline", "fixture-editor" in result.stdout)
            check(f"{profile} Git identity and signing", "Example Dev <test@example.invalid>" in result.stdout
                  and f"user.signingkey={home}/fixture.pub" in result.stdout
                  and "commit.gpgsign=true" in result.stdout and "gpg.format=ssh" in result.stdout)
            check(f"{profile} GitHub-only credentials and URL rewrite",
                  "credential.https://github.com.helper=!gh auth git-credential" in result.stdout
                  and "https://github.com/example/repo.git" in result.stdout
                  and "git@example.org:example/repo.git" in result.stdout
                  and "helper=store" not in result.stdout and "alias.unsafe" not in result.stdout)
            git_file = Path(env["GIT_CONFIG_GLOBAL"])
            check(f"{profile} temporary Git config cleaned", git_file.parent.parent == tui_home.parent
                  and not git_file.parent.exists())

        result = run_launcher(home, ["--profile", "headless", "--inherit-home", "probe"])
        check("inherit-home run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("inherit-home keeps real HOME", env.get("HOME") == str(home))
        check("inherit-home has no DSH_HOME", "DSH_HOME" not in env)

        result = run_launcher(home, ["tui", "probe"])
        check("tui run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("tui HOME substituted", env.get("HOME") == str(tui_home))
        check("configured model reaches saved TUI selection",
              json.loads((tui_home / ".dsh-tui/model.json").read_text())["model"] == "alternate-model")
        check("tui backend set", env.get("DSH_TUI_BACKEND") == "dsh")
        check("both profiles use shared tree", profiles.is_symlink() and profiles.samefile(real / "profiles")
              and (profiles / "dsh-tui/package.json").read_text() == "shared")
        check("tui isolates session and credential paths", env.get("DSH_HOME") == str(isolated)
              and not (isolated / "sessions").samefile(real / "sessions")
              and (isolated / ".credentials.yaml").read_text() == tui_home.name
              and (real / ".credentials.yaml").read_text() == home.name)
        profiles.unlink()
        profiles.mkdir()
        marker = profiles / "newer"
        marker.write_text("keep")
        result = run_launcher(home, ["tui"])
        check("legacy directory preserved", result.returncode != 0 and "migrate" in result.stderr
              and not profiles.is_symlink() and marker.read_text() == "keep")
        profiles.rename(isolated / "backup")
        profiles.symlink_to(real)
        result = run_launcher(home, ["headless", "probe"])
        check("unexpected link preserved and rejected", result.returncode != 0 and "migrate" in result.stderr
              and profiles.samefile(real))
        profiles.unlink()
        (real / "profiles").chmod(0o777)
        result = run_launcher(home, ["tui"])
        check("rejects unsafe shared permissions", result.returncode != 0 and "permissions" in result.stderr
              and not profiles.is_symlink())
        (real / "profiles").chmod(0o700)
        custom = home / "custom"
        result = run_launcher(home, ["headless", "probe"], DSH_HOME=str(custom))
        check("custom source only shares profiles", result.returncode == 0
              and profiles.samefile(custom / "profiles") and read_env(record)["DSH_HOME"] == str(isolated))
        profiles.unlink()
        result = run_launcher(home, ["--help"])
        check("help also isolates DSH_HOME", result.returncode == 0 and read_env(record)["DSH_HOME"] == str(isolated)
              and profiles.samefile(real / "profiles"))

        receipt_path = base / "receipts" / "out.json"
        result = run_launcher(
            home,
            ["--profile", "headless", "--acceptance-mode", "enforce_explicit", "--receipt-file", str(receipt_path), "exit-code-probe", "7"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
            DSH_WITNESS_RECEIPT_FILE=str(base / "unused-env-receipt.json"),
            DSH_WITNESS_ACCEPTANCE_MODE="shadow",
        )
        env = read_env(record)
        receipt_exists = receipt_path.is_file()
        receipt_mode = stat.S_IMODE(receipt_path.stat().st_mode) if receipt_exists else None
        receipt_data = json.loads(receipt_path.read_text()) if receipt_exists else {}
        check("receipt preserves native dsh exit code", result.returncode == 7, result.stderr[-400:])
        check("receipt written atomically with mode 0600",
              receipt_exists and receipt_mode == 0o600
              and receipt_data.get("schema_version") == 1
              and receipt_data.get("status") == "no_explicit_contract"
              and receipt_data.get("acceptance_mode") == "enforce_explicit",
              repr((receipt_exists, receipt_mode, receipt_data)))
        check("receipt path and acceptance env stripped from worker",
              "DSH_WITNESS_RECEIPT_FILE" not in env
              and "DSH_WITNESS_ACCEPTANCE_MODE" not in env
              and "DSH_WITNESS_CONTRACT_FILE" not in env
              and env.get("DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE") == "enforce_explicit"
              and str(receipt_path) not in repr(env)
              and not (base / "unused-env-receipt.json").exists(),
              repr({k: v for k, v in env.items() if "WITNESS" in k or "RECEIPT" in k}))
        bad_mode = run_launcher(home, ["--profile", "headless", "--acceptance-mode", "invalid", "probe"])
        check("launcher rejects invalid --acceptance-mode",
              bad_mode.returncode != 0 and "acceptance-mode" in bad_mode.stderr)
        real_parent = base / "real-receipts"
        real_parent.mkdir(mode=0o700)
        sym_parent = base / "sym-receipts"
        sym_parent.symlink_to(real_parent)
        sym_receipt = sym_parent / "out.json"
        sym_res = run_launcher(
            home,
            ["--profile", "headless", "--receipt-file", str(sym_receipt), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("launcher refuses symlinked receipt parent directory",
              sym_res.returncode != 0 and "symlink" in sym_res.stderr and not (real_parent / "out.json").exists(),
              sym_res.stderr[-400:])

        result = run_launcher(home, ["tui", "--inherit-home", "probe"])
        check("tui rejects --inherit-home", result.returncode != 0 and "--inherit-home" in result.stderr)

        bridge = home / ".local" / "lib" / "dsh-witness" / "witness-bridge.mjs"
        mode = bridge.stat().st_mode
        bridge.chmod(mode | stat.S_IWOTH)
        result = run_launcher(home, ["--profile", "headless", "probe"])
        check("hardening rejects other-writable bridge", result.returncode != 0 and "writable beyond its owner" in result.stderr)
        bridge.chmod(mode)

        detector = bridge.with_name("witness-progress.mjs")
        detector.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable detector", result.returncode != 0 and "progress detector" in result.stderr)
        detector.chmod(mode)

        evidence = bridge.with_name("witness-evidence.mjs")
        evidence.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable evidence manager", result.returncode != 0 and "evidence manager" in result.stderr)
        evidence.chmod(mode)

        verifier = bridge.with_name("witness-verifier.mjs")
        verifier.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable verifier", result.returncode != 0 and "verifier" in result.stderr)
        verifier.chmod(mode)

        check_engine = bridge.with_name("witness-check.mjs")
        check_engine.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable check engine", result.returncode != 0 and "check engine" in result.stderr)
        check_engine.chmod(mode)

        result = run_launcher(home, ["--check"])
        check("check exits 0", result.returncode == 0, result.stderr[-400:])
        check("check prints health line", "healthy" in result.stdout)
        for sig, code in (("TERM", 143), ("INT", 130)):
            result = run_launcher(home, ["signal-probe", sig])
            check(f"SIG{sig} drains worker", result.returncode == code and not result.stderr, result.stderr[-400:])
            check(f"SIG{sig} removes scratch", not Path(read_env(record)["TMPDIR"]).exists())
        link = base / "scratch-link"
        link.symlink_to(home)
        result = run_launcher(home, ["probe"], DSH_WITNESS_SCRATCH_DIR=str(link))
        check("scratch rejects symlinks", result.returncode != 0 and "symlinks" in result.stderr)
        checks_root = base / "checks-scratch"
        checks_root.mkdir(mode=0o700)
        checks_root.chmod(0o700)
        checks_link = base / "checks-link"
        checks_link.mkdir(mode=0o700)
        (checks_root / "checks").symlink_to(checks_link)
        result = run_launcher(home, ["probe"], DSH_WITNESS_SCRATCH_DIR=str(checks_root))
        check("checks rejects symlinks", result.returncode != 0 and "check log root" in result.stderr)

        rev_file = home / ".local" / "lib" / "dsh-witness" / "revision"
        installed_launcher = home / ".local" / "bin" / "dsh-witness"
        shutil.copy2(LAUNCHER, installed_launcher)
        installed_launcher.chmod(0o755)
        rev_file.write_text("deadbeef\n")
        rev_file.chmod(0o600)
        base_env = {"PATH": os.environ["PATH"], "HOME": str(home), "RECORD_FILE": os.environ["RECORD_FILE"]}
        result = subprocess.run([sys.executable, str(installed_launcher), "--check"],
                                env=base_env, capture_output=True, text=True, timeout=60)
        check("installed launcher reports revision from file",
              result.returncode == 0 and "bridge=deadbeef" in result.stdout and "proxy=" in result.stdout,
              result.stdout + result.stderr)
        result = subprocess.run([sys.executable, str(installed_launcher), "--check"],
                                env=dict(base_env, DSH_WITNESS_BRIDGE_REVISION="override1"),
                                capture_output=True, text=True, timeout=60)
        check("env overrides revision file", result.returncode == 0 and "bridge=override1" in result.stdout,
              result.stdout + result.stderr)
        rev_file.chmod(0o664)
        launcher_ns = runpy.run_path(str(installed_launcher))
        check("launcher rejects group-writable revision file",
              launcher_ns["read_revision_file"](rev_file) is None)
        rev_file.unlink()
        real_rev = rev_file.with_name("real-revision")
        real_rev.write_text("symrev\n")
        real_rev.chmod(0o600)
        rev_file.symlink_to(real_rev)
        check("launcher rejects symlink revision file",
              launcher_ns["read_revision_file"](rev_file) is None)
        rev_file.unlink()
        real_rev.unlink()

        # Pass 2: --contract-file validation, rejection before spawning dsh, and
        # self-contained launcher -> proxy -> real witness-bridge.mjs -> receipt E2E.
        ws = base / "e2e-workspace"
        ws.mkdir(mode=0o700)
        (ws / "ok.test.js").write_text("require('node:test')('ok', () => {});\n")
        contract_path = base / "contract.json"
        contract_path.write_text(json.dumps({
            "contract_id": "ci-contract",
            "task_mode": "fix",
            "obligations": [{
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
            }],
        }))
        e2e_receipt = base / "e2e-receipt.json"
        # Mismatched mode rejected before spawning dsh.
        for bad_m in ("off", "shadow"):
            bad_res = run_launcher(
                home,
                ["--profile", "headless", "--acceptance-mode", bad_m, "--contract-file", str(contract_path), "--receipt-file", str(e2e_receipt), "probe"],
                DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
            )
            bad_rcpt = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
            check(f"contract-file rejects --acceptance-mode {bad_m}",
                  bad_res.returncode != 0 and bad_rcpt.get("status") == "invalid_contract",
                  bad_res.stderr + repr(bad_rcpt))

        # Symlink, oversized, and invalid JSON contract files rejected before spawning dsh.
        sym_contract = base / "contract.link"
        sym_contract.symlink_to(contract_path)
        sym_c_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(sym_contract), "--receipt-file", str(e2e_receipt), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("contract-file rejects symlink target",
              sym_c_res.returncode != 0 and "symlink" in sym_c_res.stderr,
              sym_c_res.stderr[-300:])

        big_contract = base / "big-contract.json"
        big_contract.write_text("{" + " " * (65 * 1024) + "}")
        big_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(big_contract), "--receipt-file", str(e2e_receipt), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("contract-file rejects oversized file",
              big_res.returncode != 0 and "exceeds" in big_res.stderr,
              big_res.stderr[-300:])

        bad_json = base / "bad.json"
        bad_json.write_text("{not-json")
        bad_j_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(bad_json), "--receipt-file", str(e2e_receipt), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("contract-file rejects invalid JSON",
              bad_j_res.returncode != 0 and "JSON" in bad_j_res.stderr,
              bad_j_res.stderr[-300:])

        # Invalid contract schema rejected by proxy before spawning dsh (writes error receipt).
        bad_schema = base / "bad-schema.json"
        bad_schema.write_text(json.dumps({"contract_id": "bad", "task_mode": "fix", "obligations": []}))
        marker_file = base / "dsh-spawned"
        dsh_bin = home / ".local/bin/dsh"
        orig_dsh = dsh_bin.read_text()
        mock_mjs = base / "mock-dsh.mjs"
        mock_mjs.write_text(f"""import {{ spawn }} from "node:child_process";
import {{ readFileSync, writeFileSync }} from "node:fs";

const args = process.argv.slice(2);
const task = args[args.length - 1];
if (task === "spawn-marker") {{
  writeFileSync({json.dumps(str(marker_file))}, "spawned");
  process.exit(0);
}}
const envOut = Object.entries(process.env).map(([k, v]) => `${{k}}=${{v}}`).join("\\n") + "\\n";
writeFileSync(process.env.RECORD_FILE, envOut);
const patchIdx = args.indexOf("--patch");
const patches = JSON.parse(readFileSync(args[patchIdx + 1], "utf8"));
const bridgeRow = patches.flatMap((p) => p.insert || []).find((i) => i.id === "witness-bridge");
const bridge = await import(bridgeRow.name);
const hooks = new Map();
const tools = new Map();
const services = {{
  sandboxPolicy: {{ resolve: () => ({{ mode: "workspace-write", workspaceRoot: process.cwd() }}) }},
  sandbox: {{ confine: (argv) => argv }},
  shellEnv: {{ collect: () => ({{ PATH: process.env.PATH || "" }}) }},
  subprocess: {{
    spawn(opts) {{
      const child = spawn(opts.argv[0], opts.argv.slice(1), {{ cwd: opts.cwd, env: opts.env, stdio: ["ignore", "pipe", "pipe"] }});
      const done = new Promise((resolve, reject) => {{
        child.once("error", reject);
        child.once("exit", (code, signal) => resolve({{ exitCode: code, signal }}));
      }});
      done.catch(() => {{}});
      return {{
        stdout: child.stdout,
        stderr: child.stderr,
        done,
        terminate() {{ try {{ child.kill("SIGTERM"); }} catch {{}} }},
        waitForExit() {{ return done; }},
      }};
    }},
  }},
}};
const ctx = {{
  get(name) {{ return services[name]; }},
  tools: {{
    guard() {{}},
    register(def) {{ tools.set(def.name, def); return () => tools.delete(def.name); }},
  }},
  commands: {{ register() {{}} }},
  on(event, fn) {{ hooks.set(event, fn); }},
}};
const origFetch = globalThis.fetch;
let dropEvents = false;
let dropEventsRemaining = 0;
let dropAccept = false;
const pendingFetches = [];
globalThis.fetch = (url, init) => {{
  const path = typeof url === "string" ? new URL(url).pathname : "";
  if ((dropEvents || dropEventsRemaining > 0) && path === "/witness/events") {{
    if (dropEventsRemaining > 0) dropEventsRemaining -= 1;
    return Promise.resolve(new Response("unavailable", {{ status: 503 }}));
  }}
  if (dropAccept && path === "/witness/accept") {{
    return Promise.resolve(new Response("unavailable", {{ status: 503 }}));
  }}
  const p = origFetch(url, init);
  pendingFetches.push(p);
  return p;
}};
bridge.apply(ctx, bridgeRow.config);
const agent = {{ id: "ci-agent", session: {{ id: "ci-agent" }}, steered: [], steer(m) {{ this.steered.push(m); }} }};
if (task === "unfinalized-e2e") {{
  await hooks.get("agent/pre-step")({{ agent, messages: [{{ source: {{ kind: "user" }}, content: "Do not accept" }}], step: 1, turn: 1 }}, () => ({{ kind: "enter", messages: [] }}));
  process.exit(0);
}}
await hooks.get("agent/pre-step")({{ agent, messages: [{{ source: {{ kind: "user" }}, content: task === "continue" ? "continue" : "Run tests" }}], step: 1, turn: 1 }}, () => ({{ kind: "enter", messages: [] }}));
const runCheck = tools.get("run_check");
const checkArgs = {{ program: "node", args: ["--test"], workdir: process.cwd() }};
const exec = {{ callId: "ci-call-1", name: "run_check", arguments: checkArgs, agent, session: agent.session, workingDirectory: process.cwd() }};
await hooks.get("tools/pre-execute")(exec, () => Promise.resolve({{ kind: "allow" }}));
const res = await hooks.get("tools/execute")(exec, () => runCheck.execute(checkArgs, exec));
const toolResult = {{ status: "completed", value: res }};
await hooks.get("tools/result")(exec, toolResult);
await hooks.get("tools/post-execute")(exec, toolResult, () => Promise.resolve({{}}));
await hooks.get("agent/turn-stopping")({{ agent }});
if (task === "turn503-abort-e2e") {{
  dropEvents = true;
  const step2 = await hooks.get("agent/pre-step")({{ agent, messages: [{{ source: {{ kind: "user" }}, content: "Second turn after accept" }}], step: 1, turn: 2 }}, () => ({{ kind: "enter", messages: [] }}));
  if (step2?.kind !== "reject" || step2?.reason !== "turn_start_unavailable") {{
    process.stderr.write(`expected turn_start_unavailable reject, got ${{JSON.stringify(step2)}}\\n`);
    process.exit(9);
  }}
  process.exit(0);
}}
if (task === "turn503-recover-e2e") {{
  dropEventsRemaining = 2;
  const failArgs = {{ program: "node", args: ["--test", "--test-name-pattern=no-such-test"], workdir: process.cwd() }};
  const exec2 = {{ callId: "ci-call-2", name: "run_check", arguments: failArgs, agent, session: agent.session, workingDirectory: process.cwd() }};
  await hooks.get("tools/pre-execute")(exec2, () => Promise.resolve({{ kind: "allow" }}));
  const res2 = await hooks.get("tools/execute")(exec2, () => runCheck.execute(failArgs, exec2));
  const toolResult2 = {{ status: "completed", value: res2 }};
  await hooks.get("tools/result")(exec2, toolResult2);
  await hooks.get("tools/post-execute")(exec2, toolResult2, () => Promise.resolve({{}}));
  const step2 = await hooks.get("agent/pre-step")({{ agent, messages: [{{ source: {{ kind: "user" }}, content: "Recovered turn" }}], step: 1, turn: 2 }}, () => ({{ kind: "enter", messages: [] }}));
  if (step2?.kind !== "enter") {{
    process.stderr.write(`expected recovered turn enter, got ${{JSON.stringify(step2)}}\\n`);
    process.exit(9);
  }}
  await hooks.get("agent/turn-stopping")({{ agent }});
  await Promise.allSettled(pendingFetches);
  process.exit(0);
}}
if (task === "rerun503-e2e") {{
  dropEvents = true;
  dropAccept = true;
  const failArgs = {{ program: "node", args: ["--test", "--test-name-pattern=no-such-test"], workdir: process.cwd() }};
  const exec2 = {{ callId: "ci-call-2", name: "run_check", arguments: failArgs, agent, session: agent.session, workingDirectory: process.cwd() }};
  await hooks.get("tools/pre-execute")(exec2, () => Promise.resolve({{ kind: "allow" }}));
  const res2 = await hooks.get("tools/execute")(exec2, () => runCheck.execute(failArgs, exec2));
  const toolResult2 = {{ status: "completed", value: res2 }};
  await hooks.get("tools/result")(exec2, toolResult2);
  await hooks.get("tools/post-execute")(exec2, toolResult2, () => Promise.resolve({{}}));
  await hooks.get("agent/turn-stopping")({{ agent }});
  await Promise.allSettled(pendingFetches);
  await new Promise((r) => setImmediate(r));
  process.exit(0);
}}
if (task === "resume-abort-e2e") {{
  await hooks.get("agent/disposed")({{ agent }});
  const resumed = {{ id: "ci-agent", session: {{ id: "ci-agent" }}, steered: [], steer(m) {{ this.steered.push(m); }} }};
  const step2 = await hooks.get("agent/pre-step")({{ agent: resumed, messages: [{{ source: {{ kind: "user" }}, content: "continue" }}], step: 1, turn: 2 }}, () => ({{ kind: "enter", messages: [] }}));
  if (step2?.kind !== "enter") {{
    process.stderr.write(`expected resumed enter, got ${{JSON.stringify(step2)}}\\n`);
    process.exit(9);
  }}
  process.exit(0);
}}
if (task === "resume-inject-new-turn-e2e") {{
  await hooks.get("agent/disposed")({{ agent }});
  const resumed = {{ id: "ci-agent", session: {{ id: "ci-agent" }}, steered: [], steer(m) {{ this.steered.push(m); }} }};
  const step2 = await hooks.get("agent/pre-step")({{ agent: resumed, messages: [], step: 1, turn: 2 }}, () => ({{ kind: "enter", messages: [{{ source: {{ kind: "user" }}, content: "continue" }}] }}));
  if (step2?.kind !== "enter") {{
    process.stderr.write(`expected inject new-turn resume enter, got ${{JSON.stringify(step2)}}\\n`);
    process.exit(9);
  }}
  process.exit(0);
}}
if (task === "resume-inject-503-e2e") {{
  await hooks.get("agent/disposed")({{ agent }});
  dropEvents = true;
  const resumed = {{ id: "ci-agent", session: {{ id: "ci-agent" }}, steered: [], steer(m) {{ this.steered.push(m); }} }};
  const step2 = await hooks.get("agent/pre-step")({{ agent: resumed, messages: [], step: 1, turn: 1 }}, () => ({{ kind: "enter", messages: [{{ source: {{ kind: "user" }}, content: "continue" }}] }}));
  if (step2?.kind !== "reject" || step2?.reason !== "turn_start_unavailable") {{
    process.stderr.write(`expected inject resume reject, got ${{JSON.stringify(step2)}}\\n`);
    process.exit(9);
  }}
  process.exit(0);
}}
if (task === "stale-e2e") {{
  writeFileSync("ok.test.js", "require('node:test')('mutated', () => {{}});\\n");
  process.exit(0);
}}
process.exit(task === "exit-42-e2e" ? 42 : 0);
""")
        dsh_bin.write_text(f"""#!/bin/sh
exec node {json.dumps(str(mock_mjs))} "$@"
""")
        dsh_bin.chmod(0o755)
        bad_schema_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(bad_schema), "--receipt-file", str(e2e_receipt), "spawn-marker"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        bad_schema_rcpt = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("proxy-rejected contract aborts before spawning dsh",
              bad_schema_res.returncode != 0
              and not marker_file.exists()
              and bad_schema_rcpt.get("status") == "contract_registration_failed",
              bad_schema_res.stderr + repr(bad_schema_rcpt))

        # Full launcher -> proxy -> real witness-bridge.mjs -> run-bind -> run_check -> accept -> receipt E2E.
        e2e_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "exit-42-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
                "DSH_WITNESS_CONTRACT_FILE": str(base / "unused-env-contract.json"),
            },
            capture_output=True, text=True, timeout=60,
        )
        e2e_env = read_env(record)
        e2e_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("CI contract-file E2E accepts, scopes run_id, and preserves exit code",
              e2e_res.returncode == 42
              and e2e_receipt.is_file()
              and stat.S_IMODE(e2e_receipt.stat().st_mode) == 0o600
              and e2e_data.get("status") == "accepted"
              and e2e_data.get("contract_id") == "ci-contract"
              and e2e_data.get("enforced") is True
              and e2e_data.get("run_id") == e2e_env.get("DSH_WITNESS_RUN_ID")
              and e2e_env.get("DSH_WITNESS_EXPECTED_ACCEPTANCE_MODE") == "enforce_explicit"
              and "DSH_WITNESS_CONTRACT_FILE" not in e2e_env
              and "DSH_WITNESS_ORCHESTRATOR_TOKEN" not in e2e_env,
              e2e_res.stderr[-600:] + repr(e2e_data))

        # Bound but unfinalized run -> status: not_finalized (no stale previous receipt retained).
        unf_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "unfinalized-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        unf_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("unfinalized run overwrites receipt with not_finalized",
              unf_res.returncode == 0
              and unf_data.get("status") == "not_finalized"
              and unf_data.get("run_id") != e2e_data.get("run_id"),
              unf_res.stderr[-600:] + repr(unf_data))

        # Workspace mutated after acceptance -> status: receipt_stale.
        stale_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "stale-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        stale_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("post-accept drift yields receipt_stale",
              stale_res.returncode == 0 and stale_data.get("status") == "receipt_stale",
              stale_res.stderr[-600:] + repr(stale_data))

        # --contract-file with --check rejected.
        chk_c = run_launcher(
            home,
            ["--contract-file", str(contract_path), "--check"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("contract-file rejects --check",
              chk_c.returncode != 0 and "--check" in chk_c.stderr,
              chk_c.stderr[-300:])

        # Symlinked contract parent directory rejected.
        real_cdir = base / "real-contracts"
        real_cdir.mkdir(mode=0o700)
        (real_cdir / "c.json").write_text(contract_path.read_text())
        sym_cdir = base / "sym-contracts"
        sym_cdir.symlink_to(real_cdir)
        sym_cd_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(sym_cdir / "c.json"), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("contract-file rejects symlinked parent directory",
              sym_cd_res.returncode != 0 and "symlink" in sym_cd_res.stderr,
              sym_cd_res.stderr[-300:])

        # Group-writable receipt directory inside workspace refused.
        unsafe_dir = ws / "public-receipts"
        unsafe_dir.mkdir()
        unsafe_dir.chmod(0o775)
        unsafe_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(unsafe_dir / "out.json"), "exit-42-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        check("unsafe group-writable receipt dir inside workspace refused",
              unsafe_res.returncode != 0 and "unsafe" in unsafe_res.stderr and not (unsafe_dir / "out.json").exists(),
              unsafe_res.stderr[-400:])

        # --contract-file and --receipt-file pointing to same path (or hardlink) rejected without clobbering contract.
        orig_contract_bytes = contract_path.read_bytes()
        same_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(contract_path), "--receipt-file", str(contract_path), "spawn-marker"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("same contract and receipt path rejected without clobbering",
              same_res.returncode != 0
              and "same file" in same_res.stderr
              and not marker_file.exists()
              and contract_path.read_bytes() == orig_contract_bytes,
              same_res.stderr[-300:])

        hard_receipt = base / "contract-hardlink.json"
        os.link(contract_path, hard_receipt)
        hard_res = run_launcher(
            home,
            ["--profile", "headless", "--contract-file", str(contract_path), "--receipt-file", str(hard_receipt), "spawn-marker"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        check("hardlinked contract and receipt path rejected without clobbering",
              hard_res.returncode != 0
              and "alias" in hard_res.stderr
              and not marker_file.exists()
              and contract_path.read_bytes() == orig_contract_bytes,
              hard_res.stderr[-300:])
        hard_receipt.unlink()

        # Checkpointed prior run + "continue" with a new --contract-file still calls /witness/run-bind and accepts.
        cont_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "continue"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        cont_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("continue after prior checkpoint still binds new run_id",
              cont_res.returncode == 0
              and cont_data.get("status") == "accepted"
              and cont_data.get("run_id") != stale_data.get("run_id"),
              cont_res.stderr[-600:] + repr(cont_data))

        # HTTP 503 connectivity-loss regressions against real witness-proxy + bridge + launcher:
        # 1) turn_started lost and turn aborted after turn 1 accepted -> infrastructure_error (never accepted).
        t503_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "turn503-abort-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        t503_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("turn_started 503 abort rejects turn and emits infrastructure_error",
              t503_res.returncode == 0
              and t503_data.get("status") == "infrastructure_error"
              and t503_data.get("error") == "turn_start_unavailable",
              t503_res.stderr[-600:] + repr(t503_data))

        # 2) event lost, then connection recovers and turn_started delivers history_lost -> incomplete preserved.
        rec_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "turn503-recover-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        rec_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("recovered turn_started with history_lost preserves incomplete verdict",
              rec_res.returncode == 0
              and rec_data.get("status") == "incomplete",
              rec_res.stderr[-600:] + repr(rec_data))

        # 3) failed rerun while /witness/events and /witness/accept return 503 -> infrastructure_error (never accepted).
        rr_res = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "rerun503-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        rr_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("failed rerun with events+accept 503 emits infrastructure_error",
              rr_res.returncode == 0
              and rr_data.get("status") == "infrastructure_error"
              and rr_data.get("error") in ("event_delivery_failed", "accept_unavailable"),
              rr_res.stderr[-600:] + repr(rr_data))

        # Resumed session via continue after agent/disposed and exit before turn-stopping -> not_finalized (never stale accepted).
        res_abort = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "resume-abort-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        res_abort_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("resumed continue exiting before turn-stopping yields not_finalized",
              res_abort.returncode == 0 and res_abort_data.get("status") == "not_finalized",
              res_abort.stderr[-600:] + repr(res_abort_data))

        # Resumed session via inject() continue with a changed turn number exiting before turn-stopping -> not_finalized.
        res_inj_nt = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "resume-inject-new-turn-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        res_inj_nt_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("resumed inject() continue on changed turn exiting early yields not_finalized",
              res_inj_nt.returncode == 0 and res_inj_nt_data.get("status") == "not_finalized",
              res_inj_nt.stderr[-600:] + repr(res_inj_nt_data))

        # Resumed session via inject() continue while /witness/events returns 503 -> infrastructure_error.
        res_inj = subprocess.run(
            [sys.executable, "-B", "-c", AUDIT_LAUNCH, str(LAUNCHER),
             "--profile", "headless", "--contract-file", str(contract_path),
             "--receipt-file", str(e2e_receipt), "resume-inject-503-e2e"],
            cwd=ws,
            env={
                "PATH": os.environ["PATH"],
                "HOME": str(home),
                "RECORD_FILE": os.environ["RECORD_FILE"],
                "DSH_WITNESS_ORCHESTRATOR_TOKEN": "a" * 64,
            },
            capture_output=True, text=True, timeout=60,
        )
        res_inj_data = json.loads(e2e_receipt.read_text()) if e2e_receipt.is_file() else {}
        check("resumed inject() continue on events 503 rejects and emits infrastructure_error",
              res_inj.returncode == 0
              and res_inj_data.get("status") == "infrastructure_error"
              and res_inj_data.get("error") == "turn_start_unavailable",
              res_inj.stderr[-600:] + repr(res_inj_data))

        # read_bridge_fault fails closed on corrupt, mismatched run_id, missing (when required), and symlinked status files.
        ok_status = base / "ok-status.json"
        ok_status.write_text(json.dumps({"status": "ok", "run_id": "run-a"}))
        ok_status.chmod(0o600)
        check("read_bridge_fault accepts ok marker with matching run_id",
              launcher_ns["read_bridge_fault"](ok_status, "run-a", require_status_file=True) is None)
        check("read_bridge_fault rejects ok marker with mismatched run_id",
              launcher_ns["read_bridge_fault"](ok_status, "run-b", require_status_file=True) == "invalid_bridge_status")
        ok_no_rid = base / "ok-no-rid.json"
        ok_no_rid.write_text(json.dumps({"status": "ok"}))
        ok_no_rid.chmod(0o600)
        check("read_bridge_fault rejects ok marker missing run_id when required",
              launcher_ns["read_bridge_fault"](ok_no_rid, "run-a", require_status_file=True) == "invalid_bridge_status")
        check("read_bridge_fault fails closed on missing required status file",
              launcher_ns["read_bridge_fault"](base / "absent-status.json", "run-a", require_status_file=True) == "missing_bridge_status")
        check("read_bridge_fault allows missing optional status file",
              launcher_ns["read_bridge_fault"](base / "absent-status.json", "run-a", require_status_file=False) is None)
        corrupt_status = base / "corrupt-status.json"
        corrupt_status.write_text("{bad")
        corrupt_status.chmod(0o600)
        check("read_bridge_fault fails closed on corrupt JSON",
              launcher_ns["read_bridge_fault"](corrupt_status, "run-a") == "invalid_bridge_status")
        mismatch_status = base / "mismatch-status.json"
        mismatch_status.write_text(json.dumps({"status": "infrastructure_error", "error": "x", "run_id": "run-b"}))
        mismatch_status.chmod(0o600)
        check("read_bridge_fault fails closed on mismatched run_id",
              launcher_ns["read_bridge_fault"](mismatch_status, "run-a") == "invalid_bridge_status")
        sym_status = base / "sym-status.json"
        sym_status.symlink_to(mismatch_status)
        check("read_bridge_fault fails closed on symlinked status file",
              launcher_ns["read_bridge_fault"](sym_status, "run-b") == "invalid_bridge_status")

        # Mid-run receipt write failure (directory swapped to non-writable during run) returns non-zero exit code.
        ro_dir = base / "ro-receipts"
        ro_dir.mkdir(mode=0o700)
        ro_receipt = ro_dir / "out.json"
        ro_receipt.write_text('{"status":"accepted"}\n')
        ro_receipt.chmod(0o600)
        dsh_ro_mjs = base / "mock-ro-dsh.mjs"
        dsh_ro_mjs.write_text(f"""import {{ chmodSync }} from "node:fs";
chmodSync({json.dumps(str(ro_dir))}, 0o500);
process.exit(0);
""")
        dsh_bin.write_text(f"""#!/bin/sh
exec node {json.dumps(str(dsh_ro_mjs))} "$@"
""")
        dsh_bin.chmod(0o755)
        ro_res = run_launcher(
            home,
            ["--profile", "headless", "--receipt-file", str(ro_receipt), "probe"],
            DSH_WITNESS_ORCHESTRATOR_TOKEN="a" * 64,
        )
        # Note: if running as root, chmod 0500 may still be writable; skip assertion only in that case.
        if os.geteuid() != 0:
            check("mid-run receipt write failure returns non-zero exit code",
                  ro_res.returncode == 1 and "receipt write failed" in ro_res.stderr,
                  ro_res.stderr[-400:])
        ro_dir.chmod(0o700)

        dsh_bin.write_text(orig_dsh)
        dsh_bin.chmod(0o755)

    server.shutdown()
    print("failures:", failures if failures else "none")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
