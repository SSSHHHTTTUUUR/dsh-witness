#!/usr/bin/env bash
# Build witness-proxy, atomically install dsh-witness + runtime + revision into ~/.local,
# print SHA-256 checksums, and run `dsh-witness --check`.
set -euo pipefail

skip_check=0
for arg in "$@"; do
    case "$arg" in
        --skip-check) skip_check=1 ;;
        -h|--help)
            echo "Usage: scripts/install-local.sh [--skip-check]"
            exit 0
            ;;
        *)
            echo "install-local: unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

: "${HOME:?HOME is required}"
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
bin_dir="$HOME/.local/bin"
lib_dir="$HOME/.local/lib/dsh-witness"
cfg_dir="$HOME/.config/dsh"

# Refuse to replace binaries while dsh-witness or witness-proxy is running.
running=$(python3 - <<'PY'
import os
from pathlib import Path

self_pid = os.getpid()
parent_pid = os.getppid()
targets = {"dsh-witness", "witness-proxy"}
found = []
for entry in Path("/proc").iterdir():
    if not entry.name.isdigit():
        continue
    pid = int(entry.name)
    if pid in (self_pid, parent_pid):
        continue
    try:
        raw = (entry / "cmdline").read_bytes()
    except OSError:
        continue
    if not raw:
        continue
    argv = [part.decode("utf-8", "replace") for part in raw.rstrip(b"\0").split(b"\0")]
    if not argv:
        continue
    head = os.path.basename(argv[0])
    matched = head in targets
    if not matched and (head.startswith("python") or head.startswith("ld-linux") or head in ("sh", "bash")):
        if "-c" not in argv[1:3]:
            for arg in argv[1:5]:
                if arg.startswith("-"):
                    continue
                if os.path.basename(arg) in targets:
                    matched = True
                    break
    if matched:
        found.append(f"{pid}: {' '.join(argv[:3])}")
if found:
    print("\n".join(found))
PY
)
if [ -n "$running" ]; then
    printf 'install-local: refusing install while dsh-witness/witness-proxy is running:\n%s\n' "$running" >&2
    exit 1
fi

revision="${WITNESS_PROXY_REVISION:-}"
revision="${revision%%$'\n'*}"
revision="${revision#"${revision%%[![:space:]]*}"}"
revision="${revision%"${revision##*[![:space:]]}"}"
if [ -z "$revision" ]; then
    if head_rev=$(git -C "$root" rev-parse --short HEAD 2>/dev/null) && [ -n "$head_rev" ]; then
        if [ -n "$(git -C "$root" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
            revision="${head_rev}-dirty"
        else
            revision="$head_rev"
        fi
    else
        revision="unknown"
    fi
fi

(
    cd -- "$root"
    WITNESS_PROXY_REVISION="$revision" cargo build --release --locked
)

tmp_files=()
cleanup() {
    for f in "${tmp_files[@]:-}"; do
        [ -n "$f" ] && rm -f -- "$f"
    done
}
trap cleanup EXIT INT TERM

atomic_install() {
    local mode="$1" src="$2" dst="$3" dir tmp
    dir=$(dirname -- "$dst")
    mkdir -p -- "$dir"
    tmp=$(mktemp "$dir/.install.XXXXXX")
    tmp_files+=("$tmp")
    install -m "$mode" -- "$src" "$tmp"
    mv -f -- "$tmp" "$dst"
}

rev_tmp=$(mktemp)
tmp_files+=("$rev_tmp")
printf '%s\n' "$revision" > "$rev_tmp"

mkdir -p -m 0755 -- "$bin_dir" "$lib_dir"
atomic_install 0755 "$root/scripts/dsh-witness-launcher.py" "$bin_dir/dsh-witness"
atomic_install 0700 "$root/target/release/witness-proxy" "$lib_dir/witness-proxy"
for module in witness-bridge.mjs witness-evidence.mjs witness-progress.mjs witness-verifier.mjs witness-check.mjs; do
    atomic_install 0600 "$root/bridge/$module" "$lib_dir/$module"
done
atomic_install 0600 "$rev_tmp" "$lib_dir/revision"

if [ -e "$cfg_dir/witness.toml" ]; then
    printf 'kept existing %s\n' "$cfg_dir/witness.toml"
else
    mkdir -p -m 0700 -- "$cfg_dir"
    atomic_install 0600 "$root/config.example.toml" "$cfg_dir/witness.toml"
    printf 'installed example %s; review it before use\n' "$cfg_dir/witness.toml"
fi

printf 'revision: %s\n' "$revision"
sha256sum \
    "$bin_dir/dsh-witness" \
    "$lib_dir/witness-proxy" \
    "$lib_dir/witness-bridge.mjs" \
    "$lib_dir/witness-evidence.mjs" \
    "$lib_dir/witness-progress.mjs" \
    "$lib_dir/witness-verifier.mjs" \
    "$lib_dir/witness-check.mjs" \
    "$lib_dir/revision"

if [ "$skip_check" -eq 0 ]; then
    "$bin_dir/dsh-witness" --check
fi
