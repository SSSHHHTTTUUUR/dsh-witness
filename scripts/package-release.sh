#!/usr/bin/env bash
# Build the Linux x86-64 release layout, tarball, individual assets and
# SHA256SUMS. Run from the repository root after `cargo test`.
set -euo pipefail

version="${1:-$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)}"
[ -n "$version" ] || { echo "package-release: cannot read Cargo.toml version" >&2; exit 2; }
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?(\+[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$ ]]; then
    echo "package-release: invalid semver version: $version" >&2
    exit 2
fi
name="witness-proxy-v${version}-linux-x86_64"
target_dir="${CARGO_TARGET_DIR:-target}"
stage_root="$target_dir/release/stage"
stage="$stage_root/$name"
assets="$target_dir/release/assets"
tarball="$target_dir/release/$name.tar.gz"

revision="${WITNESS_PROXY_REVISION:-}"
if [ -z "$revision" ]; then
    if head=$(git rev-parse --short HEAD 2>/dev/null) && [ -n "$head" ]; then
        if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
            revision="${head}-dirty"
        else
            revision="$head"
        fi
    else
        revision="unknown"
    fi
fi

WITNESS_PROXY_REVISION="$revision" cargo build --release --locked

rm -rf "$stage" "$tarball" "$assets"
mkdir -p "$stage/bin" "$stage/lib/dsh-witness" "$stage/config" "$stage/share/doc/witness-proxy" "$assets"
chmod 0755 "$stage" "$stage/bin" "$stage/lib" "$stage/lib/dsh-witness" "$stage/config" \
    "$stage/share" "$stage/share/doc" "$stage/share/doc/witness-proxy"

install -m 0755 "$target_dir/release/witness-proxy" "$stage/lib/dsh-witness/witness-proxy"
install -m 0755 scripts/dsh-witness-launcher.py "$stage/bin/dsh-witness"
for module in witness-bridge.mjs witness-evidence.mjs witness-progress.mjs witness-verifier.mjs witness-check.mjs; do
    install -m 0600 "bridge/$module" "$stage/lib/dsh-witness/$module"
done
printf '%s\n' "$revision" > "$stage/lib/dsh-witness/revision"
chmod 0600 "$stage/lib/dsh-witness/revision"
install -m 0600 config.example.toml "$stage/config/witness.toml.example"
install -m 0644 README.md CHANGELOG.md LICENSE "$stage/share/doc/witness-proxy/"
if [ -f "docs/release-notes-$version.md" ]; then
    install -m 0644 "docs/release-notes-$version.md" "$stage/share/doc/witness-proxy/"
fi

cat > "$stage/install.sh" <<'INSTALL'
#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
: "${HOME:?HOME is required}"
install -Dm755 "$root/bin/dsh-witness" "$HOME/.local/bin/dsh-witness"
install -Dm700 "$root/lib/dsh-witness/witness-proxy" "$HOME/.local/lib/dsh-witness/witness-proxy"
for module in witness-bridge.mjs witness-evidence.mjs witness-progress.mjs witness-verifier.mjs witness-check.mjs revision; do
    install -Dm600 "$root/lib/dsh-witness/$module" "$HOME/.local/lib/dsh-witness/$module"
done
if [ -e "$HOME/.config/dsh/witness.toml" ]; then
    printf 'kept existing %s\n' "$HOME/.config/dsh/witness.toml"
else
    mkdir -p -m 0700 "$HOME/.config/dsh"
    install -Dm600 "$root/config/witness.toml.example" "$HOME/.config/dsh/witness.toml"
    printf 'installed example %s; review it before use\n' "$HOME/.config/dsh/witness.toml"
fi
printf 'installed; configure API keys, then run %s --check\n' "$HOME/.local/bin/dsh-witness"
INSTALL
chmod 0755 "$stage/install.sh"

tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -C "$stage_root" -cf - "$name" | gzip -9n > "$tarball"
chmod 0644 "$tarball"

install -m 0755 "$target_dir/release/witness-proxy" "$assets/witness-proxy-v${version}-linux-x86_64"
install -m 0755 scripts/dsh-witness-launcher.py "$assets/dsh-witness-v${version}"
for module in witness-bridge.mjs witness-evidence.mjs witness-progress.mjs witness-verifier.mjs witness-check.mjs; do
    install -m 0600 "bridge/$module" "$assets/$module"
done
install -m 0600 "$stage/lib/dsh-witness/revision" "$assets/revision"
install -m 0600 config.example.toml "$assets/witness.toml.example"
install -m 0755 "$stage/install.sh" "$assets/install.sh"

(
    cd "$target_dir/release"
    sha256sum "$name.tar.gz" > assets/SHA256SUMS
    sha256sum -c assets/SHA256SUMS
)
chmod 0644 "$assets/SHA256SUMS"

printf 'tarball: %s\nassets:  %s\n' "$tarball" "$assets"
