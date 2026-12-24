use std::path::PathBuf;
use std::process::Command;

fn git(manifest: &str, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(manifest)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_string())
}

fn emit_if_exists(path: PathBuf) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn resolve_git_path(manifest: &str, raw: &str) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        PathBuf::from(manifest).join(path)
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=WITNESS_PROXY_REVISION");
    if let Ok(value) = std::env::var("WITNESS_PROXY_REVISION") {
        let trimmed = value.trim().lines().next().unwrap_or("").trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=WITNESS_PROXY_REVISION={trimmed}");
            return;
        }
    }

    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    if let Some(git_dir_raw) = git(&manifest, &["rev-parse", "--git-dir"]) {
        let git_dir = resolve_git_path(&manifest, &git_dir_raw);
        emit_if_exists(git_dir.join("HEAD"));
        emit_if_exists(git_dir.join("index"));
        if let Some(common_raw) = git(&manifest, &["rev-parse", "--git-common-dir"]) {
            let common = resolve_git_path(&manifest, &common_raw);
            if let Ok(head_text) = std::fs::read_to_string(git_dir.join("HEAD")) {
                if let Some(symref) = head_text.trim().strip_prefix("ref: ") {
                    emit_if_exists(common.join(symref));
                }
            }
            emit_if_exists(common.join("packed-refs"));
        }
        emit_if_exists(PathBuf::from(&manifest).join("src"));
        emit_if_exists(PathBuf::from(&manifest).join("Cargo.toml"));
        emit_if_exists(PathBuf::from(&manifest).join("Cargo.lock"));
        emit_if_exists(PathBuf::from(&manifest).join("build.rs"));

        if let Some(head) = git(&manifest, &["rev-parse", "--short", "HEAD"]) {
            let dirty = Command::new("git")
                .arg("-C")
                .arg(&manifest)
                .args(["status", "--porcelain", "--untracked-files=no"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .is_some_and(|output| !String::from_utf8_lossy(&output.stdout).trim().is_empty());
            let revision = if dirty { format!("{head}-dirty") } else { head };
            println!("cargo:rustc-env=WITNESS_PROXY_REVISION={revision}");
            return;
        }
    }

    println!("cargo:rustc-env=WITNESS_PROXY_REVISION=unknown");
}
