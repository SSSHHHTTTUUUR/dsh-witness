//! tree-v1 hashes all working bytes (including ignored, staged and untracked
//! paths), except root-level `.git` and `target`, any `node_modules`
//! directory, configured run scratch, and check logs. Linux `/proc/self/fd`
//! anchors every lookup in an open directory.
//!
//! Paths matching `host_policy.blocked_paths` are NEVER opened, stat'd,
//! read, hashed, or diffed. If any blocked path is encountered inside the
//! walked workspace tree (or matches the root itself), `complete` is marked
//! `false` conservatively because coverage of mutations and diffs under that
//! path cannot be confirmed without inspecting it.
use crate::sha256::digest;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};
use witness_core::{FileDiffExcerpt, WorkspaceSnapshot};

const MAX_SCAN: u64 = 64 << 20;
const MAX_CACHE: usize = 8 << 20;
const DIFF_LIMIT: usize = 256 << 10;
const MAX_ENTRIES: usize = 16384;

#[derive(Debug, Clone, serde::Serialize)]
struct Entry {
    kind: &'static str,
    mode: u32,
    size: u64,
    content_digest: String,
    #[serde(skip)]
    bytes: Option<Vec<u8>>,
}
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceManifest {
    pub workspace_root: PathBuf,
    coverage_policy_id: &'static str,
    pub generation: u64,
    entries: BTreeMap<String, Entry>,
    pub root_digest: String,
    pub complete: bool,
    pub has_git: bool,
    pub saw_blocked: bool,
}
struct Budget {
    scan: u64,
    cache: usize,
    entries: usize,
    excluded: Vec<PathBuf>,
    blocked_paths: Vec<String>,
    canonical_root: Option<PathBuf>,
}

pub(crate) fn path_matches_blocked(abs_path: &Path, blocked_paths: &[String]) -> bool {
    let Some(abs_str) = abs_path.to_str() else {
        return false;
    };
    blocked_paths
        .iter()
        .any(|blocked| crate::policy::path_is_under(abs_str, blocked))
}

fn open(path: &Path, dir: bool) -> io::Result<File> {
    // Linux O_NOFOLLOW | O_NONBLOCK and O_DIRECTORY for directories.
    File::options()
        .read(true)
        .custom_flags(0o400000 | 0o4000 | if dir { 0o200000 } else { 0 })
        .open(path)
}
fn anchor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
fn root_dir(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::other("absolute root required"));
    }
    let mut dir = open(Path::new("/"), true)?;
    for part in path.components() {
        match part {
            std::path::Component::RootDir => (),
            std::path::Component::Normal(name) => dir = open(&anchor(&dir).join(name), true)?,
            _ => return Err(io::Error::other("invalid root")),
        }
    }
    Ok(dir)
}
fn normalized_abs_path(raw: &Path) -> Option<PathBuf> {
    if raw.as_os_str().is_empty()
        || !raw.is_absolute()
        || raw
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    Some(raw.components().collect())
}

fn exclusions_from(
    run_tmp: Option<&std::ffi::OsStr>,
    check_log_dir: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    let mut excluded = Vec::new();
    if let Some(tmp) = run_tmp {
        if let Some(norm) = normalized_abs_path(Path::new(tmp)) {
            if let Some(parent) = norm.parent() {
                let parent_count = parent
                    .components()
                    .filter(|c| matches!(c, std::path::Component::Normal(_)))
                    .count();
                if norm.file_name().and_then(|n| n.to_str()) == Some("tmp")
                    && parent.file_name().and_then(|n| n.to_str()) == Some("scratch")
                    && parent_count >= 3
                    && parent != Path::new("/var/tmp")
                {
                    excluded.push(parent.to_path_buf());
                }
            }
        }
    }
    if let Some(dir) = check_log_dir {
        if let Some(norm) = normalized_abs_path(Path::new(dir)) {
            excluded.push(norm);
        }
    }
    excluded
}

fn configured_exclusions() -> Vec<PathBuf> {
    exclusions_from(
        std::env::var_os("DSH_WITNESS_RUN_TMP").as_deref(),
        std::env::var_os("DSH_WITNESS_CHECK_LOG_DIR").as_deref(),
    )
}

impl WorkspaceManifest {
    pub fn retained_bytes(&self) -> usize {
        self.entries
            .iter()
            .map(|(path, e)| path.len() + 384 + e.bytes.as_ref().map_or(0, Vec::capacity))
            .sum()
    }
    pub fn capture(root: &Path, generation: u64, blocked_paths: &[String]) -> Self {
        let mut m = Self {
            workspace_root: root.into(),
            coverage_policy_id: "tree-v1",
            generation,
            entries: BTreeMap::new(),
            root_digest: String::new(),
            complete: false,
            has_git: false,
            saw_blocked: false,
        };
        if path_matches_blocked(root, blocked_paths) {
            m.saw_blocked = true;
            m.root_digest =
                digest(&serde_json::to_vec(&(m.coverage_policy_id, &m.entries)).unwrap());
            return m;
        }
        let canonical_root = fs::canonicalize(root).ok();
        if canonical_root
            .as_deref()
            .is_some_and(|canon| path_matches_blocked(canon, blocked_paths))
        {
            m.saw_blocked = true;
            m.root_digest =
                digest(&serde_json::to_vec(&(m.coverage_policy_id, &m.entries)).unwrap());
            return m;
        }
        let excluded = configured_exclusions();
        let mut budget = Budget {
            scan: MAX_SCAN,
            cache: MAX_CACHE,
            entries: MAX_ENTRIES,
            excluded,
            blocked_paths: blocked_paths.to_vec(),
            canonical_root,
        };
        let walk_ok = root_dir(root)
            .and_then(|d| m.walk(d, Path::new(""), &mut budget, 0))
            .is_ok();
        m.complete = walk_ok && !m.saw_blocked;
        m.root_digest = digest(&serde_json::to_vec(&(m.coverage_policy_id, &m.entries)).unwrap());
        m
    }
    fn walk(&mut self, dir: File, rel: &Path, b: &mut Budget, depth: u8) -> io::Result<()> {
        if depth > 64 {
            return Err(io::Error::other("depth"));
        }
        let before = dir.metadata()?;
        let mut items = fs::read_dir(anchor(&dir))?
            .take(b.entries + 1)
            .collect::<io::Result<Vec<_>>>()?;
        if items.len() > b.entries {
            return Err(io::Error::other("entries"));
        }
        items.sort_by_key(|item| item.file_name());
        for item in items {
            b.entries = b
                .entries
                .checked_sub(1)
                .ok_or(io::Error::other("entries"))?;
            let path = item.path();
            let name = item.file_name();
            let relative = rel.join(&name);
            let abs_path = self.workspace_root.join(&relative);
            let canon_blocked = b.canonical_root.as_ref().is_some_and(|canon| {
                path_matches_blocked(&canon.join(&relative), &b.blocked_paths)
            });
            // Enforce host_policy.blocked_paths BEFORE symlink_metadata, open, read_link, or read.
            if path_matches_blocked(&abs_path, &b.blocked_paths) || canon_blocked {
                self.saw_blocked = true;
                continue;
            }
            let key = relative
                .to_str()
                .filter(|s| s.len() <= 1024 && s.trim() == *s && !s.contains(['\\', '\n', '\r']))
                .ok_or(io::Error::other("path"))?;
            let meta = fs::symlink_metadata(&path)?;
            if key == ".git" {
                self.has_git = true;
            }
            if meta.is_dir() {
                let is_excluded_dir = matches!(name.to_str(), Some(".git" | "node_modules"))
                    || (depth == 0 && name.to_str() == Some("target"));
                if is_excluded_dir || b.excluded.contains(&abs_path) {
                    continue;
                }
                self.walk(open(&path, true)?, &relative, b, depth + 1)?;
                continue;
            }
            if meta.len() > b.scan || meta.len() > 16 << 20 {
                return Err(io::Error::other("bytes"));
            }
            let (kind, bytes) = if meta.is_symlink() {
                (
                    "symlink",
                    fs::read_link(&path)?
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec(),
                )
            } else if meta.is_file() {
                let file = open(&path, false)?;
                let fmeta = file.metadata()?;
                if !fmeta.is_file() || fmeta.ino() != meta.ino() {
                    return Err(io::Error::other("unstable"));
                }
                let mut bytes = Vec::with_capacity(meta.len() as usize);
                (&file).take(meta.len() + 1).read_to_end(&mut bytes)?;
                ("file", bytes)
            } else {
                return Err(io::Error::other("special file"));
            };
            let after = fs::symlink_metadata(path)?;
            if bytes.len() as u64 != meta.len()
                || meta.ino() != after.ino()
                || meta.ctime() != after.ctime()
                || meta.ctime_nsec() != after.ctime_nsec()
            {
                return Err(io::Error::other("unstable"));
            }
            b.scan -= meta.len();
            let content_digest = digest(&bytes);
            let bytes = if bytes.len() <= DIFF_LIMIT && bytes.len() <= b.cache {
                b.cache -= bytes.len();
                Some(bytes)
            } else {
                None
            };
            self.entries.insert(
                key.into(),
                Entry {
                    kind,
                    mode: meta.mode(),
                    size: meta.len(),
                    content_digest,
                    bytes,
                },
            );
        }
        let after = dir.metadata()?;
        if before.ctime() != after.ctime() || before.ctime_nsec() != after.ctime_nsec() {
            return Err(io::Error::other("unstable directory"));
        }
        Ok(())
    }
    pub fn delta(&self, now: &Self, first: Option<u64>) -> WorkspaceSnapshot {
        let complete = self.complete && now.complete && self.workspace_root == now.workspace_root;
        let mut ws = WorkspaceSnapshot {
            current_revision: now.generation,
            first_mutation_revision: first,
            has_git: now.has_git,
            baseline_digest: self.complete.then(|| self.root_digest.clone()),
            current_digest: now.complete.then(|| now.root_digest.clone()),
            changed_files_complete: complete,
            diff_scan_complete: complete,
            changed_files: vec![],
            diff_excerpts: vec![],
        };
        let mut remaining = DIFF_LIMIT;
        let mut cells = 2_000_000;
        for key in self
            .entries
            .keys()
            .chain(now.entries.keys())
            .collect::<BTreeSet<_>>()
        {
            let old = self.entries.get(key);
            let new = now.entries.get(key);
            let identity = |e: &Entry| (e.kind, e.mode, e.size, e.content_digest.clone());
            if old.map(identity) == new.map(identity) {
                continue;
            }
            ws.changed_files.push(key.clone());
            if !ws.diff_scan_complete {
                continue;
            }
            if let Some(excerpt) = diff(old, new, &mut cells).filter(|s| s.len() <= remaining) {
                remaining -= excerpt.len();
                ws.diff_excerpts.push(FileDiffExcerpt {
                    path: key.clone(),
                    excerpt,
                });
            } else {
                ws.diff_scan_complete = false;
            }
        }
        ws
    }
}

fn lines(entry: Option<&Entry>) -> Option<Vec<&str>> {
    let Some(e) = entry else { return Some(vec![]) };
    let text = std::str::from_utf8(e.bytes.as_ref()?).ok()?;
    (!text.contains('\0')).then(|| text.split_inclusive('\n').collect())
}
// One unified hunk with common outer context trimmed. Cap the LCS matrix
// across all files, refusing ambiguous partial proofs on budget exhaustion.
fn diff(old: Option<&Entry>, new: Option<&Entry>, cells: &mut usize) -> Option<String> {
    let a = lines(old)?;
    let b = lines(new)?;
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let a = &a[prefix..a.len() - suffix];
    let b = &b[prefix..b.len() - suffix];
    let width = b.len().checked_add(1)?;
    let size = a.len().checked_add(1)?.checked_mul(width)?;
    *cells = cells.checked_sub(size)?;
    let mut table = vec![0u32; size];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let k = i * width + j;
            table[k] = if a[i] == b[j] {
                1 + table[k + width + 1]
            } else {
                table[k + 1].max(table[k + width])
            };
        }
    }
    let mut out = format!(
        "--- a\n+++ b\n@@ -{},{} +{},{} @@\n",
        prefix + usize::from(!a.is_empty()),
        a.len(),
        prefix + usize::from(!b.is_empty()),
        b.len()
    );
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let k = i * width + j;
        let (mark, line) = if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
            (' ', a[i - 1])
        } else if j == b.len() || (i < a.len() && table[k + width] >= table[k + 1]) {
            i += 1;
            ('-', a[i - 1])
        } else {
            j += 1;
            ('+', b[j - 1])
        };
        out.push(mark);
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push_str("\n\\ No newline at end of file\n");
        }
        if out.len() > DIFF_LIMIT {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use witness_core::{
        evaluate, AcceptanceStatus, Contract, EvidenceStore, Obligation, ObligationKind,
        ObligationOrigin, Phase, TaskMode,
    };
    fn status(ws: &WorkspaceSnapshot, kind: ObligationKind) -> AcceptanceStatus {
        let contract = Contract {
            version: 1,
            contract_id: "c".into(),
            session_id: "s".into(),
            task_id: "t".into(),
            revision: 1,
            hash: "h".into(),
            task_mode: TaskMode::Fix,
            obligations: vec![Obligation {
                id: "scope".into(),
                origin: ObligationOrigin::User,
                blocking: true,
                phase: Phase::Any,
                kind,
            }],
        };
        evaluate(&contract, &EvidenceStore::default(), ws, &[]).status
    }
    fn temp(tag: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("witness-observer-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        path
    }
    #[test]
    fn actual_worktree_baseline() {
        let root = temp("git");
        // Construct an isolated unborn Git index with a staged blob and a
        // different working copy. No Git writes or repository configuration.
        let fixture = r#"
import hashlib, pathlib, struct, zlib
p=pathlib.Path('.git')
(p/'refs/heads').mkdir(parents=True)
(p/'HEAD').write_text('ref: refs/heads/main\n')
blob=b'blob 6\0staged'
oid=hashlib.sha1(blob).digest()
obj=p/'objects'/oid.hex()[:2]/oid.hex()[2:]
obj.parent.mkdir(parents=True)
obj.write_bytes(zlib.compress(blob))
entry=struct.pack('>10I20sH',0,0,0,0,0,0,0o100644,0,0,6,oid,5)+b'dirty\0'
index=b'DIRC'+struct.pack('>II',2,1)+entry.ljust(72,b'\0')
(p/'index').write_bytes(index+hashlib.sha1(index).digest())
"#;
        assert!(std::process::Command::new("python3")
            .args(["-B", "-c", fixture])
            .current_dir(&root)
            .status()
            .unwrap()
            .success());
        fs::write(root.join("dirty"), "unstaged").unwrap();
        fs::write(root.join("untracked"), "local").unwrap();
        let baseline = WorkspaceManifest::capture(&root, 0, &[]);
        assert!(baseline.has_git);
        assert_eq!(
            baseline.entries["dirty"].content_digest,
            digest(b"unstaged")
        );
        assert!(baseline.entries.contains_key("untracked"));
        let ws = baseline.delta(&WorkspaceManifest::capture(&root, 0, &[]), None);
        assert!(ws.changed_files.is_empty());
        assert_eq!(ws.baseline_digest, ws.current_digest);
        assert_eq!(
            status(&ws, ObligationKind::WorkspaceNoMutation),
            AcceptanceStatus::Accepted
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn added_lines_and_bounds() {
        let root = temp("plain");
        let file = root.join("code");
        fs::write(&file, "DELETE\nkeep\n").unwrap();
        std::os::unix::fs::symlink("/", root.join("outside")).unwrap();
        let base = WorkspaceManifest::capture(&root, 0, &[]);
        assert_eq!(base.entries["outside"].content_digest, digest(b"/"));
        assert!(!base.has_git);
        let scope = |pattern: &str| ObligationKind::WorkspaceDiffScope {
            allowed_paths: vec!["code".into()],
            forbidden_diff_patterns: vec![pattern.into()],
        };
        fs::write(&file, "ADD\nkeep\n").unwrap();
        let delta = || base.delta(&WorkspaceManifest::capture(&root, 1, &[]), Some(1));
        let ws = delta();
        assert_eq!(ws.changed_files, ["code"]);
        assert!(ws.changed_files_complete && ws.diff_scan_complete);
        assert_eq!(status(&ws, scope("DELETE")), AcceptanceStatus::Accepted);
        assert_ne!(status(&ws, scope("ADD")), AcceptanceStatus::Accepted);
        for bytes in [vec![0, 1], vec![b'x'; DIFF_LIMIT + 1]] {
            fs::write(&file, bytes).unwrap();
            let ws = delta();
            assert!(ws.changed_files_complete && !ws.diff_scan_complete);
            assert_eq!(status(&ws, scope("ADD")), AcceptanceStatus::Incomplete);
        }
        fs::remove_dir_all(&root).unwrap();
        assert!(!delta().changed_files_complete);
    }

    #[test]
    fn exclusions_symlinks_cycles_and_lcs_overflow() {
        let git_root = temp("excl-git");
        let plain_root = temp("excl-plain");
        for root in [&git_root, &plain_root] {
            for rel in [
                "src",
                "target/debug",
                "node_modules/pkg",
                "run-1/scratch/tmp",
                "check-logs",
                "sub",
            ] {
                fs::create_dir_all(root.join(rel)).unwrap();
            }
            fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
            fs::write(root.join("target/debug/out"), "ignored").unwrap();
            fs::write(root.join("node_modules/pkg/index.js"), "ignored").unwrap();
            fs::write(root.join("run-1/scratch/keep.log"), "ignored").unwrap();
            fs::write(root.join("check-logs/check-1.log"), "ignored").unwrap();
            // Symlink cycle back to root and link escaping workspace.
            std::os::unix::fs::symlink(root, root.join("sub/cycle")).unwrap();
            std::os::unix::fs::symlink("/etc", root.join("sub/escape")).unwrap();
        }
        fs::create_dir(git_root.join(".git")).unwrap();
        fs::write(git_root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let capture_with = |root: &Path| {
            let mut m = WorkspaceManifest {
                workspace_root: root.into(),
                coverage_policy_id: "tree-v1",
                generation: 0,
                entries: BTreeMap::new(),
                root_digest: String::new(),
                complete: false,
                has_git: false,
                saw_blocked: false,
            };
            let mut budget = Budget {
                scan: MAX_SCAN,
                cache: MAX_CACHE,
                entries: MAX_ENTRIES,
                excluded: vec![root.join("run-1/scratch"), root.join("check-logs")],
                blocked_paths: Vec::new(),
                canonical_root: None,
            };
            m.complete = root_dir(root)
                .and_then(|d| m.walk(d, Path::new(""), &mut budget, 0))
                .is_ok();
            m.root_digest =
                digest(&serde_json::to_vec(&(m.coverage_policy_id, &m.entries)).unwrap());
            m
        };
        let mg = capture_with(&git_root);
        let mp = capture_with(&plain_root);
        assert!(mg.complete && mp.complete);
        assert!(mg.has_git && !mp.has_git);
        let keys_g: Vec<&String> = mg.entries.keys().collect();
        let keys_p: Vec<&String> = mp.entries.keys().collect();
        assert_eq!(keys_g, keys_p);
        assert_eq!(keys_g, vec!["src/main.rs", "sub/cycle", "sub/escape"]);
        assert_eq!(mg.entries["sub/escape"].kind, "symlink");
        assert_eq!(mg.entries["sub/escape"].content_digest, digest(b"/etc"));
        assert_eq!(
            mg.entries["sub/cycle"].content_digest,
            digest(git_root.to_str().unwrap().as_bytes())
        );

        // LCS cell budget exhaustion fails closed (diff_scan_complete = false).
        let a_entry = Entry {
            kind: "file",
            mode: 0o100644,
            size: 100,
            content_digest: digest(b"a"),
            bytes: Some(b"a\nb\nc\n".to_vec()),
        };
        let b_entry = Entry {
            kind: "file",
            mode: 0o100644,
            size: 100,
            content_digest: digest(b"b"),
            bytes: Some(b"x\ny\nz\n".to_vec()),
        };
        let mut cells = 4;
        assert!(diff(Some(&a_entry), Some(&b_entry), &mut cells).is_none());

        // Exclusion path normalization (reject relative, .., and non-scratch tmp).
        use std::ffi::OsStr;
        assert_eq!(
            exclusions_from(
                Some(OsStr::new("/var/tmp/run-1/scratch/tmp/")),
                Some(OsStr::new("/var/tmp/./checks/")),
            ),
            vec![
                PathBuf::from("/var/tmp/run-1/scratch"),
                PathBuf::from("/var/tmp/checks"),
            ]
        );
        assert!(exclusions_from(
            Some(OsStr::new("/var/tmp/run-1/scratch/other")),
            Some(OsStr::new("relative/checks")),
        )
        .is_empty());
        assert!(exclusions_from(
            Some(OsStr::new("/var/tmp/run-1/../scratch/tmp")),
            Some(OsStr::new("")),
        )
        .is_empty());

        // Permission error fails closed when unreadable by the current user.
        use std::os::unix::fs::PermissionsExt;
        let secret = plain_root.join("unreadable");
        fs::write(&secret, "secret").unwrap();
        let mut perms = fs::metadata(&secret).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&secret, perms).unwrap();
        if fs::read(&secret).is_err() {
            assert!(!capture_with(&plain_root).complete);
        }
        let mut restore = fs::metadata(&secret).unwrap().permissions();
        restore.set_mode(0o600);
        fs::set_permissions(&secret, restore).unwrap();

        fs::remove_dir_all(&git_root).unwrap();
        fs::remove_dir_all(&plain_root).unwrap();
    }

    #[test]
    fn nested_target_is_tracked_and_blocked_paths_are_never_read() {
        let root = temp("blocked-and-target");
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::create_dir_all(root.join("src/target")).unwrap();
        fs::create_dir_all(root.join("vendor/sub/.git")).unwrap();
        fs::write(root.join("target/debug/ignored"), "build output").unwrap();
        fs::write(root.join("src/target/mod.rs"), "pub fn tracked() {}\n").unwrap();
        fs::write(root.join("vendor/sub/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join("vendor/sub/lib.rs"), "pub fn sub() {}\n").unwrap();

        let secret = root.join("blocked-secret.txt");
        fs::write(&secret, "TOP_SECRET_VALUE").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&secret).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&secret, perms).unwrap();

        let blocked = vec![secret.to_string_lossy().into_owned()];
        let snap = WorkspaceManifest::capture(&root, 0, &blocked);
        assert!(snap.saw_blocked);
        assert!(!snap.complete, "blocked path must mark coverage incomplete");
        assert!(snap.entries.contains_key("src/target/mod.rs"));
        assert!(snap.entries.contains_key("vendor/sub/lib.rs"));
        assert!(!snap.entries.contains_key("vendor/sub/.git/HEAD"));
        assert!(!snap.entries.contains_key("target/debug/ignored"));
        assert!(!snap.entries.contains_key("blocked-secret.txt"));

        // Without blocked path entries, src/target/mod.rs is tracked with complete=true.
        let mut restore = fs::metadata(&secret).unwrap().permissions();
        restore.set_mode(0o600);
        fs::set_permissions(&secret, restore).unwrap();
        fs::remove_file(&secret).unwrap();
        let clean = WorkspaceManifest::capture(&root, 0, &blocked);
        assert!(!clean.saw_blocked);
        assert!(clean.complete);
        assert!(clean.entries.contains_key("src/target/mod.rs"));
        assert!(clean.entries.contains_key("vendor/sub/lib.rs"));
        assert!(!clean.entries.contains_key("vendor/sub/.git/HEAD"));
        assert!(!clean.entries.contains_key("target/debug/ignored"));

        fs::remove_dir_all(&root).unwrap();
    }
}
