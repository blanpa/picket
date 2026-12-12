//! Optional root snapshot.
//!
//! The dashboard runs unprivileged. A few facts are only readable as root
//! (firewall rules, process names of other users' sockets, /etc/shadow,
//! sudoers). `sudo picket root-snapshot` collects exactly those, read-only,
//! and stores them in /run so the unprivileged dashboard can merge them in.
//!
//! The snapshot goes to /run/picket/<uid>/ of the user who called sudo or pkexec.
//! That folder belongs to the user and is closed to everyone else, so only they
//! can read the snapshot; the file in it belongs to root, so they cannot forge it.

use crate::util;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const RUN_DIR: &str = "/run/picket";
const MAX_AGE_S: u64 = 24 * 3600;

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
pub struct Privileged {
    pub created: u64,
    pub ufw_status: Option<String>,
    /// `ufw show added`: the user's rules in command form.
    #[serde(default)]
    pub ufw_added: Option<String>,
    pub nft_tables: Option<String>,
    pub ss_listen: String,
    pub ss_conns: String,
    pub empty_passwords: Option<Vec<String>>,
    pub sudo_nopasswd: Option<Vec<String>>,
}

/// Snapshot location for a user. PICKET_PRIV_FILE overrides it (used for testing).
fn target(uid: u32) -> (PathBuf, bool) {
    match std::env::var_os("PICKET_PRIV_FILE") {
        Some(p) if !p.is_empty() => (PathBuf::from(p), true),
        _ => (Path::new(RUN_DIR).join(uid.to_string()).join("privileged.json"), false),
    }
}

pub fn load() -> Option<Privileged> {
    let (path, overridden) = target(util::uid());
    let meta = fs::symlink_metadata(&path).ok()?;
    // Only trust a file that root wrote, not a link the user put in its place.
    if !overridden && (meta.uid() != 0 || !meta.is_file()) {
        return None;
    }
    let p: Privileged = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
    if util::now().saturating_sub(p.created) > MAX_AGE_S {
        return None;
    }
    Some(p)
}

fn stdout_if_ok(name: &str, args: &[&str]) -> Option<String> {
    util::run(name, args, 10)
        .filter(|o| o.ok)
        .map(|o| o.stdout.trim().to_string())
}

pub fn collect() -> Privileged {
    let empty_passwords = fs::read_to_string("/etc/shadow").ok().map(|s| {
        s.lines()
            .filter_map(|l| {
                let mut f = l.split(':');
                let name = f.next()?;
                let hash = f.next()?;
                hash.is_empty().then(|| name.to_string())
            })
            .collect()
    });

    let sudo_nopasswd = fs::read_to_string("/etc/sudoers").ok().map(|main| {
        let mut files = vec![("/etc/sudoers".to_string(), main)];
        if let Ok(rd) = fs::read_dir("/etc/sudoers.d") {
            for e in rd.flatten() {
                if let Ok(c) = fs::read_to_string(e.path()) {
                    files.push((e.path().display().to_string(), c));
                }
            }
        }
        let mut hits = Vec::new();
        for (name, content) in files {
            for l in content.lines() {
                let l = l.trim();
                if !l.starts_with('#') && l.contains("NOPASSWD") {
                    hits.push(format!("{name}: {l}"));
                }
            }
        }
        hits
    });

    Privileged {
        created: util::now(),
        ufw_status: stdout_if_ok("ufw", &["status", "verbose"]),
        ufw_added: stdout_if_ok("ufw", &["show", "added"]),
        nft_tables: stdout_if_ok("nft", &["list", "tables"]),
        ss_listen: stdout_if_ok("ss", &["-H", "-tulnp"]).unwrap_or_default(),
        ss_conns: stdout_if_ok("ss", &["-H", "-tunp"]).unwrap_or_default(),
        empty_passwords,
        sudo_nopasswd,
    }
}

/// The user who elevated to root (sudo sets SUDO_UID, pkexec PKEXEC_UID); root itself otherwise.
fn caller_uid() -> u32 {
    ["SUDO_UID", "PKEXEC_UID"].iter().find_map(|v| std::env::var(v).ok()?.parse().ok()).unwrap_or(0)
}

pub fn write(p: &Privileged) -> Result<PathBuf, String> {
    let uid = caller_uid();
    let (path, overridden) = target(uid);
    let dir = path.parent().ok_or("ungültiger Pfad")?;
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !overridden {
        let mode = |p: &Path, m: u32| fs::set_permissions(p, fs::Permissions::from_mode(m)).map_err(|e| format!("{}: {e}", p.display()));
        mode(Path::new(RUN_DIR), 0o755)?;
        std::os::unix::fs::chown(dir, Some(uid), Some(0)).map_err(|e| format!("{}: {e}", dir.display()))?;
        mode(dir, 0o700)?;
        // Earlier versions kept a single snapshot directly in /run/picket, readable by a whole group.
        let _ = fs::remove_file(Path::new(RUN_DIR).join("privileged.json"));
    }
    let json = serde_json::to_string_pretty(p).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    // The folder belongs to the user: never follow or reuse what is already there.
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.write_all(json.as_bytes()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    if !overridden {
        // Readable for the user through their folder; nobody else can open the folder.
        file.set_permissions(fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}
