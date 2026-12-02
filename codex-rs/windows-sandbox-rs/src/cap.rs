use crate::path_normalization::canonical_path_key;
use crate::path_normalization::canonicalize_path;
use anyhow::Context;
use anyhow::Result;
use rand::RngCore;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CapSids {
    pub workspace: String,
    pub readonly: String,
    /// Per-workspace capability SIDs keyed by canonicalized CWD string.
    ///
    /// This is used to isolate workspaces from other workspace sandbox writes and to
    /// apply per-workspace denies (e.g. protect `CWD/.codex`)
    /// without permanently affecting other workspaces.
    #[serde(default)]
    pub workspace_by_cwd: HashMap<String, String>,
    /// Per-write-root capability SIDs keyed by canonicalized write-root path.
    ///
    /// These are included in a workspace-write token only when the root is
    /// currently allowed, so stale ACLs from earlier extra roots do not expand
    /// later workspace sandboxes.
    #[serde(default)]
    pub writable_root_by_path: HashMap<String, String>,
    /// Capability SIDs shared by a set of write roots that are all direct children of the CWD
    /// (a split user-profile CWD), keyed by the CWD and that exact set. See
    /// `workspace_write_cap_sids_for_roots`.
    #[serde(default)]
    pub cwd_children_by_set: HashMap<String, String>,
}

pub fn cap_sid_file(codex_home: &Path) -> PathBuf {
    codex_home.join("cap_sid")
}

fn make_random_cap_sid_string() -> String {
    let mut rng = SmallRng::from_entropy();
    let a = rng.next_u32();
    let b = rng.next_u32();
    let c = rng.next_u32();
    let d = rng.next_u32();
    format!("S-1-5-21-{a}-{b}-{c}-{d}")
}

fn persist_caps(path: &Path, caps: &CapSids) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create cap sid dir {}", dir.display()))?;
    }
    let json = serde_json::to_string(caps)?;
    fs::write(path, json).with_context(|| format!("write cap sid file {}", path.display()))?;
    Ok(())
}

pub fn load_or_create_cap_sids(codex_home: &Path) -> Result<CapSids> {
    let path = cap_sid_file(codex_home);
    if path.exists() {
        let txt = fs::read_to_string(&path)
            .with_context(|| format!("read cap sid file {}", path.display()))?;
        let t = txt.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(obj) = serde_json::from_str::<CapSids>(t) {
                return Ok(obj);
            }
        } else if !t.is_empty() {
            let caps = CapSids {
                workspace: t.to_string(),
                readonly: make_random_cap_sid_string(),
                workspace_by_cwd: HashMap::new(),
                writable_root_by_path: HashMap::new(),
                cwd_children_by_set: HashMap::new(),
            };
            persist_caps(&path, &caps)?;
            return Ok(caps);
        }
    }
    let caps = CapSids {
        workspace: make_random_cap_sid_string(),
        readonly: make_random_cap_sid_string(),
        workspace_by_cwd: HashMap::new(),
        writable_root_by_path: HashMap::new(),
        cwd_children_by_set: HashMap::new(),
    };
    persist_caps(&path, &caps)?;
    Ok(caps)
}

/// Returns the workspace-specific capability SID for `cwd`, creating and persisting it if missing.
pub fn workspace_cap_sid_for_cwd(codex_home: &Path, cwd: &Path) -> Result<String> {
    let path = cap_sid_file(codex_home);
    let mut caps = load_or_create_cap_sids(codex_home)?;
    let key = canonical_path_key(cwd);
    if let Some(sid) = caps.workspace_by_cwd.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.workspace_by_cwd.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

/// Returns the capability SID for an additional writable root, creating and persisting it if missing.
pub fn writable_root_cap_sid_for_path(codex_home: &Path, root: &Path) -> Result<String> {
    let path = cap_sid_file(codex_home);
    let mut caps = load_or_create_cap_sids(codex_home)?;
    let key = canonical_path_key(root);
    if let Some(sid) = caps.writable_root_by_path.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.writable_root_by_path.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

/// Returns the capability SID for `root` when it is the only write root of a sandbox.
pub fn workspace_write_cap_sid_for_root(
    codex_home: &Path,
    cwd: &Path,
    root: &Path,
) -> Result<String> {
    let mut sids = workspace_write_cap_sids_for_roots(codex_home, cwd, &[root])?;
    Ok(sids.remove(0))
}

/// Returns one capability SID per entry of `write_roots`, in order: every write root of one
/// sandbox. Setup (for its ACEs) and token creation must pass the same roots.
///
/// A user-profile cwd is split into one write root per profile child. Giving each child its own
/// SID means a deny carveout outside those roots (such as `~/.codex`) collects one inheritable
/// deny ACE per child, and every new child forces another ACL walk of that whole tree. So when
/// two or more write roots are direct children of the cwd, they share one SID.
///
/// That SID is keyed on the whole set of those children, never on the cwd alone: setup leaves
/// its allow ACEs in place, so a SID shared by every child of the cwd would let a later sandbox
/// allowed only `cwd\B` keep writing `cwd\A`, granted to an earlier sandbox. A sandbox whose
/// children differ gets a different SID, and a lone child keeps its own path-scoped SID.
///
/// A root is a child of the cwd by its canonical path, so a profile entry that is a junction to
/// somewhere else is not one, however the caller spelled it. Each root is canonicalized once.
pub fn workspace_write_cap_sids_for_roots<P: AsRef<Path>>(
    codex_home: &Path,
    cwd: &Path,
    write_roots: &[P],
) -> Result<Vec<String>> {
    let cwd_key = canonical_path_key(cwd);
    let keys: Vec<String> = write_roots
        .iter()
        .map(|root| canonical_path_key(root.as_ref()))
        .collect();
    let is_child: Vec<bool> = keys
        .iter()
        .map(|key| is_direct_child_key(key, &cwd_key))
        .collect();
    let mut children: Vec<&str> = keys
        .iter()
        .zip(&is_child)
        .filter(|(_, child)| **child)
        .map(|(key, _)| key.as_str())
        .collect();
    children.sort_unstable();
    children.dedup();
    let children_sid = if children.len() > 1 {
        Some(cwd_children_cap_sid(codex_home, &cwd_key, &children)?)
    } else {
        None
    };

    let mut sids = Vec::with_capacity(write_roots.len());
    for ((root, key), child) in write_roots.iter().zip(&keys).zip(&is_child) {
        let sid = match &children_sid {
            _ if *key == cwd_key => workspace_cap_sid_for_cwd(codex_home, cwd)?,
            Some(shared) if *child => shared.clone(),
            _ => writable_root_cap_sid_for_path(codex_home, root.as_ref())?,
        };
        sids.push(sid);
    }
    Ok(sids)
}

/// Whether canonical key `key` names a direct child of canonical key `cwd_key`.
fn is_direct_child_key(key: &str, cwd_key: &str) -> bool {
    key.rsplit_once('/')
        .is_some_and(|(parent, name)| !name.is_empty() && parent == cwd_key.trim_end_matches('/'))
}

/// Returns the SID shared by exactly this set of cwd children, creating and persisting it if
/// missing. The map key holds the cwd and a digest of the children, not the children themselves,
/// so a profile with hundreds of top-level entries does not grow the cap SID file by kilobytes
/// for each set it has seen.
fn cwd_children_cap_sid(codex_home: &Path, cwd_key: &str, children: &[&str]) -> Result<String> {
    let key = format!("{cwd_key}|{}|{}", children.len(), children_digest(children));
    let path = cap_sid_file(codex_home);
    let mut caps = load_or_create_cap_sids(codex_home)?;
    if let Some(sid) = caps.cwd_children_by_set.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.cwd_children_by_set.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

/// 128-bit FNV-1a over the sorted children, each terminated by a NUL (which no path contains).
/// It only needs to be stable across builds, which std's `DefaultHasher` does not promise.
fn children_digest(children: &[&str]) -> String {
    const OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
    const PRIME: u128 = 0x0000000001000000000000000000013b;
    let mut hash = OFFSET;
    for byte in children
        .iter()
        .flat_map(|child| child.as_bytes().iter().copied().chain(std::iter::once(0)))
    {
        hash ^= u128::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:032x}")
}

pub fn workspace_write_root_contains_path(root: &Path, path: &Path) -> bool {
    canonicalize_path(path).starts_with(canonicalize_path(root))
}

pub fn workspace_write_root_overlaps_path(root: &Path, path: &Path) -> bool {
    workspace_write_root_contains_path(root, path) || workspace_write_root_contains_path(path, root)
}

pub fn workspace_write_root_specificity(root: &Path) -> usize {
    canonicalize_path(root).components().count()
}

#[cfg(test)]
mod tests {
    use super::load_or_create_cap_sids;
    use super::workspace_cap_sid_for_cwd;
    use super::workspace_write_cap_sid_for_root;
    use super::workspace_write_cap_sids_for_roots;
    use super::writable_root_cap_sid_for_path;
    use pretty_assertions::assert_eq;
    use std::path::PathBuf;

    #[test]
    fn equivalent_cwd_spellings_share_workspace_sid_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");

        let workspace = temp.path().join("WorkspaceRoot");
        std::fs::create_dir_all(&workspace).expect("create workspace root");

        let canonical = dunce::canonicalize(&workspace).expect("canonical workspace root");
        let alt_spelling = PathBuf::from(
            canonical
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_uppercase(),
        );

        let first_sid =
            workspace_cap_sid_for_cwd(&codex_home, canonical.as_path()).expect("first sid");
        let second_sid =
            workspace_cap_sid_for_cwd(&codex_home, alt_spelling.as_path()).expect("second sid");

        assert_eq!(first_sid, second_sid);

        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");
        assert_eq!(caps.workspace_by_cwd.len(), 1);
    }

    #[test]
    fn write_roots_get_path_scoped_sids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");

        let workspace = temp.path().join("workspace");
        let extra_root = temp.path().join("extra-root");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&extra_root).expect("create extra root");

        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let extra_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &extra_root)
            .expect("extra root sid");

        assert_ne!(workspace_sid, extra_sid);
        assert_eq!(
            extra_sid,
            writable_root_cap_sid_for_path(&codex_home, &extra_root).expect("extra root sid again")
        );

        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");
        assert_eq!(caps.workspace_by_cwd.len(), 1);
        assert_eq!(caps.writable_root_by_path.len(), 1);
    }

    #[test]
    fn cwd_children_share_a_sid_scoped_to_their_set() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");

        let profile = temp.path().join("profile");
        let child_dir = profile.join("Documents");
        let child_file = profile.join("notes.txt");
        let other_dir = profile.join("git");
        let grandchild = child_dir.join("repo");
        std::fs::create_dir_all(&grandchild).expect("create profile tree");
        std::fs::create_dir_all(&other_dir).expect("create other child");
        std::fs::write(&child_file, "x").expect("create child file");

        let split = vec![child_dir.clone(), child_file.clone(), grandchild.clone()];
        let split_sids =
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &split).expect("split sids");
        let (dir_sid, file_sid, grandchild_sid) = (
            split_sids[0].clone(),
            split_sids[1].clone(),
            split_sids[2].clone(),
        );
        let workspace_sid =
            workspace_write_cap_sid_for_root(&codex_home, &profile, &profile).expect("cwd sid");

        // One SID for the children, so a deny outside them needs one ACE; the same set, in any
        // order, gets it back.
        assert_eq!(dir_sid, file_sid);
        assert_ne!(dir_sid, workspace_sid);
        assert_ne!(grandchild_sid, dir_sid);
        let reordered = vec![grandchild.clone(), child_file.clone(), child_dir.clone()];
        assert_eq!(
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &reordered)
                .expect("reordered sids"),
            vec![grandchild_sid, file_sid, dir_sid.clone()]
        );

        // A different set of children, or a lone child, gets a SID of its own.
        let wider = vec![child_dir.clone(), child_file.clone(), other_dir];
        let wider_sid = workspace_write_cap_sids_for_roots(&codex_home, &profile, &wider)
            .expect("wider sids")
            .remove(0);
        assert_ne!(wider_sid, dir_sid);
        let lone_sid =
            workspace_write_cap_sid_for_root(&codex_home, &profile, &child_dir).expect("lone sid");
        assert_ne!(lone_sid, dir_sid);
        assert_ne!(lone_sid, wider_sid);
        assert_eq!(
            lone_sid,
            writable_root_cap_sid_for_path(&codex_home, &child_dir).expect("path sid")
        );

        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");
        assert_eq!(caps.cwd_children_by_set.len(), 2);
    }

    /// Setup canonicalizes the roots it is given; token creation may hold them as profile
    /// expansion spelled them. A profile entry that is a junction to somewhere else must not
    /// count as a child of the cwd in one list and not the other, or the token's shared SID is
    /// one setup never granted.
    #[test]
    fn junction_profile_entry_is_not_a_cwd_child() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let profile = temp.path().join("profile");
        let child_a = profile.join("A");
        let child_b = profile.join("B");
        let target = temp.path().join("elsewhere");
        let junction = profile.join("J");
        for dir in [&codex_home, &child_a, &child_b, &target] {
            std::fs::create_dir_all(dir).expect("create dir");
        }
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&junction)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink /J failed");
        // Under Windows redirection trust (error 448, "untrusted mount point") this process
        // cannot traverse a link it just made, so canonicalization falls back to the spelling on
        // both sides and there is nothing to compare. DESKTOP-O91444G is such a host.
        if let Err(err) = dunce::canonicalize(&junction) {
            eprintln!("skipping: cannot resolve the test junction here: {err}");
            return;
        }

        let as_spelled = workspace_write_cap_sids_for_roots(
            &codex_home,
            &profile,
            &[child_a.clone(), child_b.clone(), junction],
        )
        .expect("spelled sids");
        let canonical = workspace_write_cap_sids_for_roots(
            &codex_home,
            &profile,
            &[
                child_a,
                child_b,
                dunce::canonicalize(&target).expect("canonical target"),
            ],
        )
        .expect("canonical sids");

        assert_eq!(as_spelled, canonical);
        assert_eq!(as_spelled[0], as_spelled[1]);
        assert_ne!(as_spelled[2], as_spelled[0]);
    }
}
