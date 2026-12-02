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
    /// Deny-only capability SIDs keyed by canonicalized CWD string. No allow ACE ever names one;
    /// every workspace-write token for the CWD carries it, so one deny ACE for it protects a path
    /// outside every write root whatever the run's roots are. See
    /// `workspace_write_deny_cap_sid_for_cwd`.
    #[serde(default)]
    pub write_deny_by_cwd: HashMap<String, String>,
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
                write_deny_by_cwd: HashMap::new(),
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
        write_deny_by_cwd: HashMap::new(),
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

/// Returns one capability SID per entry of `write_roots`, in order: the cwd's workspace SID for
/// the cwd itself, and a path-scoped SID for every other root, so a root keeps its SID whatever
/// other roots a sandbox has. Setup (for its ACEs) and token creation must pass the same roots.
///
/// No SID is shared between independently authorized roots: setup leaves its allow ACEs in place,
/// so a shared SID would let a later sandbox allowed only `cwd\B` keep writing `cwd\A`, granted
/// to an earlier one. A deny outside every root uses `workspace_write_deny_cap_sid_for_cwd`
/// instead of one ACE per root SID. Each root is canonicalized once.
pub fn workspace_write_cap_sids_for_roots<P: AsRef<Path>>(
    codex_home: &Path,
    cwd: &Path,
    write_roots: &[P],
) -> Result<Vec<String>> {
    let cwd_key = canonical_path_key(cwd);
    let mut sids = Vec::with_capacity(write_roots.len());
    for root in write_roots {
        let root = root.as_ref();
        let sid = if canonical_path_key(root) == cwd_key {
            workspace_cap_sid_for_cwd(codex_home, cwd)?
        } else {
            writable_root_cap_sid_for_path(codex_home, root)?
        };
        sids.push(sid);
    }
    Ok(sids)
}

/// Returns the cwd's deny-only capability SID, creating and persisting it if missing.
///
/// A user-profile cwd is split into one write root per profile child, each with its own SID. A
/// deny carveout outside every root (such as `~/.codex`, ~980k files) would otherwise collect one
/// inheritable deny ACE per child SID, and each new SID forces another walk of that whole tree
/// (the 242-child setup hang). Every workspace-write token for the cwd carries this SID instead
/// (`workspace_write_token_cap_sids`), and tokens are write-restricted, so one deny ACE naming it
/// denies writes for any of the run's roots. No allow ACE names it, so carrying it grants nothing.
pub fn workspace_write_deny_cap_sid_for_cwd(codex_home: &Path, cwd: &Path) -> Result<String> {
    let path = cap_sid_file(codex_home);
    let mut caps = load_or_create_cap_sids(codex_home)?;
    let key = canonical_path_key(cwd);
    if let Some(sid) = caps.write_deny_by_cwd.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.write_deny_by_cwd.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

/// Returns the capability SIDs a workspace-write token for `cwd` carries: `root_sids` without
/// repeats, in order, then the cwd's deny-only SID.
pub fn workspace_write_token_cap_sids(
    codex_home: &Path,
    cwd: &Path,
    root_sids: impl IntoIterator<Item = String>,
) -> Result<Vec<String>> {
    let mut seen = std::collections::HashSet::new();
    let mut sids: Vec<String> = root_sids
        .into_iter()
        .filter(|sid| seen.insert(sid.clone()))
        .collect();
    let deny_sid = workspace_write_deny_cap_sid_for_cwd(codex_home, cwd)?;
    if seen.insert(deny_sid.clone()) {
        sids.push(deny_sid);
    }
    Ok(sids)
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
    use super::workspace_write_deny_cap_sid_for_cwd;
    use super::workspace_write_token_cap_sids;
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
    fn cwd_children_keep_their_own_sid_whatever_the_other_roots() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");

        let profile = temp.path().join("profile");
        let child_dir = profile.join("Documents");
        let child_file = profile.join("notes.txt");
        let other_dir = profile.join("git");
        std::fs::create_dir_all(&child_dir).expect("create child dir");
        std::fs::create_dir_all(&other_dir).expect("create other child");
        std::fs::write(&child_file, "x").expect("create child file");

        let workspace_sid =
            workspace_write_cap_sid_for_root(&codex_home, &profile, &profile).expect("cwd sid");
        let split = vec![child_dir.clone(), child_file.clone()];
        let split_sids =
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &split).expect("split sids");
        // A new top-level entry in the profile must not change the retained children's SIDs:
        // a fresh SID means a fresh grant walk of every child.
        let wider = vec![child_file.clone(), other_dir.clone(), child_dir.clone()];
        let wider_sids =
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &wider).expect("wider sids");

        assert_ne!(split_sids[0], split_sids[1]);
        assert!(!split_sids.contains(&workspace_sid));
        assert_eq!(wider_sids[0], split_sids[1]);
        assert_eq!(wider_sids[2], split_sids[0]);
        assert!(!split_sids.contains(&wider_sids[1]));
        assert_eq!(
            split_sids[0],
            writable_root_cap_sid_for_path(&codex_home, &child_dir).expect("path sid")
        );
    }

    #[test]
    fn token_sids_end_with_one_deny_sid_per_cwd() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let profile = temp.path().join("profile");
        let other_cwd = temp.path().join("other");
        let child_a = profile.join("A");
        let child_b = profile.join("B");
        for dir in [&codex_home, &child_a, &child_b, &other_cwd] {
            std::fs::create_dir_all(dir).expect("create dir");
        }

        let roots_a =
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &[&child_a]).expect("a sids");
        let roots_ab =
            workspace_write_cap_sids_for_roots(&codex_home, &profile, &[&child_a, &child_b])
                .expect("ab sids");
        let token_a = workspace_write_token_cap_sids(&codex_home, &profile, roots_a.clone())
            .expect("token a");
        let token_ab = workspace_write_token_cap_sids(
            &codex_home,
            &profile,
            roots_ab.iter().cloned().chain(roots_ab.iter().cloned()),
        )
        .expect("token ab");
        let deny_sid =
            workspace_write_deny_cap_sid_for_cwd(&codex_home, &profile).expect("deny sid");

        assert_eq!(token_a, vec![roots_a[0].clone(), deny_sid.clone()]);
        assert_eq!(
            token_ab,
            vec![roots_ab[0].clone(), roots_ab[1].clone(), deny_sid.clone()]
        );
        assert!(!roots_ab.contains(&deny_sid));
        assert_ne!(
            workspace_write_deny_cap_sid_for_cwd(&codex_home, &other_cwd).expect("other deny"),
            deny_sid
        );
        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");
        assert_eq!(caps.write_deny_by_cwd.len(), 2);
    }
    #[test]
    fn concurrent_sid_creation_keeps_every_entry_and_the_base_sids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        let base = load_or_create_cap_sids(&codex_home).expect("initial caps");

        const WRITERS: usize = 8;
        const ROUNDS: usize = 25;
        let handles: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let codex_home = codex_home.clone();
                let root = temp.path().to_path_buf();
                std::thread::spawn(move || {
                    let mut got = Vec::new();
                    for round in 0..ROUNDS {
                        let cwd = root.join(format!("cwd-{writer}-{round}"));
                        let extra = root.join(format!("extra-{writer}-{round}"));
                        let cwd_sid = workspace_cap_sid_for_cwd(&codex_home, &cwd)
                            .expect("workspace sid");
                        let root_sid = writable_root_cap_sid_for_path(&codex_home, &extra)
                            .expect("root sid");
                        got.push((cwd, cwd_sid, extra, root_sid));
                    }
                    got
                })
            })
            .collect();
        let got: Vec<_> = handles
            .into_iter()
            .flat_map(|h| h.join().expect("writer thread"))
            .collect();

        let after = load_or_create_cap_sids(&codex_home).expect("final caps");
        assert_eq!(after.workspace, base.workspace, "base workspace SID changed");
        assert_eq!(after.readonly, base.readonly, "base readonly SID changed");
        let lost = got
            .iter()
            .filter(|(cwd, cwd_sid, extra, root_sid)| {
                workspace_cap_sid_for_cwd(&codex_home, cwd).ok().as_ref() != Some(cwd_sid)
                    || writable_root_cap_sid_for_path(&codex_home, extra).ok().as_ref()
                        != Some(root_sid)
            })
            .count();
        assert_eq!(lost, 0, "entries lost or changed out of {}", got.len());
    }

    #[test]
    fn rewriting_keeps_fields_this_binary_does_not_know() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        let file = super::cap_sid_file(&codex_home);
        std::fs::write(
            &file,
            r#"{"workspace":"S-1-5-21-1-2-3-4","readonly":"S-1-5-21-5-6-7-8","future_map":{"k":"S-1-5-21-9-9-9-9"}}"#,
        )
        .expect("seed cap_sid");

        workspace_cap_sid_for_cwd(&codex_home, &temp.path().join("cwd")).expect("add entry");

        let saved: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).expect("read cap_sid"))
                .expect("parse cap_sid");
        assert_eq!(
            saved.get("future_map"),
            Some(&serde_json::json!({"k": "S-1-5-21-9-9-9-9"})),
            "a newer binary's map was dropped"
        );
    }
}
