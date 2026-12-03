use crate::path_normalization::canonicalize_path;
use crate::path_normalization::path_identity_key;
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
    /// Per-workspace capability SIDs keyed by `path_identity_key` of the CWD.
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
    let key = path_identity_key(cwd)
        .with_context(|| format!("resolve the capability SID key of {}", cwd.display()))?;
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
    let key = path_identity_key(root)
        .with_context(|| format!("resolve the capability SID key of {}", root.display()))?;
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
    let cwd_key = path_identity_key(cwd)
        .with_context(|| format!("resolve the capability SID key of {}", cwd.display()))?;
    let mut sids = Vec::with_capacity(write_roots.len());
    for root in write_roots {
        let root = root.as_ref();
        let root_key = path_identity_key(root)
            .with_context(|| format!("resolve the capability SID key of {}", root.display()))?;
        let sid = if root_key == cwd_key {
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
    let key = path_identity_key(cwd)
        .with_context(|| format!("resolve the capability SID key of {}", cwd.display()))?;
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
    use super::cap_sid_file;
    use super::load_or_create_cap_sids;
    use super::persist_caps;
    use super::workspace_cap_sid_for_cwd;
    use super::workspace_write_cap_sid_for_root;
    use super::workspace_write_cap_sids_for_roots;
    use super::workspace_write_deny_cap_sid_for_cwd;
    use super::workspace_write_token_cap_sids;
    use super::writable_root_cap_sid_for_path;
    use crate::path_normalization::canonical_path_key;
    use crate::path_normalization::make_case_sensitive_dir_for_test;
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
    fn names_differing_only_in_case_in_a_case_sensitive_dir_get_distinct_sids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        let parent = temp.path().join("cs");
        if make_case_sensitive_dir_for_test(&parent).is_none() {
            return;
        }
        let upper = parent.join("Foo");
        let lower = parent.join("foo");
        std::fs::create_dir(&upper).expect("create Foo");
        std::fs::create_dir(&lower).expect("create foo");
        assert_ne!(
            dunce::canonicalize(&upper).expect("canonical Foo"),
            dunce::canonicalize(&lower).expect("canonical foo"),
            "the directory did not become case-sensitive"
        );
        // An earlier build keyed both twins by the folded path and may have granted that SID on
        // `Foo`. Neither twin may pick it up now.
        let legacy_key = canonical_path_key(&lower);
        let legacy_sid = "S-1-5-21-1-2-3-4".to_string();
        let mut legacy = load_or_create_cap_sids(&codex_home).expect("load caps");
        legacy
            .writable_root_by_path
            .insert(legacy_key.clone(), legacy_sid.clone());
        legacy
            .workspace_by_cwd
            .insert(legacy_key.clone(), legacy_sid.clone());
        legacy
            .write_deny_by_cwd
            .insert(legacy_key, legacy_sid.clone());
        persist_caps(&cap_sid_file(&codex_home), &legacy).expect("write legacy caps");

        // A run allowed only `cwd\Foo`, then a run allowed only `cwd\foo`: setup leaves the first
        // run's allow ACE on Foo, so a shared SID would keep Foo writable in the second run.
        let upper_root = writable_root_cap_sid_for_path(&codex_home, &upper).expect("Foo sid");
        let lower_root = writable_root_cap_sid_for_path(&codex_home, &lower).expect("foo sid");
        assert_ne!(upper_root, lower_root, "Foo and foo share a write-root SID");

        let upper_cwd = workspace_cap_sid_for_cwd(&codex_home, &upper).expect("Foo cwd sid");
        let lower_cwd = workspace_cap_sid_for_cwd(&codex_home, &lower).expect("foo cwd sid");
        assert_ne!(
            upper_cwd, lower_cwd,
            "cwd Foo and cwd foo share a workspace SID"
        );

        let upper_deny =
            workspace_write_deny_cap_sid_for_cwd(&codex_home, &upper).expect("Foo deny sid");
        let lower_deny =
            workspace_write_deny_cap_sid_for_cwd(&codex_home, &lower).expect("foo deny sid");
        assert_ne!(
            upper_deny, lower_deny,
            "cwd Foo and cwd foo share a deny SID"
        );

        for sid in [
            &upper_root,
            &lower_root,
            &upper_cwd,
            &lower_cwd,
            &upper_deny,
            &lower_deny,
        ] {
            assert_ne!(sid, &legacy_sid, "a twin reused the folded pre-upgrade SID");
        }

        // With cwd foo, the root Foo is another directory, not the cwd.
        let sids = workspace_write_cap_sids_for_roots(&codex_home, &lower, &[&upper, &lower])
            .expect("roots sids");
        assert_eq!(sids, vec![upper_root, lower_cwd]);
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
        let wider = vec![child_file, other_dir, child_dir.clone()];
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
}
