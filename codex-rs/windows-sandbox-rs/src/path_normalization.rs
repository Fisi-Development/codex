use std::path::Path;
use std::path::PathBuf;

pub fn canonicalize_path(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn canonical_path_key(path: &Path) -> String {
    canonicalize_path(path)
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

/// Identity key for a path: two paths get one key only when they name one directory. The
/// capability SID maps and write-root matching use it.
///
/// `canonical_path_key` folds case, which is right in the usual case-insensitive directory but
/// merges `cwd\Foo` and `cwd\foo` inside a case-sensitive one (`fsutil file
/// setCaseSensitiveInfo`, WSL-created trees). Those would share a SID, and setup never removes an
/// allow ACE, so a later sandbox allowed only `foo` could keep writing `Foo`.
///
/// The key is the folded key when both the all-lowercase and the all-uppercase spellings resolve
/// to this same canonical path, which is true along every case-insensitive path, so existing
/// SID-map entries keep their keys. Otherwise a component sits in a case-sensitive directory and
/// the key is `cs:` plus the exact canonical path. Both twins then get keys no earlier build wrote,
/// so neither can pick up a SID a pre-upgrade run granted on the other under the folded key. A
/// canonical path that is not valid Unicode gets a `raw:` key of its bytes; a path that does not
/// resolve gets an `unresolved:` key of its spelling (it has no ACL to share).
pub fn path_identity_key(path: &Path) -> String {
    let Ok(canonical) = dunce::canonicalize(path) else {
        return format!("unresolved:{}", path.to_string_lossy().replace('\\', "/"));
    };
    let Some(text) = canonical.to_str() else {
        let hex: String = canonical
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        return format!("raw:{hex}");
    };
    let resolves_here = |spelling: &str| {
        spelling == text
            || dunce::canonicalize(Path::new(spelling)).is_ok_and(|resolved| resolved == canonical)
    };
    let folded = text.to_ascii_lowercase();
    if resolves_here(&folded) && resolves_here(&text.to_ascii_uppercase()) {
        folded.replace('\\', "/")
    } else {
        format!("cs:{}", text.replace('\\', "/"))
    }
}

/// Creates `dir` and makes it case-sensitive with fsutil. `None` when this host refuses (no NTFS,
/// or the per-directory case-sensitivity flag is unavailable), so the calling test skips.
#[cfg(test)]
pub(crate) fn make_case_sensitive_dir_for_test(dir: &Path) -> Option<()> {
    std::fs::create_dir_all(dir).expect("create case-sensitive dir");
    let status = std::process::Command::new("fsutil.exe")
        .args(["file", "setCaseSensitiveInfo"])
        .arg(dir)
        .arg("enable")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    if !status.success() {
        eprintln!(
            "skipping: fsutil could not make {} case-sensitive",
            dir.display()
        );
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::canonical_path_key;
    use super::path_identity_key;
    use pretty_assertions::assert_eq;
    use std::path::Path;

    #[test]
    fn canonical_path_key_normalizes_case_and_separators() {
        let windows_style = Path::new(r"C:\Users\Dev\Repo");
        let slash_style = Path::new("c:/users/dev/repo");

        assert_eq!(
            canonical_path_key(windows_style),
            canonical_path_key(slash_style)
        );
    }

    #[test]
    fn identity_key_of_an_ordinary_dir_is_the_folded_key() {
        // Existing cap_sid files are keyed by `canonical_path_key`; a directory in an ordinary
        // case-insensitive tree must keep that key, or every run would mint a fresh SID.
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("MixedCase");
        std::fs::create_dir(&dir).expect("create dir");

        assert_eq!(path_identity_key(&dir), canonical_path_key(&dir));
    }
}
