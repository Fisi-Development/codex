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

/// Key for the capability SID maps: two paths get one key only when they name one directory.
///
/// `canonical_path_key` folds case, which is right in the usual case-insensitive directory but
/// merges `cwd\Foo` and `cwd\foo` inside a case-sensitive one (`fsutil file
/// setCaseSensitiveInfo`, WSL-created trees). Those would share a SID, and setup never removes an
/// allow ACE, so a later sandbox allowed only `foo` could keep writing `Foo`.
///
/// The key is the folded key whenever the lowercase spelling resolves to the same canonical path,
/// so every existing SID-map entry keeps its key. Otherwise it keeps the on-disk case (and such a
/// key always holds an uppercase letter, so it never meets a folded key). A canonical path that is
/// not valid Unicode is keyed by its raw bytes; a path that does not resolve keeps its spelling.
pub fn cap_sid_path_key(path: &Path) -> String {
    let Ok(canonical) = dunce::canonicalize(path) else {
        return path.to_string_lossy().replace('\\', "/");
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
    let folded = text.to_ascii_lowercase();
    let folds_to_same_dir = folded == text
        || dunce::canonicalize(Path::new(&folded)).is_ok_and(|resolved| resolved == canonical);
    if folds_to_same_dir {
        folded.replace('\\', "/")
    } else {
        text.replace('\\', "/")
    }
}

#[cfg(test)]
mod tests {
    use super::canonical_path_key;
    use super::cap_sid_path_key;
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
    fn cap_sid_key_of_an_ordinary_dir_is_the_folded_key() {
        // Existing cap_sid files are keyed by `canonical_path_key`; a directory in an ordinary
        // case-insensitive tree must keep that key, or every run would mint a fresh SID.
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("MixedCase");
        std::fs::create_dir(&dir).expect("create dir");

        assert_eq!(cap_sid_path_key(&dir), canonical_path_key(&dir));
    }
}
