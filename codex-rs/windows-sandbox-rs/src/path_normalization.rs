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
/// The key is the folded key only when every directory along the canonical path reports that it
/// looks names up case-insensitively, so existing SID-map entries on ordinary NTFS keep their
/// keys. When a directory is case-sensitive, or its file system does not implement the query (a
/// WinFsp volume can enforce ACLs and tell `Foo` from `foo` while refusing it), the key is `cs:`
/// plus the exact canonical path: twins get distinct keys that no earlier build wrote, so neither
/// can pick up a SID a pre-upgrade run granted under the folded key. The decision reads the
/// directories' flags, not how other spellings resolve, so junctions or twins named to look like
/// case variants cannot steer it.
///
/// A path that does not canonicalize (a dangling junction, one behind an untrusted mount point,
/// a reserved name such as `nul`) is keyed by its own absolute spelling, with the same ancestor
/// check: the key is the same on every call, and the same as the canonical key whenever the
/// spelling is already canonical, as write roots are (`canonical_existing`, `read_dir` children),
/// so a canonicalization that fails in one pass and succeeds in another still yields one key. A
/// relative path that does not canonicalize, or a flag that cannot be read, is an error, never a
/// guess: setup grants, deny carveouts and the launcher's token each derive a root's SID
/// separately, and a guess that differed between those calls would put a deny on one SID while
/// the token carries another. A path that is not valid Unicode gets a `raw:` key of its bytes.
pub fn path_identity_key(path: &Path) -> std::io::Result<String> {
    let canonical = match dunce::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(_) if path.is_absolute() => dunce::simplified(path).components().collect(),
        Err(err) => return Err(err),
    };
    let Some(text) = canonical.to_str() else {
        let hex: String = canonical
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        return Ok(format!("raw:{hex}"));
    };
    for dir in canonical.ancestors().skip(1) {
        if dir_is_case_sensitive(dir)? {
            return Ok(format!("cs:{}", text.replace('\\', "/")));
        }
    }
    Ok(text.replace('\\', "/").to_ascii_lowercase())
}

/// `FILE_CS_FLAG_CASE_SENSITIVE_DIR` from winbase.h; windows-sys does not export it.
const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x1;

/// Reads the per-directory case-sensitivity flag, which governs how names inside `dir` are looked
/// up. A file system that does not implement the query reports `true`: it gives no evidence that
/// lookups fold case. Any other failure is an error.
fn dir_is_case_sensitive(dir: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_INVALID_FUNCTION;
    use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
    use windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED;
    use windows_sys::Win32::Storage::FileSystem::FILE_CASE_SENSITIVE_INFO;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::FileCaseSensitiveInfo;
    use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx;

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the handle is open for the call and `info` is a correctly sized out buffer.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle() as _,
            FileCaseSensitiveInfo,
            (&mut info as *mut FILE_CASE_SENSITIVE_INFO).cast(),
            std::mem::size_of::<FILE_CASE_SENSITIVE_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Ok(info.Flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0);
    }
    let err = std::io::Error::last_os_error();
    let unsupported = [
        ERROR_INVALID_FUNCTION,
        ERROR_INVALID_PARAMETER,
        ERROR_NOT_SUPPORTED,
    ]
    .iter()
    .any(|code| err.raw_os_error() == Some(*code as i32));
    if unsupported { Ok(true) } else { Err(err) }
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
    fn identity_key_of_a_path_that_does_not_resolve_is_its_spelling() {
        // A dangling junction among the profile's children must neither fail the launch nor get
        // a key that changes between setup and token creation: it keeps the key earlier builds
        // gave it (the folded spelling), and a relative path that does not resolve is an error.
        let temp = tempfile::tempdir().expect("tempdir");
        let base = dunce::canonicalize(temp.path()).expect("canonical temp");
        let missing = base.join("Gone");

        assert_eq!(
            path_identity_key(&missing).expect("identity key"),
            canonical_path_key(&missing)
        );
        assert!(path_identity_key(Path::new("no-such-relative-dir-for-test")).is_err());
    }

    #[test]
    fn identity_key_of_an_ordinary_dir_is_the_folded_key() {
        // Existing cap_sid files are keyed by `canonical_path_key`; a directory in an ordinary
        // case-insensitive tree must keep that key, or every run would mint a fresh SID.
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("MixedCase");
        std::fs::create_dir(&dir).expect("create dir");

        assert_eq!(
            path_identity_key(&dir).expect("identity key"),
            canonical_path_key(&dir)
        );
    }
}
