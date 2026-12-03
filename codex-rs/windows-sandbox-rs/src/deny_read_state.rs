use crate::acl::dacl_has_read_deny_for_sid;
use crate::acl::fetch_dacl_handle;
use crate::acl::revoke_ace;
use crate::deny_read_acl::apply_deny_read_acls;
use crate::deny_read_acl::lexical_path_key;
use crate::setup::sandbox_dir;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs::File;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::Instant;
use windows_sys::Win32::Foundation as win;
use windows_sys::Win32::Storage::FileSystem as winfs;

const DENY_READ_ACL_STATE_FILE: &str = "deny_read_acl_state.json";

const DENY_READ_ACL_RETAINED_FILE: &str = "deny_read_acl_retained.json";

/// The paths the latest sync applied for each SID; the next sync revokes the
/// ones it no longer applies.
#[derive(Default, Deserialize, Serialize)]
struct PersistentDenyReadAclState {
    principals: BTreeMap<String, Vec<PathBuf>>,
}

/// Earlier paths whose deny was still on disk when they left the applied set,
/// because `revoke_ace` (REVOKE_ACCESS) never removes deny ACEs. A record for
/// cleanup only: never revoked again, since each revocation also strips the
/// SID's allow ACEs. Kept in its own file so older binaries, which rewrite the
/// state file from `principals` alone, cannot erase it.
#[derive(Default, Deserialize, Serialize)]
struct RetainedDenyReadAcls {
    principals: BTreeMap<String, Vec<PathBuf>>,
}

/// Reconciles the persistent deny-read ACEs owned by one sandbox principal.
///
/// Workspace-write and elevated sandbox sessions intentionally leave ACLs in
/// place after a command exits, because descendants may outlive the launcher.
/// That makes the ACL set stateful across runs. Persist the paths applied for
/// each SID, apply the new desired set first, and only then revoke stale paths
/// from the same SID so profile changes do not leave old deny-read ACEs behind.
///
/// Malformed bookkeeping is rebuilt after applying current denies. Unknown
/// historical restrictions cannot safely be revoked and remain in place.
///
/// # Safety
/// Caller must pass a valid SID pointer matching `principal_sid`.
pub unsafe fn sync_persistent_deny_read_acls(
    codex_home: &Path,
    principal_sid: &str,
    desired_paths: &[PathBuf],
    psid: *mut c_void,
) -> Result<Vec<PathBuf>> {
    let state_path = sandbox_dir(codex_home).join(DENY_READ_ACL_STATE_FILE);
    let retained_path = sandbox_dir(codex_home).join(DENY_READ_ACL_RETAINED_FILE);
    let mut state = load_state(&state_path)?;
    let previous_paths = state
        .principals
        .get(principal_sid)
        .cloned()
        .unwrap_or_default();

    let mut retained = load_retained_record(&retained_path)?;
    let previous_retained = retained
        .principals
        .get(principal_sid)
        .cloned()
        .unwrap_or_default();

    let mut retained_file = open_store(&retained_path)?;
    let mut state_file = open_store(&state_path)?;

    let applied_paths = unsafe { apply_deny_read_acls(desired_paths, psid) }?;
    let desired_keys = applied_paths
        .iter()
        .map(|path| lexical_path_key(path))
        .collect::<HashSet<_>>();

    for path in &previous_paths {
        if !desired_keys.contains(&lexical_path_key(path)) {
            let _ = revoke_ace(path, psid);
        }
    }

    // Keep the record of every deny still on disk, keyed by exact spelling: a
    // folded match may be a distinct case twin, and a dropped entry would be a
    // deny nothing can find again.
    let mut seen = applied_paths
        .iter()
        .map(|path| exact_path_key(path))
        .collect::<HashSet<_>>();
    // Existing records are carried as they are; only paths entering the
    // record are checked, so no sync keeps probing retired paths.
    let mut retained_paths = Vec::new();
    // Records that are applied again; they leave the record only after the
    // state file lists them.
    let mut reactivated = Vec::new();
    for path in previous_retained {
        if seen.insert(exact_path_key(&path)) {
            retained_paths.push(path);
        } else {
            reactivated.push(path);
        }
    }
    for path in previous_paths {
        if seen.insert(exact_path_key(&path)) && unsafe { deny_may_remain(&path, psid) } {
            retained_paths.push(path);
        }
    }

    if applied_paths.is_empty() {
        state.principals.remove(principal_sid);
    } else {
        state
            .principals
            .insert(principal_sid.to_string(), applied_paths.clone());
    }
    // Save in an order where every deny Codex applied is in at least one file
    // after each step: first the record with both leaving and reactivated
    // paths, then the state, then the record without the reactivated ones.
    let interim_paths = retained_paths
        .iter()
        .chain(&reactivated)
        .cloned()
        .collect::<Vec<_>>();
    set_principal_paths(&mut retained.principals, principal_sid, interim_paths);
    write_store(&mut retained_file, &retained_path, &retained)?;
    #[cfg(test)]
    if tests::FAIL_STATE_WRITE.with(std::cell::Cell::get) {
        anyhow::bail!("injected state write failure");
    }
    write_store(&mut state_file, &state_path, &state)?;
    if !reactivated.is_empty() {
        set_principal_paths(&mut retained.principals, principal_sid, retained_paths);
        write_store(&mut retained_file, &retained_path, &retained)?;
    }

    Ok(applied_paths)
}

fn set_principal_paths(
    principals: &mut BTreeMap<String, Vec<PathBuf>>,
    principal_sid: &str,
    paths: Vec<PathBuf>,
) {
    if paths.is_empty() {
        principals.remove(principal_sid);
    } else {
        principals.insert(principal_sid.to_string(), paths);
    }
}

/// Separator- and trailing-slash-normalized spelling, without case folding:
/// two spellings that differ only in case may name two objects.
fn exact_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string()
}

/// Whether `path` may still carry a deny-read ACE for the SID. Only a path
/// whose object is gone is known to carry none; an unreadable DACL counts as
/// a remaining deny so its record is kept.
unsafe fn deny_may_remain(path: &Path, psid: *mut c_void) -> bool {
    match unsafe { fetch_dacl_handle(path) } {
        Ok((dacl, descriptor)) => {
            let denied = unsafe { dacl_has_read_deny_for_sid(dacl, psid) };
            if !descriptor.is_null() {
                unsafe { win::LocalFree(descriptor as win::HLOCAL) };
            }
            denied
        }
        Err(_) => path_may_exist(path),
    }
}

fn path_may_exist(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) => !matches!(err.kind(), std::io::ErrorKind::NotFound),
    }
}

fn load_state(path: &Path) -> Result<PersistentDenyReadAclState> {
    load_json(path)
}

#[cfg(test)]
fn store_state(path: &Path, state: &PersistentDenyReadAclState) -> Result<()> {
    store_json(path, state)
}

/// Loads the retained record. Only this code writes that file, so an empty
/// file is one a launch created and never wrote (it failed first), not a
/// legacy writer mid-save: read it as empty without waiting.
fn load_retained_record(path: &Path) -> Result<RetainedDenyReadAcls> {
    load_json_with(path, true)
}

fn load_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    load_json_with(path, false)
}

fn load_json_with<T: DeserializeOwned + Default>(path: &Path, empty_is_default: bool) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let stable = Instant::now() >= deadline;
        let bytes = (|| -> Result<Vec<u8>> {
            // Ordinary reads allow legacy writers; malformed recovery excludes live writers.
            let share_mode = if stable {
                winfs::FILE_SHARE_READ | winfs::FILE_SHARE_DELETE
            } else {
                winfs::FILE_SHARE_READ | winfs::FILE_SHARE_WRITE | winfs::FILE_SHARE_DELETE
            };
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(share_mode)
                .custom_flags(winfs::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            // Validate the same leaf before either accepting state or recovering it.
            validate_state_file(&file)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        })();
        match bytes {
            Ok(bytes) if empty_is_default && bytes.is_empty() => return Ok(T::default()),
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(state) => return Ok(state),
                Err(_) if !stable => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => return Ok(T::default()),
            },
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(T::default());
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("read deny-read ACL state {}", path.display()));
            }
        }
    }
}

#[cfg(test)]
fn store_json<T: Serialize>(path: &Path, state: &T) -> Result<()> {
    let mut file = open_store(path)?;
    write_store(&mut file, path, state)
}

/// Opens and validates a bookkeeping file for writing. Sync opens both files
/// before changing any ACL, so a file it cannot write fails the launch before
/// a deny exists that no record would name.
fn open_store(path: &Path) -> Result<File> {
    (|| -> Result<File> {
        // Recovery makes malformed files writable. Never follow the state leaf
        // or truncate it before checking the actual object. Resolve configured
        // parent paths normally, including junctions and volume GUIDs.
        let deadline = Instant::now() + Duration::from_secs(2);
        let file = loop {
            let opened = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(winfs::FILE_SHARE_READ | winfs::FILE_SHARE_WRITE)
                .custom_flags(winfs::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path);
            match opened {
                Ok(file) => break file,
                Err(error)
                    if error.raw_os_error() == Some(win::ERROR_SHARING_VIOLATION as i32)
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(error) => return Err(error.into()),
            }
        };
        validate_state_file(&file)?;
        Ok(file)
    })()
    .with_context(|| format!("write deny-read ACL state {}", path.display()))
}

fn write_store<T: Serialize>(file: &mut File, path: &Path, state: &T) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state).context("serialize deny-read ACL state")?;
    (|| -> Result<()> {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&bytes)?;
        file.set_len(bytes.len() as u64)?;
        Ok(())
    })()
    .with_context(|| format!("write deny-read ACL state {}", path.display()))
}

fn validate_state_file(file: &File) -> Result<()> {
    let mut info = unsafe { std::mem::zeroed::<winfs::BY_HANDLE_FILE_INFORMATION>() };
    if unsafe { winfs::GetFileInformationByHandle(file.as_raw_handle() as win::HANDLE, &mut info) }
        == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        info.dwFileAttributes & winfs::FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "state file is a reparse point"
    );
    ensure!(info.nNumberOfLinks == 1, "state file has multiple links");
    Ok(())
}

#[cfg(test)]
#[path = "deny_read_state_tests.rs"]
mod tests;
