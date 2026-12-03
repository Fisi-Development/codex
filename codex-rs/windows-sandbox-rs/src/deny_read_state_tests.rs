//! Exercises recovery and its file-safety boundaries on real Windows files.

use super::*;
use crate::token::LocalSid;
use pretty_assertions::assert_eq;
use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::os::windows::ffi::OsStringExt;
use std::process::Command;
use tempfile::TempDir;

thread_local! {
    /// Makes the next state write in this thread fail after the record write.
    pub(super) static FAIL_STATE_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[test]
fn load_propagates_io_errors_and_preserves_missing_file_behavior() -> Result<()> {
    let temp = TempDir::new()?;
    let state_path = temp.path().join(DENY_READ_ACL_STATE_FILE);
    assert!(load_state(&state_path)?.principals.is_empty());

    fs::create_dir(&state_path)?;
    let error = load_state(&state_path).err().expect("read error");
    assert!(error.downcast_ref::<std::io::Error>().is_some());
    Ok(())
}

#[test]
fn load_waits_for_a_legacy_writer_without_recovering_over_it() -> Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join(DENY_READ_ACL_STATE_FILE);
    let valid = br#"{"principals":{"legacy":["existing"]}}"#;
    fs::write(&path, valid)?;
    let mut writer = OpenOptions::new().write(true).truncate(true).open(&path)?;
    std::thread::scope(|scope| -> Result<()> {
        let write = scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(75));
            writer.write_all(valid)
        });
        let state = load_state(&path)?;
        write.join().expect("legacy writer")?;
        assert_eq!(state.principals["legacy"], vec![PathBuf::from("existing")]);
        Ok(())
    })?;

    let _writer = OpenOptions::new().write(true).truncate(true).open(&path)?;
    let error = load_state(&path)
        .err()
        .expect("active writer must prevent recovery");
    let error = error
        .downcast_ref::<std::io::Error>()
        .expect("sharing error");
    assert_eq!(
        error.raw_os_error(),
        Some(win::ERROR_SHARING_VIOLATION as i32)
    );
    Ok(())
}

#[test]
fn sync_rebuilds_corrupt_bookkeeping_only_after_successful_apply() -> Result<()> {
    let temp = TempDir::new()?;
    let state_dir = sandbox_dir(temp.path());
    fs::create_dir(&state_dir)?;
    let state_path = state_dir.join(DENY_READ_ACL_STATE_FILE);
    let malformed = b"   ";
    fs::write(&state_path, malformed)?;
    let blocker = temp.path().join("ordinary-file");
    fs::write(&blocker, b"not a directory")?;
    let sid_string = "S-1-5-21-10-20-30-40";
    let sid = LocalSid::from_string(sid_string)?;

    // Creating a child beneath a file fails before any ACL can be changed.
    let error = unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            &[blocker.join("child")],
            sid.as_ptr(),
        )
    }
    .expect_err("apply error must propagate");
    assert!(error.downcast_ref::<std::io::Error>().is_some());
    assert_eq!(fs::read(&state_path)?.as_slice(), malformed);

    let historical = temp.path().join("historical");
    let current = temp.path().join("current");
    fs::create_dir(&historical)?;
    unsafe { crate::acl::add_deny_read_ace(&historical, sid.as_ptr()) }?;
    let applied = unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            std::slice::from_ref(&current),
            sid.as_ptr(),
        )
    }?;
    assert_eq!(applied, vec![current.clone()]);
    let rebuilt: PersistentDenyReadAclState = serde_json::from_slice(&fs::read(&state_path)?)?;
    assert_eq!(
        rebuilt.principals,
        BTreeMap::from([(sid_string.to_owned(), vec![current])])
    );
    unsafe {
        let (dacl, descriptor) = crate::acl::fetch_dacl_handle(&historical)?;
        let preserved = crate::acl::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
        win::LocalFree(descriptor as win::HLOCAL);
        assert!(preserved, "unknown historical restrictions remain in place");
    }

    let error = unsafe {
        sync_persistent_deny_read_acls(
            &temp.path().join("missing-home"),
            sid_string,
            &[],
            sid.as_ptr(),
        )
    }
    .expect_err("save error must propagate");
    assert!(error.downcast_ref::<std::io::Error>().is_some());
    Ok(())
}

/// Linked bookkeeping, valid or malformed, must preserve its victim and existing denies without adding new ones.
#[test]
fn sync_rejects_linked_state_before_changing_acls() -> Result<()> {
    let temp = TempDir::new()?;
    let state_dir = sandbox_dir(temp.path());
    fs::create_dir(&state_dir)?;
    let path = state_dir.join(DENY_READ_ACL_STATE_FILE);
    let victim = temp.path().join("victim");
    let sid_string = "S-1-5-21-10-20-30-40";
    let sid = LocalSid::from_string(sid_string)?;
    let previous = temp.path().join("previous");
    let desired = temp.path().join("desired");
    fs::create_dir(&previous)?;
    fs::create_dir(&desired)?;
    unsafe { crate::acl::add_deny_read_ace(&previous, sid.as_ptr()) }?;
    let valid = serde_json::to_vec(&PersistentDenyReadAclState {
        principals: BTreeMap::from([(sid_string.to_owned(), vec![previous.clone()])]),
    })?;
    for contents in [b"not json: keep me".as_slice(), valid.as_slice()] {
        fs::write(&victim, contents)?;
        for link_kind in ["hardlink", "symlink"] {
            if link_kind == "hardlink" {
                fs::hard_link(&victim, &path)?;
            } else {
                std::os::windows::fs::symlink_file(&victim, &path)?;
            }
            let error = unsafe {
                sync_persistent_deny_read_acls(
                    temp.path(),
                    sid_string,
                    std::slice::from_ref(&desired),
                    sid.as_ptr(),
                )
            }
            .expect_err("linked state must be rejected");
            assert!(format!("{error:#}").contains(if link_kind == "hardlink" {
                "multiple links"
            } else {
                "reparse point"
            }));
            assert_eq!(fs::read(&victim)?, contents);
            for (target, expected_deny) in [(&previous, true), (&desired, false)] {
                unsafe {
                    let (dacl, descriptor) = crate::acl::fetch_dacl_handle(target)?;
                    let denied = crate::acl::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
                    win::LocalFree(descriptor as win::HLOCAL);
                    assert_eq!(denied, expected_deny, "rejected state must not change ACLs");
                }
            }
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

#[test]
fn store_keeps_file_identity_permissions_and_legacy_writer_compatibility() -> Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join(DENY_READ_ACL_STATE_FILE);
    let state = PersistentDenyReadAclState {
        principals: BTreeMap::from([("kept".to_owned(), vec![PathBuf::from("secret")])]),
    };
    fs::write(
        &path,
        b"malformed longer than the new state                                               ",
    )?;
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-40")?;
    unsafe { crate::acl::add_deny_read_ace(&path, sid.as_ptr()) }?;
    let file = File::open(&path)?;
    let mut before = unsafe { std::mem::zeroed::<winfs::BY_HANDLE_FILE_INFORMATION>() };
    assert_ne!(
        unsafe {
            winfs::GetFileInformationByHandle(file.as_raw_handle() as win::HANDLE, &mut before)
        },
        0
    );
    // A legacy writer can remain open after finishing valid bytes; normal store
    // must not newly fail just because that writer has not closed its handle.
    let _writer = OpenOptions::new().write(true).open(&path)?;
    // A delete-access holder may coexist with readers and legacy writers. Wait
    // for it to close without allowing replacement during validation or writing.
    let holder = OpenOptions::new()
        .access_mode(winfs::DELETE)
        .share_mode(winfs::FILE_SHARE_READ | winfs::FILE_SHARE_WRITE | winfs::FILE_SHARE_DELETE)
        .open(&path)?;
    std::thread::scope(|scope| -> Result<()> {
        let release = scope.spawn(move || {
            std::thread::sleep(Duration::from_millis(75));
            drop(holder);
        });
        store_state(&path, &state)?;
        release.join().expect("delete-access holder");
        Ok(())
    })?;
    let root = path.ancestors().last().expect("drive root");
    let mut volume = [0u16; 50];
    assert_ne!(
        unsafe {
            winfs::GetVolumeNameForVolumeMountPointW(
                crate::winutil::to_wide(root).as_ptr(),
                volume.as_mut_ptr(),
                volume.len() as u32,
            )
        },
        0
    );
    let end = volume
        .iter()
        .position(|unit| *unit == 0)
        .expect("volume name");
    let volume_path =
        PathBuf::from(OsString::from_wide(&volume[..end])).join(path.strip_prefix(root)?);
    store_state(&volume_path, &state)?;

    let alias_dir = TempDir::new()?;
    let junction = alias_dir.path().join("sandbox-junction");
    assert!(
        Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(temp.path())
            .output()?
            .status
            .success()
    );
    store_state(&junction.join(DENY_READ_ACL_STATE_FILE), &state)?;
    let reopened = File::open(&path)?;
    let mut after = unsafe { std::mem::zeroed::<winfs::BY_HANDLE_FILE_INFORMATION>() };
    assert_ne!(
        unsafe {
            winfs::GetFileInformationByHandle(reopened.as_raw_handle() as win::HANDLE, &mut after)
        },
        0
    );
    assert_eq!(
        (
            after.dwVolumeSerialNumber,
            after.nFileIndexHigh,
            after.nFileIndexLow
        ),
        (
            before.dwVolumeSerialNumber,
            before.nFileIndexHigh,
            before.nFileIndexLow
        )
    );
    assert_eq!(load_state(&path)?.principals, state.principals);
    unsafe {
        let (dacl, descriptor) = crate::acl::fetch_dacl_handle(&path)?;
        let preserved = crate::acl::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
        win::LocalFree(descriptor as win::HLOCAL);
        assert!(preserved);
    }
    Ok(())
}

// An unreleased delete-access handle must produce a bounded sharing error,
// leaving the existing bytes intact instead of truncating or replacing them.
#[test]
fn store_times_out_without_modifying_state_held_for_delete() -> Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join(DENY_READ_ACL_STATE_FILE);
    let original = br#"{"principals":{"kept":["secret"]}}"#;
    fs::write(&path, original)?;
    let holder = OpenOptions::new()
        .access_mode(winfs::DELETE)
        .share_mode(winfs::FILE_SHARE_READ | winfs::FILE_SHARE_WRITE | winfs::FILE_SHARE_DELETE)
        .open(&path)?;
    let started = Instant::now();
    let error = store_state(&path, &PersistentDenyReadAclState::default())
        .expect_err("delete-access holder must block storage");
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .expect("sharing error")
            .raw_os_error(),
        Some(win::ERROR_SHARING_VIOLATION as i32)
    );
    assert_eq!(fs::read(&path)?, original);
    drop(holder);
    assert_eq!(
        load_state(&path)?.principals["kept"],
        vec![PathBuf::from("secret")]
    );
    Ok(())
}

#[test]
fn recovered_bookkeeping_tracks_repeated_calls_and_a_later_profile_change() -> Result<()> {
    let temp = TempDir::new()?;
    let state_dir = sandbox_dir(temp.path());
    fs::create_dir(&state_dir)?;
    let path = state_dir.join(DENY_READ_ACL_STATE_FILE);
    // Simulate an interrupted in-place save, after an older deny was applied.
    fs::write(&path, br#"{"principals":"#)?;
    let sid_string = "S-1-5-21-10-20-30-40";
    let sid = LocalSid::from_string(sid_string)?;
    let historical = temp.path().join("historical");
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::create_dir(&historical)?;
    unsafe { crate::acl::add_deny_read_ace(&historical, sid.as_ptr()) }?;

    for desired in [&first, &first, &second, &second] {
        let applied = unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }?;
        assert_eq!(applied, vec![desired.clone()]);
        let state = load_state(&path)?;
        assert_eq!(
            state.principals,
            BTreeMap::from([(sid_string.to_owned(), vec![desired.clone()])])
        );
        // After the switch `first` is retained: its deny is still on disk
        // (revocation cannot remove deny ACEs), so dropping its record would
        // lose the only trace of a deny Codex applied.
        let retained = if desired == &first {
            BTreeMap::new()
        } else {
            BTreeMap::from([(sid_string.to_owned(), vec![first.clone()])])
        };
        assert_eq!(load_retained(temp.path())?.principals, retained);
    }
    // Recovery must preserve both unknown historical denies and the current profile.
    for target in [&historical, &second] {
        unsafe {
            let (dacl, descriptor) = crate::acl::fetch_dacl_handle(target)?;
            let denied = crate::acl::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
            win::LocalFree(descriptor as win::HLOCAL);
            assert!(denied, "deny must remain at {}", target.display());
        }
    }
    Ok(())
}

fn load_retained(codex_home: &Path) -> Result<RetainedDenyReadAcls> {
    load_json(&sandbox_dir(codex_home).join(DENY_READ_ACL_RETAINED_FILE))
}

fn has_read_deny(path: &Path, sid: &LocalSid) -> Result<bool> {
    unsafe {
        let (dacl, descriptor) = crate::acl::fetch_dacl_handle(path)?;
        let denied = crate::acl::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
        win::LocalFree(descriptor as win::HLOCAL);
        Ok(denied)
    }
}

/// A stale spelling of an object a current deny covers keeps that deny.
#[test]
fn stale_case_alias_of_a_desired_object_keeps_its_deny() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-41";
    let sid = LocalSid::from_string(sid_string)?;
    // On disk as lowercase e-acute; the earlier policy spelled it uppercase.
    // ASCII-only folding keeps the two spellings apart.
    let on_disk = temp.path().join("\u{e9}dir");
    let old_spelling = temp.path().join("\u{c9}dir");
    fs::create_dir(&on_disk)?;
    assert_eq!(
        dunce::canonicalize(&old_spelling)?,
        dunce::canonicalize(&on_disk)?,
        "case-insensitive NTFS resolves both spellings to one object"
    );
    for desired in [&old_spelling, &on_disk] {
        unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }?;
        assert!(
            has_read_deny(&on_disk, &sid)?,
            "deny must remain after syncing {}",
            desired.display()
        );
    }
    assert!(
        load_retained(temp.path())?.principals[sid_string].contains(&old_spelling),
        "the old spelling's record is retained, not silently dropped"
    );
    Ok(())
}

/// Two distinct objects that differ only in ASCII case are tracked separately:
/// dropping one from policy must not drop the record of its remaining deny.
#[test]
fn dropping_one_case_twin_keeps_tracking_its_remaining_deny() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let dir = temp.path().join("cs");
    fs::create_dir(&dir)?;
    let enabled = Command::new("fsutil")
        .args(["file", "setCaseSensitiveInfo"])
        .arg(&dir)
        .arg("enable")
        .output()?
        .status
        .success();
    if !enabled {
        eprintln!(
            "skipping: fsutil could not mark {} case-sensitive",
            dir.display()
        );
        return Ok(());
    }
    let lower = dir.join("foo");
    let upper = dir.join("FOO");
    fs::create_dir(&lower)?;
    fs::create_dir(&upper)?;
    let sid_string = "S-1-5-21-10-20-30-42";
    let sid = LocalSid::from_string(sid_string)?;
    // Seed both denies and their bookkeeping directly; the planner's own
    // folded dedup is a separate change.
    for twin in [&lower, &upper] {
        unsafe { crate::acl::add_deny_read_ace(twin, sid.as_ptr()) }?;
    }
    let state_path = sandbox_dir(temp.path()).join(DENY_READ_ACL_STATE_FILE);
    store_state(
        &state_path,
        &PersistentDenyReadAclState {
            principals: BTreeMap::from([(
                sid_string.to_owned(),
                vec![lower.clone(), upper.clone()],
            )]),
        },
    )?;

    unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            std::slice::from_ref(&lower),
            sid.as_ptr(),
        )
    }?;
    assert!(
        has_read_deny(&upper, &sid)?,
        "precondition: the twin's deny remains"
    );
    let state = load_state(&state_path)?;
    assert_eq!(state.principals[sid_string], vec![lower]);
    assert_eq!(
        load_retained(temp.path())?.principals[sid_string],
        vec![upper]
    );
    Ok(())
}

/// An entry whose object no longer exists has no deny left to track.
#[test]
fn an_entry_whose_object_is_gone_leaves_the_state() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-44";
    let sid = LocalSid::from_string(sid_string)?;
    let gone = temp.path().join("gone");
    let kept = temp.path().join("kept");
    for desired in [&gone, &kept] {
        unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }?;
        if desired == &gone {
            fs::remove_dir(&gone)?;
        }
    }
    let state = load_state(&sandbox_dir(temp.path()).join(DENY_READ_ACL_STATE_FILE))?;
    assert_eq!(state.principals[sid_string], vec![kept]);
    assert!(
        load_retained(temp.path())?.principals.is_empty(),
        "a gone object leaves no record"
    );
    Ok(())
}

/// A retained record is never revoked again: each revocation also strips the
/// SID's allow ACEs, so a grant restored after the switch must survive.
#[test]
fn an_allow_restored_on_a_retained_path_survives_later_syncs() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-46";
    let sid = LocalSid::from_string(sid_string)?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    let sync = |desired: &PathBuf| -> Result<()> {
        unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }?;
        Ok(())
    };
    sync(&first)?;
    sync(&second)?;
    unsafe { crate::acl::ensure_allow_write_aces(&first, &[sid.as_ptr()]) }?;
    let write_allowed = || -> Result<bool> {
        unsafe {
            let (dacl, descriptor) = crate::acl::fetch_dacl_handle(&first)?;
            let allowed = crate::acl::dacl_has_write_allow_for_sid(dacl, sid.as_ptr());
            win::LocalFree(descriptor as win::HLOCAL);
            Ok(allowed)
        }
    };
    assert!(write_allowed()?, "precondition: the grant was restored");
    sync(&second)?;
    assert!(
        write_allowed()?,
        "a later sync must not revoke a retained path"
    );
    Ok(())
}

/// An older binary rewrites the state file from `principals` alone; the
/// retained record lives in its own file so that rewrite cannot erase it.
#[test]
fn a_legacy_state_rewrite_keeps_the_retained_record() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-47";
    let sid = LocalSid::from_string(sid_string)?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    for desired in [&first, &second] {
        unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }?;
    }
    // What a legacy writer saves: only the applied paths it knows about.
    let state_path = sandbox_dir(temp.path()).join(DENY_READ_ACL_STATE_FILE);
    fs::write(
        &state_path,
        serde_json::to_vec(&serde_json::json!({ "principals": { sid_string: [&second] } }))?,
    )?;
    unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            std::slice::from_ref(&second),
            sid.as_ptr(),
        )
    }?;
    assert_eq!(
        load_retained(temp.path())?.principals[sid_string],
        vec![first]
    );
    Ok(())
}

/// A retained path applied again leaves the record only after the state file
/// lists it, so a failed state write leaves its deny recorded somewhere.
#[test]
fn a_failed_state_save_keeps_a_reactivated_record() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-48";
    let sid = LocalSid::from_string(sid_string)?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    let sync = |desired: &PathBuf| -> Result<Vec<PathBuf>> {
        unsafe {
            sync_persistent_deny_read_acls(
                temp.path(),
                sid_string,
                std::slice::from_ref(desired),
                sid.as_ptr(),
            )
        }
    };
    sync(&first)?;
    sync(&second)?;
    assert_eq!(
        load_retained(temp.path())?.principals[sid_string],
        vec![first.clone()]
    );

    // Fail the state write after the record write has run.
    let state_path = sandbox_dir(temp.path()).join(DENY_READ_ACL_STATE_FILE);
    FAIL_STATE_WRITE.with(|fail| fail.set(true));
    let result = sync(&first);
    FAIL_STATE_WRITE.with(|fail| fail.set(false));
    result.expect_err("the injected state write failure must propagate");
    assert_eq!(
        load_state(&state_path)?.principals[sid_string],
        vec![second.clone()]
    );
    assert!(
        load_retained(temp.path())?.principals[sid_string].contains(&first),
        "the reactivated path stays recorded until the state lists it"
    );

    sync(&first)?;
    assert_eq!(
        load_retained(temp.path())?.principals[sid_string],
        vec![second]
    );
    Ok(())
}

/// A bookkeeping file that cannot be written fails the sync before any ACL
/// changes, so no deny exists that neither file names.
#[test]
fn an_unwritable_record_fails_before_changing_acls() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let sid_string = "S-1-5-21-10-20-30-49";
    let sid = LocalSid::from_string(sid_string)?;
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::create_dir(&second)?;
    unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            std::slice::from_ref(&first),
            sid.as_ptr(),
        )
    }?;
    let retained_path = sandbox_dir(temp.path()).join(DENY_READ_ACL_RETAINED_FILE);
    let holder = OpenOptions::new()
        .access_mode(winfs::DELETE)
        .share_mode(winfs::FILE_SHARE_READ | winfs::FILE_SHARE_WRITE | winfs::FILE_SHARE_DELETE)
        .open(&retained_path)?;
    unsafe {
        sync_persistent_deny_read_acls(
            temp.path(),
            sid_string,
            std::slice::from_ref(&second),
            sid.as_ptr(),
        )
    }
    .expect_err("an unwritable record must fail the sync");
    drop(holder);
    assert!(!has_read_deny(&second, &sid)?, "no deny was applied");
    let state = load_state(&sandbox_dir(temp.path()).join(DENY_READ_ACL_STATE_FILE))?;
    assert_eq!(state.principals[sid_string], vec![first]);
    Ok(())
}

/// A zero-byte record (a launch created it, then failed before writing) loads
/// as empty at once instead of waiting out malformed-file recovery.
#[test]
fn an_empty_record_file_loads_as_empty_without_waiting() -> Result<()> {
    let temp = TempDir::new()?;
    fs::create_dir(sandbox_dir(temp.path()))?;
    let retained_path = sandbox_dir(temp.path()).join(DENY_READ_ACL_RETAINED_FILE);
    fs::write(&retained_path, b"")?;
    let started = Instant::now();
    assert!(load_retained_record(&retained_path)?.principals.is_empty());
    assert!(started.elapsed() < Duration::from_secs(1));
    Ok(())
}
