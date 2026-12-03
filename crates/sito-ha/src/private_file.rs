//! Atomic, symlink-safe writes for private files.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Writes `bytes` to `path` atomically with owner-only permissions.
///
/// The temporary file is created in the same directory with
/// `O_CREAT|O_EXCL|O_NOFOLLOW`, written completely, synced, and renamed over
/// the target. When the target already exists, its uid/gid are copied to the
/// temporary file before the rename so a root re-run does not silently change
/// the owner of a service-owned key or state file. A symlink target is refused
/// before the rename and every error path removes the temporary file, so the
/// previous target is never left partially written.
///
/// The parent-directory fsync after the rename is best-effort: the rename has
/// already committed the new target, and reporting a failure there would make
/// callers roll back live state even though the durable name is in place. A
/// failed parent fsync is logged and the write is reported as successful (the
/// same committed-but-not-durable semantics the config writer uses).
pub fn write_private_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("private-file path '{}' has no file name", path.display()),
        )
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    #[cfg(unix)]
    let existing_owner = existing_owner(path)?;

    let temp = parent.join(unique_temp_name(file_name));
    let result = (|| -> io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }

        let mut file = options.open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // The creation mode is filtered by the process umask; fchmod the
            // private file to the exact requested mode before any bytes land.
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        write_all(&mut file, bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(owner) = existing_owner {
            preserve_owner(&file, path, owner)?;
        }
        drop(file);

        reject_symlink_target(path)?;
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        if let Err(error) = sync_parent_dir(parent) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "private file was renamed into place, but the parent directory could not be fsynced; the new name may not survive a power loss"
            );
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Returns the uid/gid of an existing regular target, or `None` for a new file.
///
/// A symlink target is refused here before any temporary file is created, so a
/// refused write cannot leave a leftover. The check is repeated immediately
/// before the rename to cover a target swapped in during the write.
#[cfg(unix)]
fn existing_owner(path: &Path) -> io::Result<Option<(u32, u32)>> {
    use std::os::unix::fs::MetadataExt as _;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to replace symlink '{}'", path.display()),
        )),
        Ok(metadata) => Ok(Some((metadata.uid(), metadata.gid()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Copies the previous target's uid/gid onto the temporary file descriptor.
///
/// This fails loudly when the process cannot preserve the owner (for example a
/// non-root re-run over a service-owned key). The caller then keeps the old,
/// correctly owned target instead of replacing it with a process-owned file.
#[cfg(unix)]
fn preserve_owner(file: &File, path: &Path, owner: (u32, u32)) -> io::Result<()> {
    use std::os::unix::io::AsRawFd as _;

    let (uid, gid) = owner;
    // SAFETY: `file` owns a valid descriptor for the duration of the call and
    // the ids come from the target's metadata.
    let rc = unsafe { libc::fchown(file.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!(
                "failed to preserve ownership {uid}:{gid} of '{}': {error}; run as root or as the target owner",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    #[cfg(test)]
    if TEST_PARENT_FSYNC_FAIL.with(std::cell::Cell::get) {
        return Err(io::Error::other("injected parent-directory fsync failure"));
    }
    File::open(parent)?.sync_all()
}

fn unique_temp_name(file_name: &OsStr) -> OsString {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let mut name = file_name.to_os_string();
    name.push(format!(
        ".tmp.{}.{nanos}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    name
}

fn reject_symlink_target(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to replace symlink '{}'", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_all(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    if let Some(limit) = TEST_WRITE_FAIL_AFTER.with(std::cell::Cell::get) {
        let written = bytes.len().min(limit);
        file.write_all(&bytes[..written])?;
        return Err(io::Error::other("injected private-file write failure"));
    }
    file.write_all(bytes)
}

#[cfg(test)]
thread_local! {
    static TEST_WRITE_FAIL_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static TEST_PARENT_FSYNC_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn set_test_write_fail_after(bytes: Option<usize>) {
    TEST_WRITE_FAIL_AFTER.with(|value| value.set(bytes));
}

#[cfg(test)]
fn set_test_parent_fsync_fail(fail: bool) {
    TEST_PARENT_FSYNC_FAIL.with(|value| value.set(fail));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "sito_private_file_{label}_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    fn assert_no_temp_leftovers(dir: &std::path::Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files must be removed on failure: {leftovers:?}"
        );
    }

    #[test]
    fn test_private_file_write_is_atomic_and_rejects_symlink() {
        let dir = temp_dir("symlink");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"victim-bytes").unwrap();
        let target = dir.join("secret");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, &target).unwrap();
            let error = write_private_atomic(&target, b"new-bytes", 0o600)
                .expect_err("a symlink target must be refused");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                std::fs::read(&victim).unwrap(),
                b"victim-bytes",
                "the symlink victim must not be modified"
            );
            assert!(
                std::fs::symlink_metadata(&target)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "a refused write must leave the symlink in place"
            );
            assert_no_temp_leftovers(&dir);
            std::fs::remove_file(&target).unwrap();
        }

        write_private_atomic(&target, b"new-bytes", 0o600).unwrap();
        let metadata = std::fs::symlink_metadata(&target).unwrap();
        assert!(
            metadata.file_type().is_file(),
            "the target must become a regular file only after a successful write"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"new-bytes");
        assert_no_temp_leftovers(&dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_private_file_write_leaves_no_partial_target() {
        let dir = temp_dir("partial");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret");
        std::fs::write(&target, b"old-bytes").unwrap();

        set_test_write_fail_after(Some(3));
        let error = write_private_atomic(&target, b"new-and-longer", 0o600)
            .expect_err("the injected write failure must be reported");
        set_test_write_fail_after(None);

        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"old-bytes",
            "a failed write must leave the previous target bytes intact"
        );
        assert_no_temp_leftovers(&dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A replacement keeps the existing owner instead of silently switching a
    /// service-owned key to the invoking process's owner.
    #[cfg(unix)]
    #[test]
    fn test_private_file_write_preserves_current_owner() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = temp_dir("owner_current");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret");
        std::fs::write(&target, b"old-bytes").unwrap();
        let before = std::fs::symlink_metadata(&target).unwrap();

        write_private_atomic(&target, b"new-bytes", 0o600).unwrap();

        let after = std::fs::symlink_metadata(&target).unwrap();
        assert_eq!(after.uid(), before.uid(), "uid must be preserved");
        assert_eq!(after.gid(), before.gid(), "gid must be preserved");
        assert_eq!(std::fs::read(&target).unwrap(), b"new-bytes");
        assert_no_temp_leftovers(&dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The root path is the one that can actually change ownership: a foreign
    /// owner set on the existing target must survive a root replacement.
    #[cfg(unix)]
    #[test]
    fn test_private_file_write_preserves_foreign_owner_as_root() {
        use std::os::unix::fs::MetadataExt as _;

        if unsafe { libc::geteuid() } != 0 {
            eprintln!(
                "skipping test_private_file_write_preserves_foreign_owner_as_root: requires root; run this test as root with --nocapture"
            );
            return;
        }

        let dir = temp_dir("owner_foreign");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret");
        std::fs::write(&target, b"old-bytes").unwrap();
        std::os::unix::fs::chown(&target, Some(65_534), Some(65_534)).unwrap();

        write_private_atomic(&target, b"new-bytes", 0o600).unwrap();

        let after = std::fs::symlink_metadata(&target).unwrap();
        assert_eq!(after.uid(), 65_534, "foreign uid must be preserved");
        assert_eq!(after.gid(), 65_534, "foreign gid must be preserved");
        assert_eq!(std::fs::read(&target).unwrap(), b"new-bytes");
        assert_no_temp_leftovers(&dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The rename is already committed when the parent fsync runs. A failed
    /// fsync must therefore be a logged durability warning, not an error that
    /// makes callers roll back live state while the new file stays on disk.
    #[cfg(unix)]
    #[test]
    fn test_private_file_write_reports_success_when_post_rename_fsync_fails() {
        let dir = temp_dir("parent_fsync");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret");
        std::fs::write(&target, b"old-bytes").unwrap();

        set_test_parent_fsync_fail(true);
        let result = write_private_atomic(&target, b"new-bytes", 0o600);
        set_test_parent_fsync_fail(false);

        result.expect("a committed rename must be reported as a successful write");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"new-bytes",
            "the new target must be in place after a post-rename fsync failure"
        );
        assert_no_temp_leftovers(&dir);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
