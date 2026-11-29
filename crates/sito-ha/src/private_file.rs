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
/// the target. A symlink target is refused before the rename and every error
/// path removes the temporary file, so the previous target is never left
/// partially written.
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
        drop(file);

        reject_symlink_target(path)?;
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        {
            // Keep the new name durable across a power loss. The rename itself
            // is already atomic, so a failure here still leaves a complete
            // target, never a partial one.
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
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
}

#[cfg(test)]
fn set_test_write_fail_after(bytes: Option<usize>) {
    TEST_WRITE_FAIL_AFTER.with(|value| value.set(bytes));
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
}
