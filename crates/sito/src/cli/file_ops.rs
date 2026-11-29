//! Atomic, permission-preserving file replacement and xattr helpers.

use std::path::Path;

/// Ownership and metadata captured before an atomic replacement.
///
/// The installer and container entrypoint run unprivileged services against a
/// root-created config. Replacing the file with a fresh `0600` temp must not
/// silently transfer ownership to the writer (root) or drop SELinux/xattr
/// labels, or the service can no longer read its own configuration.
#[derive(Debug, Clone)]
pub(crate) struct FileIdentity {
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Captures owner, mode and extended attributes from `path`.
pub(crate) fn capture_file_identity(path: &Path) -> Result<FileIdentity, anyhow::Error> {
    let metadata = std::fs::metadata(path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read metadata for '{}' before replacing it: {e}",
            path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(FileIdentity {
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
            xattrs: capture_xattrs(path),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(FileIdentity {
            uid: 0,
            gid: 0,
            mode: 0o600,
            xattrs: Vec::new(),
        })
    }
}

/// Applies a captured identity to `path` before it is renamed into place.
///
/// Ownership is mandatory: if the writer cannot preserve a different owner,
/// the replacement fails instead of handing the service a config it cannot
/// read. Extended attributes are best effort (some are not readable or
/// settable unprivileged); a failure is logged, not fatal.
pub(crate) fn apply_file_identity(
    path: &Path,
    identity: &FileIdentity,
    mode_override: Option<u32>,
) -> Result<(), anyhow::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // Compare with the temp file itself, not the process ids: a setgid
        // directory or a default ACL can give the temp a different group than
        // the writer's egid even when the owner matches.
        let temp = std::fs::metadata(path).map_err(|e| {
            anyhow::anyhow!(
                "Failed to read metadata for temporary config '{}': {e}",
                path.display()
            )
        })?;
        if identity.uid != temp.uid() || identity.gid != temp.gid() {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| anyhow::anyhow!("Path '{}' contains a NUL byte", path.display()))?;
            let rc = unsafe { libc::chown(c_path.as_ptr(), identity.uid, identity.gid) };
            if rc != 0 {
                return Err(anyhow::anyhow!(
                    "Failed to preserve the owner {}:{} of '{}': {}. Run the migration as root \
                     (or as the file owner) instead of leaving the service unable to read it.",
                    identity.uid,
                    identity.gid,
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }

        let mode = mode_override.unwrap_or(identity.mode) & 0o7777;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
            anyhow::anyhow!(
                "Failed to preserve mode {:04o} on '{}': {e}",
                mode,
                path.display()
            )
        })?;
        apply_xattrs(path, &identity.xattrs);
    }
    #[cfg(not(unix))]
    {
        let _ = (identity, mode_override);
    }
    Ok(())
}

/// Lists all extended attributes on `path` (Linux). Other targets return an
/// empty set; ownership and mode are still preserved.
#[cfg(target_os = "linux")]
fn capture_xattrs(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; a null buffer with a
    // zero size asks only for the required length.
    let size = unsafe { libc::listxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
    if size <= 0 {
        return Vec::new();
    }
    let mut names = vec![0u8; usize::try_from(size).unwrap_or(0)];
    let written = unsafe {
        libc::listxattr(
            c_path.as_ptr(),
            names.as_mut_ptr().cast::<libc::c_char>(),
            names.len(),
        )
    };
    if written <= 0 {
        return Vec::new();
    }
    names.truncate(usize::try_from(written).unwrap_or(0));

    let mut out = Vec::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        let Ok(c_name) = CString::new(name) else {
            continue;
        };
        // SAFETY: `c_name` is NUL-terminated; a null value buffer asks for the
        // attribute length.
        let value_size =
            unsafe { libc::getxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if value_size < 0 {
            continue;
        }
        let mut value = vec![0u8; usize::try_from(value_size).unwrap_or(0)];
        if value_size > 0 {
            // SAFETY: `value` is at least `value_size` bytes.
            let read = unsafe {
                libc::getxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    value.as_mut_ptr().cast::<libc::c_void>(),
                    value.len(),
                )
            };
            if read < 0 {
                continue;
            }
            value.truncate(usize::try_from(read).unwrap_or(0));
        }
        out.push((name.to_vec(), value));
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn capture_xattrs(_path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    Vec::new()
}

/// Copies captured extended attributes onto `path`, warning on attributes the
/// current writer cannot set (for example a SELinux label without privileges).
#[cfg(target_os = "linux")]
fn apply_xattrs(path: &Path, xattrs: &[(Vec<u8>, Vec<u8>)]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    for (name, value) in xattrs {
        let Ok(c_name) = CString::new(name.as_slice()) else {
            continue;
        };
        // SAFETY: both buffers are valid for their advertised lengths.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast::<libc::c_void>(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            eprintln!(
                "warning: could not preserve extended attribute '{}' on '{}': {}",
                String::from_utf8_lossy(name),
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_xattrs(_path: &Path, _xattrs: &[(Vec<u8>, Vec<u8>)]) {}

/// Creates or replaces a file with owner-only (0600) permissions and fsyncs it.
pub(super) fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), anyhow::Error> {
    use std::io::Write;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // `mode` only applies on creation: repair the permissions of a
    // pre-existing world-readable file we are overwriting.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Writes `contents` to a unique 0600 sibling, fsyncs it, optionally applies a
/// captured owner/mode/xattrs, atomically renames it over `path`, and fsyncs
/// the parent directory (best effort, matching the other atomic writers).
pub(crate) fn write_file_atomic_preserving(
    path: &Path,
    contents: &[u8],
    identity: Option<&FileIdentity>,
    mode_override: Option<u32>,
) -> Result<(), anyhow::Error> {
    let file_name = path.file_name().map_or_else(
        || "config.toml".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let tmp_path = path.with_file_name(format!(
        "{file_name}.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    write_private_file(&tmp_path, contents)?;
    if let Some(identity) = identity
        && let Err(e) = apply_file_identity(&tmp_path, identity, mode_override)
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        if let Err(cleanup) = std::fs::remove_file(&tmp_path)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "warning: failed to remove temporary file '{}': {cleanup}",
                tmp_path.display()
            );
        }
        return Err(anyhow::anyhow!(
            "Failed to replace '{}': {e}",
            path.display()
        ));
    }
    fsync_parent_dir(path);
    Ok(())
}

/// fsyncs the parent directory so a rename is durable.
pub(super) fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
}
