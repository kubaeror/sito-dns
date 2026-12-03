//! CLI coverage for the hidden `config auto-migrate` path the installer uses.
//!
//! The container entrypoint calls the library helper directly; the installer
//! execs this hidden command so both paths share one migration implementation.

use std::path::{Path, PathBuf};

use std::process::{Command, Output};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "sito_config_auto_migrate_cli_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sito() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sito"))
}

fn auto_migrate(config: &Path) -> Output {
    sito()
        .args(["config", "auto-migrate", "--config"])
        .arg(config)
        .output()
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn backup_path(config: &Path) -> PathBuf {
    PathBuf::from(format!("{}.v1.bak", config.display()))
}

fn v1_document() -> &'static str {
    "config_version = 1\n[server]\nrole = \"master\"\ndata_dir = \"/var/lib/sito\"\n\
     [upstream]\nservers = [\"1.1.1.1\"]\n"
}

#[test]
fn cli_config_auto_migrate_v1_writes_v2_and_0600_backup() {
    let dir = temp_dir("v1");
    let config = dir.join("config.toml");
    std::fs::write(&config, v1_document()).unwrap();

    let output = auto_migrate(&config);
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        std::fs::read_to_string(&config)
            .unwrap()
            .starts_with("config_version = 2")
    );
    let backup = backup_path(&config);
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), v1_document());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // A second invocation is an idempotent no-op and never overwrites the v1
    // backup or creates a suffix.
    let output = auto_migrate(&config);
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("already config v2"));
    assert!(!PathBuf::from(format!("{}.v1.bak.1", config.display())).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_auto_migrate_v2_is_a_noop() {
    let dir = temp_dir("v2");
    let config = dir.join("config.toml");
    let document = "config_version = 2\n[server]\ndata_dir = \"/var/lib/sito\"\n\
                    [upstream]\nservers = [\"1.1.1.1\"]\n";
    std::fs::write(&config, document).unwrap();

    let output = auto_migrate(&config);
    assert!(output.status.success(), "{}", text(&output));
    assert!(!backup_path(&config).exists());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), document);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_config_auto_migrate_unknown_key_fails_without_touching_the_file() {
    let dir = temp_dir("unknown");
    let config = dir.join("config.toml");
    let source = format!("{}[clients]\nbogus = 1\n", v1_document());
    std::fs::write(&config, &source).unwrap();

    let output = auto_migrate(&config);
    let text = text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("bogus"), "{text}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), source);
    assert!(!backup_path(&config).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Root-only regression for a setgid temp directory / default ACL: the temp
/// file can inherit a group different from both the config and the writer's
/// egid. The identity application must compare the temp metadata.
#[cfg(target_os = "linux")]
#[test]
fn cli_config_auto_migrate_handles_setgid_temp_group_when_run_as_root() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if unsafe { libc::geteuid() } != 0 {
        eprintln!("SKIP: setgid ownership regression needs root");
        return;
    }

    let dir = temp_dir("setgid_owner");
    let c_dir = CString::new(dir.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(c_dir.as_ptr(), 0, 65_532) }, 0);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2775)).unwrap();

    let config = dir.join("config.toml");
    std::fs::write(&config, v1_document()).unwrap();
    let c_config = CString::new(config.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chown(c_config.as_ptr(), 0, 0) },
        0,
        "could not set the config owner: {}",
        std::io::Error::last_os_error()
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).unwrap();

    let output = auto_migrate(&config);
    assert!(output.status.success(), "{}", text(&output));

    let meta = std::fs::metadata(&config).unwrap();
    assert_eq!(
        (meta.uid(), meta.gid()),
        (0, 0),
        "the setgid temp group was not corrected to the config's group"
    );
    assert_eq!(meta.permissions().mode() & 0o777, 0o640);
    let backup = std::fs::metadata(backup_path(&config)).unwrap();
    assert_eq!((backup.uid(), backup.gid()), (0, 0));
    assert_eq!(backup.permissions().mode() & 0o777, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Root-only regression for the installer/container ownership bug: a config
/// owned by the unprivileged service uid must stay readable by that uid after
/// migration, and the 0600 backup must keep the same owner.
#[cfg(target_os = "linux")]
#[test]
fn cli_config_auto_migrate_preserves_a_nonroot_owner_when_run_as_root() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let service_uid = 65_532u32;
    let service_gid = 65_532u32;
    if unsafe { libc::geteuid() } != 0 {
        eprintln!(
            "SKIP: ownership-preservation regression needs root. Run:\n  sudo -E {} \
             cli_config_auto_migrate_preserves_a_nonroot_owner_when_run_as_root -- --nocapture \
             --test-threads=1",
            std::env::current_exe().unwrap().display()
        );
        return;
    }

    let dir = temp_dir("root_owner");
    let config = dir.join("config.toml");
    std::fs::write(&config, v1_document()).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640)).unwrap();

    let c_path = CString::new(config.as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chown(c_path.as_ptr(), service_uid, service_gid) },
        0,
        "could not hand the config to uid {service_uid}: {}",
        std::io::Error::last_os_error()
    );

    // A user xattr is a representative SELinux/custom-label stand-in. Some
    // filesystems do not support them; the owner/mode assertions still run.
    let xattr_name = CString::new("user.sito_t4_owner").unwrap();
    let xattr_value = b"keep-me";
    let xattr_supported = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            xattr_name.as_ptr(),
            xattr_value.as_ptr().cast(),
            xattr_value.len(),
            0,
        )
    } == 0;

    let output = auto_migrate(&config);
    assert!(output.status.success(), "{}", text(&output));

    let migrated = std::fs::metadata(&config).unwrap();
    assert_eq!(
        migrated.uid(),
        service_uid,
        "migration changed the config owner"
    );
    assert_eq!(
        migrated.gid(),
        service_gid,
        "migration changed the config group"
    );
    assert_eq!(
        migrated.permissions().mode() & 0o777,
        0o640,
        "migration changed the config mode"
    );

    let backup = backup_path(&config);
    let backup_meta = std::fs::metadata(&backup).unwrap();
    assert_eq!(backup_meta.uid(), service_uid, "backup owner changed");
    assert_eq!(backup_meta.gid(), service_gid, "backup group changed");
    assert_eq!(backup_meta.permissions().mode() & 0o777, 0o600);

    if xattr_supported {
        let mut buf = [0u8; 32];
        let read = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                xattr_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        assert_eq!(read, isize::try_from(xattr_value.len()).unwrap());
        assert_eq!(&buf[..xattr_value.len()], xattr_value);
    }

    // Prove the unprivileged service uid can read both files. `setpriv` is
    // part of util-linux on the distro/CI images; if it is absent, the owner
    // assertions above still cover the reported bug.
    for path in [&config, &backup] {
        match std::process::Command::new("setpriv")
            .args(["--reuid=65532", "--regid=65532", "--clear-groups", "cat"])
            .arg(path)
            .output()
        {
            Ok(output) => assert!(
                output.status.success(),
                "uid {service_uid} cannot read {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("notice: setpriv not available; skipped the non-root read check");
                break;
            }
            Err(error) => panic!("failed to launch setpriv: {error}"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
