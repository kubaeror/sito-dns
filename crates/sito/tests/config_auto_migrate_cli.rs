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
