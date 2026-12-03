//! End-to-end tests for the container entrypoint database migration (E1).
//!
//! The distroless image has no shell, so its `ENTRYPOINT` runs the same binary
//! with the hidden `--container-entrypoint` flag. These tests drive the real
//! binary against temporary data directories: a current database starts
//! normally, an old one is migrated with the B2 backup, `SITO_NO_MIGRATE=1`
//! leaves B3 fail-closed, and a failed migration exits before the server starts.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sito_stats::StatsDb;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

fn fixture(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "sito_container_entrypoint_{label}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "config_version = 2\n\
             [server]\n\
             data_dir = \"{}\"\n\
             [dns]\n\
             bind = [\"127.0.0.1\"]\n\
             port = {port}\n\
             dot_port = 0\n\
             doh_port = 0\n\
             doq_port = 0\n\
             doh3_port = 0\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [filtering]\n\
             enabled = false\n\
             [web]\n\
             enabled = false\n",
            dir.display()
        ),
    )
    .unwrap();
    (dir, config_path)
}

/// Returns a currently free loopback port. The listener is dropped immediately,
/// which is enough to avoid collisions between the sequential tests here.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn sito() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sito"))
}

fn entrypoint(config_path: &Path) -> Command {
    let mut command = sito();
    command
        .args(["--config"])
        .arg(config_path)
        .arg("--container-entrypoint");
    command
}

/// Same fixture as [`fixture`], but with a 1.9-style `config_version = 1`
/// document so the entrypoint must migrate it before the database path.
fn v1_fixture(label: &str) -> (PathBuf, PathBuf) {
    let (dir, config_path) = fixture(label);
    let document = std::fs::read_to_string(&config_path).unwrap();
    let document = document.replacen("config_version = 2", "config_version = 1", 1);
    assert!(
        document.starts_with("config_version = 1"),
        "the v1 fixture must declare config v1"
    );
    std::fs::write(&config_path, document).unwrap();
    (dir, config_path)
}

fn config_backup_path(config_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.v1.bak", config_path.display()))
}

fn output_of(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

async fn raw_sql(db_path: &Path, sql: &'static str) {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::query(sql).execute(&pool).await.unwrap();
    pool.close().await;
}

async fn stored_marker(db_path: &Path) -> Option<String> {
    read_marker(db_path).await.unwrap()
}

/// Reads the schema marker, tolerating a database that the server is still
/// creating (the table or file may not exist yet).
async fn read_marker(db_path: &Path) -> Result<Option<String>, sqlx::Error> {
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'schema_version'")
            .fetch_optional(&pool)
            .await?;
    pool.close().await;
    Ok(value)
}

async fn current_db(db_path: &Path) {
    let db = StatsDb::open(db_path).await.unwrap();
    db.pool().close().await;
}

async fn legacy_db(db_path: &Path) {
    current_db(db_path).await;
    raw_sql(
        db_path,
        "DELETE FROM stats_meta WHERE key = 'schema_version'",
    )
    .await;
}

fn backup_path(db_path: &Path, found: i64) -> PathBuf {
    let mut name = db_path.as_os_str().to_os_string();
    name.push(format!(".v{found}.bak"));
    PathBuf::from(name)
}

fn assert_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be mode 0600", path.display());
    }
}

/// The backup must stay readable by the same owner as the live config; in the
/// image that is uid/gid 65532, and the test process runs under the invoking
/// user.
#[cfg(unix)]
fn assert_same_owner(expected: &Path, actual: &Path) {
    use std::os::unix::fs::MetadataExt;
    let expected_meta = std::fs::metadata(expected).unwrap();
    let actual_meta = std::fs::metadata(actual).unwrap();
    assert_eq!(
        (expected_meta.uid(), expected_meta.gid()),
        (actual_meta.uid(), actual_meta.gid()),
        "{} must keep the owner of {}",
        actual.display(),
        expected.display()
    );
}

#[cfg(not(unix))]
fn assert_same_owner(_expected: &Path, _actual: &Path) {}

/// Spawns the entrypoint and waits (with a bounded timeout) for a stdout line
/// containing `needle`. A process that exits or stalls fails the test.
fn wait_for_line(child: &mut Child, needle: &str) {
    let stdout = child
        .stdout
        .take()
        .expect("entrypoint stdout must be piped");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) => {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for '{needle}'; lines seen: {seen:?}"
        );
        match receiver.recv_timeout(remaining) {
            Ok(line) => {
                seen.push(line.clone());
                if line.contains(needle) {
                    return;
                }
            }
            Err(error) => panic!(
                "entrypoint stopped before printing '{needle}' ({error}); lines seen: {seen:?}"
            ),
        }
    }
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn test_container_entrypoint_current_database_starts_without_backup() {
    let (dir, config_path) = fixture("current");
    let db_path = dir.join("stats.db");
    current_db(&db_path).await;

    let mut child = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut child, "already at schema version 2");
    stop(child);

    assert!(
        !backup_path(&db_path, 1).exists(),
        "a current database must not create a migration backup"
    );
    assert_eq!(stored_marker(&db_path).await.as_deref(), Some("2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_migrates_old_database_with_0600_backup() {
    let (dir, config_path) = fixture("legacy");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;

    let mut child = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut child, "Migrated stats database");
    stop(child);

    let backup = backup_path(&db_path, 1);
    assert!(backup.is_file(), "the migration must write stats.db.v1.bak");
    assert_mode_0600(&backup);
    assert_eq!(stored_marker(&db_path).await.as_deref(), Some("2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_fresh_volume_creates_database_without_backup() {
    let (dir, config_path) = fixture("fresh");
    let db_path = dir.join("stats.db");
    assert!(!db_path.exists());
    // A fresh container with a mounted config still needs an admin account;
    // create one so the server reaches normal startup instead of refusing the
    // missing users file after the database is created.
    let reset = sito()
        .args(["--config"])
        .arg(&config_path)
        .args(["reset-admin", "--password", "entrypoint-test-password"])
        .output()
        .unwrap();
    assert!(
        reset.status.success(),
        "reset-admin failed: {}{}",
        String::from_utf8_lossy(&reset.stdout),
        String::from_utf8_lossy(&reset.stderr)
    );

    let mut child = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut child, "Starting sito DNS server");

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut marker = None;
    while Instant::now() < deadline {
        if let Ok(Some(value)) = read_marker(&db_path).await {
            marker = Some(value);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    stop(child);

    assert!(
        db_path.is_file(),
        "the server must create stats.db on first start"
    );
    assert!(
        !backup_path(&db_path, 1).exists(),
        "a fresh database must not create a migration backup"
    );
    assert_eq!(marker.as_deref(), Some("2"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_no_migrate_leaves_fail_closed_b3_message() {
    let (dir, config_path) = fixture("no_migrate");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    let before = std::fs::read(&db_path).unwrap();

    let output = entrypoint(&config_path)
        .env("SITO_NO_MIGRATE", "1")
        .output()
        .unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "SITO_NO_MIGRATE=1 on an old database must fail closed: {text}"
    );
    assert!(
        text.contains("SITO_NO_MIGRATE"),
        "the entrypoint must say it skipped the migration: {text}"
    );
    assert!(
        text.contains("SITO_DB_AUTO_MIGRATE=1") && text.contains("sito db migrate"),
        "the server must print the B3 upgrade guidance: {text}"
    );
    assert!(
        !backup_path(&db_path, 1).exists(),
        "SITO_NO_MIGRATE=1 must not create a backup"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        before,
        "SITO_NO_MIGRATE=1 must not modify the database"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_no_migrate_rejects_conflicting_auto_migrate() {
    let (dir, config_path) = fixture("no_migrate_conflict");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    let before = std::fs::read(&db_path).unwrap();

    let output = entrypoint(&config_path)
        .env("SITO_NO_MIGRATE", "1")
        .env("SITO_DB_AUTO_MIGRATE", "1")
        .output()
        .unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "the conflicting no-migrate/auto-migrate pair must fail closed: {text}"
    );
    assert!(
        text.contains("Conflicting migration policy")
            && text.contains("SITO_NO_MIGRATE")
            && text.contains("SITO_DB_AUTO_MIGRATE"),
        "the conflict error must name both switches: {text}"
    );
    assert!(
        !backup_path(&db_path, 1).exists(),
        "the conflicting pair must not create a backup"
    );
    assert_eq!(
        std::fs::read(&db_path).unwrap(),
        before,
        "the conflicting pair must not modify the database"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_failed_migration_never_starts_server() {
    let (dir, config_path) = fixture("migration_failure");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    // Force a real post-backup migration failure: the pre-flight and schema
    // upgrade succeed, then the rollup PII backfill cannot run without the
    // dropped table.
    raw_sql(
        &db_path,
        "DELETE FROM stats_meta WHERE key = 'rollup_pii_v2'",
    )
    .await;
    raw_sql(&db_path, "DROP TABLE stats_hourly").await;

    let output = entrypoint(&config_path).output().unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "a failed migration must make the container exit: {text}"
    );
    assert!(
        text.contains("Database migration failed before starting the server"),
        "the entrypoint error must explain why the container did not start: {text}"
    );
    assert!(
        text.contains("Failed to migrate stats database"),
        "the B2 migration error must be preserved: {text}"
    );
    assert!(
        !text.contains("Starting sito DNS server"),
        "the server must not start after a failed migration: {text}"
    );
    let backup = backup_path(&db_path, 1);
    assert!(
        backup.is_file(),
        "the pre-migration backup must remain after a failure"
    );
    assert_mode_0600(&backup);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_migrates_v1_config_before_database() {
    let (dir, config_path) = v1_fixture("config_v1");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    let original = std::fs::read_to_string(&config_path).unwrap();

    // When this test runs as root, hand the config to the image's service uid
    // to prove the entrypoint preserves a different owner instead of rewriting
    // it as root (the production bug). Non-root runs just compare the backup
    // with the live config owner.
    #[cfg(unix)]
    let expected_owner = if unsafe { libc::geteuid() } == 0 {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let path = CString::new(config_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::chown(path.as_ptr(), 65_532, 65_532) },
            0,
            "could not hand the test config to uid 65532: {}",
            std::io::Error::last_os_error()
        );
        Some((65_532u32, 65_532u32))
    } else {
        None
    };
    #[cfg(unix)]
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };

    let mut child = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut child, "Migrated stats database");
    stop(child);

    let migrated = std::fs::read_to_string(&config_path).unwrap();
    assert!(
        migrated.starts_with("config_version = 2"),
        "the entrypoint must migrate the config before the database: {migrated}"
    );
    let config_backup = config_backup_path(&config_path);
    assert!(
        config_backup.is_file(),
        "the config migration must write config.toml.v1.bak"
    );
    assert_mode_0600(&config_backup);
    assert_same_owner(&config_path, &config_backup);
    #[cfg(unix)]
    if let Some((uid, gid)) = expected_owner {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(&config_path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (uid, gid), "config owner changed");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            original_mode,
            "config mode changed"
        );
        let backup = std::fs::metadata(&config_backup).unwrap();
        assert_eq!(
            (backup.uid(), backup.gid()),
            (uid, gid),
            "backup owner changed"
        );
    }
    assert_eq!(std::fs::read_to_string(&config_backup).unwrap(), original);
    // The database migration still runs after the config migration.
    assert!(backup_path(&db_path, 1).is_file());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_no_config_migrate_fails_closed_on_v1() {
    let (dir, config_path) = v1_fixture("config_v1_no_migrate");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    let original = std::fs::read_to_string(&config_path).unwrap();
    let before_db = std::fs::read(&db_path).unwrap();

    let output = entrypoint(&config_path)
        .env("SITO_NO_CONFIG_MIGRATE", "1")
        .output()
        .unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "SITO_NO_CONFIG_MIGRATE=1 on a v1 config must fail closed: {text}"
    );
    assert!(
        text.contains("SITO_NO_CONFIG_MIGRATE")
            && text.contains("sito config migrate --from v1 --to v2 --backup"),
        "the entrypoint must name the opt-out and the manual command: {text}"
    );
    assert!(
        !text.contains("Starting sito DNS server"),
        "the server must not start with an un-migrated config: {text}"
    );
    assert_eq!(
        std::fs::read_to_string(&config_path).unwrap(),
        original,
        "the opt-out must not modify the v1 config"
    );
    assert!(!config_backup_path(&config_path).exists());
    assert!(!backup_path(&db_path, 1).exists());
    assert_eq!(std::fs::read(&db_path).unwrap(), before_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_rejects_invalid_no_config_migrate_value() {
    let (dir, config_path) = v1_fixture("config_v1_invalid_opt_out");

    let output = entrypoint(&config_path)
        .env("SITO_NO_CONFIG_MIGRATE", "yes")
        .output()
        .unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "an invalid opt-out must fail: {text}"
    );
    assert!(
        text.contains("Invalid SITO_NO_CONFIG_MIGRATE value 'yes'"),
        "the error must name the variable and value: {text}"
    );

    // The value is validated even before a config exists (first boot).
    let missing = dir.join("missing.toml");
    let output = entrypoint(&missing)
        .env("SITO_NO_CONFIG_MIGRATE", "on")
        .output()
        .unwrap();
    let text = output_of(&output);
    assert!(
        !output.status.success(),
        "an invalid opt-out without a config must still fail: {text}"
    );
    assert!(
        text.contains("Invalid SITO_NO_CONFIG_MIGRATE value 'on'"),
        "the first-boot error must name the variable and value: {text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_database_opt_out_does_not_skip_config_migration() {
    let (dir, config_path) = v1_fixture("config_v1_db_opt_out");
    let db_path = dir.join("stats.db");
    // A current database makes SITO_NO_MIGRATE a no-op for the DB path while
    // the v1 config still has to be migrated before the server parses it.
    current_db(&db_path).await;

    let mut child = entrypoint(&config_path)
        .env("SITO_NO_MIGRATE", "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The database skip notice goes to stderr; wait for the server start
    // instead, which proves the entrypoint fell through without a DB migration.
    wait_for_line(&mut child, "Starting sito DNS server");
    stop(child);

    assert!(
        std::fs::read_to_string(&config_path)
            .unwrap()
            .starts_with("config_version = 2"),
        "SITO_NO_MIGRATE is database-only; the v1 config must still migrate"
    );
    assert!(config_backup_path(&config_path).is_file());
    assert!(
        !backup_path(&db_path, 1).exists(),
        "SITO_NO_MIGRATE must not create a database backup"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_config_migration_is_idempotent() {
    let (dir, config_path) = v1_fixture("config_v1_restart");
    let db_path = dir.join("stats.db");
    current_db(&db_path).await;

    let mut first = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut first, "already at schema version 2");
    stop(first);
    let first_backup = std::fs::read(config_backup_path(&config_path)).unwrap();

    let mut second = entrypoint(&config_path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_line(&mut second, "already at schema version 2");
    stop(second);

    assert_eq!(
        std::fs::read(config_backup_path(&config_path)).unwrap(),
        first_backup,
        "a restart must not rewrite the v1 backup"
    );
    assert!(
        !PathBuf::from(format!("{}.v1.bak.1", config_path.display())).exists(),
        "a restart must not create a second config backup"
    );
    assert!(
        std::fs::read_to_string(&config_path)
            .unwrap()
            .starts_with("config_version = 2")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_unknown_v1_key_fails_without_touching_config_or_db() {
    let (dir, config_path) = v1_fixture("config_v1_unknown");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    let mut source = std::fs::read_to_string(&config_path).unwrap();
    source.push_str("[clients]\nbogus = 1\n");
    std::fs::write(&config_path, &source).unwrap();
    let before_db = std::fs::read(&db_path).unwrap();

    let output = entrypoint(&config_path).output().unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "an unknown v1 key must fail the entrypoint: {text}"
    );
    assert!(
        text.contains("Configuration migration failed before the database migration")
            && text.contains("bogus"),
        "the entrypoint must preserve the unknown-key error: {text}"
    );
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), source);
    assert!(!config_backup_path(&config_path).exists());
    assert!(!backup_path(&db_path, 1).exists());
    assert_eq!(std::fs::read(&db_path).unwrap(), before_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_container_entrypoint_keeps_config_backup_when_database_fails() {
    let (dir, config_path) = v1_fixture("config_v1_db_failure");
    let db_path = dir.join("stats.db");
    legacy_db(&db_path).await;
    raw_sql(
        &db_path,
        "DELETE FROM stats_meta WHERE key = 'rollup_pii_v2'",
    )
    .await;
    raw_sql(&db_path, "DROP TABLE stats_hourly").await;

    let output = entrypoint(&config_path).output().unwrap();
    let text = output_of(&output);

    assert!(
        !output.status.success(),
        "a database failure after config migration must exit non-zero: {text}"
    );
    assert!(
        text.contains("Database migration failed before starting the server"),
        "the database failure must be reported: {text}"
    );
    assert!(
        std::fs::read_to_string(&config_path)
            .unwrap()
            .starts_with("config_version = 2"),
        "the successful config migration must remain in place"
    );
    let config_backup = config_backup_path(&config_path);
    assert!(
        config_backup.is_file(),
        "the entrypoint must leave the config v1 backup for recovery"
    );
    assert_mode_0600(&config_backup);
    assert_same_owner(&config_path, &config_backup);
    let _ = std::fs::remove_dir_all(&dir);
}
