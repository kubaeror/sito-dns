#!/usr/bin/env bash
# Behavioral installer E2E. Runs unprivileged and never touches the real
# /usr/local, /etc/sito, /var/lib/sito or systemctl:
#   * fresh install
#   * live upgrade while the previously installed binary is executing (the old
#     `cp -f` implementation fails with ETXTBSY)
#   * failed-health rollback restores the previous binary and config backup
#   * uninstall keeps config/data
#   * signature policy: required by default, explicit opt-out, missing assets
set -euo pipefail

INSTALLER="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/contrib/install.sh"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REAL_SITO="${ROOT_DIR}/target/debug/sito"
TMP="$(mktemp -d)"
HOLD_PID=""
DNS_STUB_PID=""
trap 'if [ -n "${HOLD_PID}" ]; then kill "${HOLD_PID}" 2>/dev/null || true; fi; if [ -n "${DNS_STUB_PID}" ]; then kill "${DNS_STUB_PID}" 2>/dev/null || true; fi; rm -rf "${TMP}"' EXIT

SANDBOX="${TMP}/sandbox"
INSTALLER_OUT="${TMP}/installer.out"

fail() {
    echo "FAIL: $*" >&2
    if [ -f "${INSTALLER_OUT}" ]; then
        sed 's/^/    /' "${INSTALLER_OUT}" >&2
    fi
    exit 1
}

assert_eq() {
    local expected="$1" actual="$2" message="$3"
    if [ "${actual}" != "${expected}" ]; then
        fail "${message}: expected '${expected}', got '${actual}'"
    fi
}

assert_file_exists() {
    [ -e "$1" ] || fail "expected $1 to exist"
}

assert_file_missing() {
    [ ! -e "$1" ] || fail "expected $1 to be absent"
}

# Minimal UDP+TCP DNS responder for installer health checks on a real port.
# The installer's health probe checks the response ID and NoError, so echo the
# query with QR/RA set and no answers.
start_dns_stub() {
    local port="$1"
    python3 - "${port}" <<'PY' &
import socket
import sys
import threading

port = int(sys.argv[1])


def udp_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    while True:
        data, addr = sock.recvfrom(4096)
        if len(data) >= 12:
            sock.sendto(data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:], addr)


def tcp_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen()
    while True:
        conn, _ = sock.accept()
        data = conn.recv(4096)
        if len(data) >= 6:
            conn.sendall(data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:])
        conn.close()


threading.Thread(target=tcp_loop, daemon=True).start()
udp_loop()
PY
    DNS_STUB_PID=$!
    sleep 0.3
}

stop_dns_stub() {
    if [ -n "${DNS_STUB_PID}" ]; then
        kill "${DNS_STUB_PID}" 2>/dev/null || true
        wait "${DNS_STUB_PID}" 2>/dev/null || true
        DNS_STUB_PID=""
    fi
}

# The held-process upgrade test needs a real ELF executable: bash closes a
# script's file descriptor before the final `exec`, so `cp -f` over a running
# shell script does not reproduce ETXTBSY. Compile a tiny binary that answers
# `--version`, logs invocations, simulates `db migrate`, and otherwise sleeps.
write_fake_binary() {
    local path="$1" version="$2"
    local source="${path}.c"
    command -v cc >/dev/null 2>&1 || fail "a C compiler (cc) is required for the installer E2E"
    cat >"${source}" <<EOF
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

static void log_argv(int argc, char **argv) {
    const char *log = getenv("FAKE_SITO_LOG");
    if (log != NULL) {
        FILE *file = fopen(log, "a");
        if (file != NULL) {
            fprintf(file, "sito");
            for (int i = 1; i < argc; i++) {
                fprintf(file, " %s", argv[i]);
            }
            fprintf(file, "\n");
            fclose(file);
        }
    }
    const char *events = getenv("FAKE_EVENT_LOG");
    if (events != NULL) {
        FILE *file = fopen(events, "a");
        if (file != NULL) {
            fprintf(file, "sito");
            for (int i = 1; i < argc; i++) {
                fprintf(file, " %s", argv[i]);
            }
            fprintf(file, "\n");
            fclose(file);
        }
    }
}

static int copy_file(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (in == NULL) {
        return 1;
    }
    FILE *out = fopen(dst, "wb");
    if (out == NULL) {
        fclose(in);
        return 1;
    }
    char buffer[4096];
    size_t read;
    while ((read = fread(buffer, 1, sizeof(buffer), in)) > 0) {
        if (fwrite(buffer, 1, read, out) != read) {
            fclose(in);
            fclose(out);
            return 1;
        }
    }
    fclose(in);
    fclose(out);
    return 0;
}

static const char *arg_value(int argc, char **argv, const char *name) {
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static int has_arg(int argc, char **argv, const char *name) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

/* Simulates the config auto-migrate command: writes a unique 0600 v1 backup and
   rewrites the top-level config_version to 2. FAKE_CONFIG_MIGRATE selects a
   failure mode so the installer rollback paths are exercised. */
static int migrate_config_file(const char *path) {
    const char *mode = getenv("FAKE_CONFIG_MIGRATE");
    if (mode != NULL && strcmp(mode, "noop") == 0) {
        return 0;
    }
    if (mode != NULL && strcmp(mode, "fail") == 0) {
        fprintf(stderr, "simulated config migration failure\n");
        return 1;
    }
    char backup[4096];
    snprintf(backup, sizeof(backup), "%s.v1.bak", path);
    for (int suffix = 1; access(backup, F_OK) == 0 && suffix < 1000; suffix++) {
        snprintf(backup, sizeof(backup), "%s.v1.bak.%d", path, suffix);
    }
    char cmd[16384];
    snprintf(cmd, sizeof(cmd), "cp -p '%s' '%s' && chmod 600 '%s'", path, backup, backup);
    if (system(cmd) != 0) {
        fprintf(stderr, "simulated config backup failure\n");
        return 1;
    }
    snprintf(cmd, sizeof(cmd),
             "tmp=\$(mktemp '%s.XXXXXX') && awk '"
             "BEGIN{done=0} "
             "/^[[:space:]]*config_version[[:space:]]*=/ {if(!done){print \"config_version = 2\"; done=1} next} "
             "{print} "
             "END{if(!done) print \"config_version = 2\"}' '%s' > \"\$tmp\" && "
             "chmod 600 \"\$tmp\" && mv -f \"\$tmp\" '%s'",
             path, path, path);
    if (system(cmd) != 0) {
        fprintf(stderr, "simulated config rewrite failure\n");
        return 1;
    }
    if (mode != NULL && strcmp(mode, "partial") == 0) {
        fprintf(stderr, "simulated post-write config migration failure\n");
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    log_argv(argc, argv);
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        printf("sito ${version}\\n");
        return 0;
    }
    if (argc > 2 && strcmp(argv[1], "config") == 0
        && (strcmp(argv[2], "migrate") == 0 || strcmp(argv[2], "auto-migrate") == 0)) {
        const char *path = arg_value(argc, argv, "--config");
        if (path == NULL) {
            path = getenv("FAKE_CONFIG_FILE");
        }
        if (path == NULL) {
            return 1;
        }
        return migrate_config_file(path);
    }
    if (argc > 2 && strcmp(argv[1], "db") == 0 && strcmp(argv[2], "migrate") == 0) {
        if (has_arg(argc, argv, "--dry-run")) {
            const char *real = getenv("FAKE_REAL_SITO_DB_INSPECT");
            if (real != NULL && real[0] != '\0') {
                execv(real, argv);
                fprintf(stderr, "could not exec %s: %s\n", real, strerror(errno));
                return 127;
            }
        }
        if (getenv("FAKE_DB_MIGRATE_PARTIAL") != NULL
            && strcmp(getenv("FAKE_DB_MIGRATE_PARTIAL"), "1") == 0) {
            const char *db = getenv("FAKE_DB_PATH");
            const char *backup = getenv("FAKE_DB_BACKUP");
            if (db != NULL && backup != NULL && copy_file(db, backup) == 0) {
                FILE *file = fopen(db, "ab");
                if (file != NULL) {
                    fputs("\\nCORRUPTED BY FAILED MIGRATION\\n", file);
                    fclose(file);
                }
            }
            fprintf(stderr, "simulated partial database migration failure\\n");
            return 1;
        }
        const char *rc = getenv("FAKE_DB_MIGRATE_RC");
        if (rc != NULL && atoi(rc) != 0) {
            fprintf(stderr, "simulated database migration failure\\n");
            return atoi(rc);
        }
        return 0;
    }
    sleep(600);
    return 0;
}
EOF
    cc -O0 -o "${path}" "${source}" || fail "could not compile the fake sito binary"
    rm -f "${source}"
}

write_fake_systemctl() {
    cat >"${SANDBOX}/bin/systemctl" <<'SH'
#!/usr/bin/env bash
echo "$*" >>"${FAKE_SYSTEMCTL_LOG}"
if [ -n "${FAKE_EVENT_LOG:-}" ]; then
    echo "systemctl $*" >>"${FAKE_EVENT_LOG}"
fi
case "${1:-}" in
    is-active)
        [ "${FAKE_SYSTEMCTL_ACTIVE:-1}" = "1" ]
        ;;
    start)
        # Simulate the real service by executing the installed binary, so the
        # rollback test can hold the new inode open and reproduce ETXTBSY.
        if [ "${FAKE_SYSTEMCTL_START_EXEC:-0}" = "1" ]; then
            "${FAKE_INSTALL_BIN}" &
            echo "$!" >"${FAKE_START_PID_FILE}"
        fi
        # Simulate a startup migration writing to the live config. Rollback
        # must restore /etc/sito/config.toml from config.toml.bak.
        if [ "${FAKE_SYSTEMCTL_START_MUTATES_CONFIG:-0}" = "1" ] && [ -f "${FAKE_CONFIG_FILE}" ]; then
            printf '\n# mutated by simulated startup migration\n' >>"${FAKE_CONFIG_FILE}"
        fi
        ;;
    *) exit 0 ;;
esac
SH
    chmod +x "${SANDBOX}/bin/systemctl"
}

# Some cp implementations (and the reported audit environment) return ETXTBSY
# when `cp -f` tries to replace a running executable instead of unlinking it.
# GNU coreutils happens to unlink and succeed; the test injects the strict
# behaviour so a regression back to `cp -f` over ${INSTALL_BIN} fails.
write_fake_install() {
    cat >"${SANDBOX}/bin/install" <<'SH'
#!/usr/bin/env bash
if [ "${FAKE_INSTALL_FAIL:-0}" = "1" ]; then
    case "$*" in
        *target/release/sito*)
            echo "install: simulated failure" >&2
            exit 1
            ;;
    esac
fi
exec /usr/bin/install "$@"
SH
    chmod +x "${SANDBOX}/bin/install"
}

write_fake_cp() {
    cat >"${SANDBOX}/bin/cp" <<'SH'
#!/usr/bin/env bash
dest=""
for arg in "$@"; do
    case "${arg}" in
        -*) ;;
        *) dest="${arg}" ;;
    esac
done
if [ "${FAKE_CP_ETXTBSY:-0}" = "1" ] && [ "${dest}" = "${FAKE_CP_EXECUTABLE:-}" ]; then
    echo "cp: cannot create regular file '${dest}': Text file busy" >&2
    exit 1
fi
if [ -n "${FAKE_EVENT_LOG:-}" ] && [ -n "${dest}" ]; then
    echo "cp ${dest}" >>"${FAKE_EVENT_LOG}"
fi
exec /bin/cp "$@"
SH
    chmod +x "${SANDBOX}/bin/cp"
}

# Fake capability tools: setcap success/failure is controllable and getcap
# reports the expected capability so the installer's verification path runs.
write_fake_setcap() {
    cat >"${SANDBOX}/bin/setcap" <<'SH'
#!/usr/bin/env bash
echo "$*" >>"${FAKE_SETCAP_LOG}"
exit "${FAKE_SETCAP_RC:-0}"
SH
    cat >"${SANDBOX}/bin/getcap" <<'SH'
#!/usr/bin/env bash
echo "$*" >>"${FAKE_GETCAP_LOG}"
if [ "${FAKE_GETCAP_EMPTY:-0}" = "1" ]; then
    exit 0
fi
echo "${1:-} cap_net_bind_service=ep"
SH
    chmod +x "${SANDBOX}/bin/setcap" "${SANDBOX}/bin/getcap"
}

reset_sandbox() {
    rm -rf "${SANDBOX}"
    mkdir -p \
        "${SANDBOX}/bin" \
        "${SANDBOX}/install" \
        "${SANDBOX}/systemd" \
        "${SANDBOX}/etc/sito" \
        "${SANDBOX}/var/lib/sito" \
        "${SANDBOX}/work/target/release" \
        "${SANDBOX}/logs"
    : >"${SANDBOX}/logs/systemctl.log"
    : >"${SANDBOX}/logs/events.log"
    : >"${SANDBOX}/logs/sito.log"
    : >"${SANDBOX}/logs/setcap.log"
    : >"${SANDBOX}/logs/getcap.log"
    write_fake_systemctl
    write_fake_cp
    write_fake_install
    write_fake_setcap
}

run_installer() {
    (
        cd "${SANDBOX}/work"
        if [ "${SIGNATURE_POLICY+x}" = "x" ]; then
            export SITO_REQUIRE_SIGNATURE="${SIGNATURE_POLICY}"
        else
            unset SITO_REQUIRE_SIGNATURE
        fi
        PATH="${SANDBOX}/bin:/usr/bin:/bin" \
            SITO_VERSION="${SITO_VERSION_FOR_TEST:-1.9.3}" \
            SITO_INSTALL_LOCAL_BINARY="${SITO_INSTALL_LOCAL_BINARY_FOR_TEST:-1}" \
            SITO_ALLOW_NON_ROOT=1 \
            SITO_INSTALL_BIN="${SANDBOX}/install/sito" \
            SITO_SERVICE_PATH="${SANDBOX}/systemd/sito.service" \
            SITO_SYSTEMCTL="${SITO_SYSTEMCTL_FOR_TEST:-${SANDBOX}/bin/systemctl}" \
            SITO_CONFIG_DIR="${SANDBOX}/etc/sito" \
            SITO_DATA_DIR="${SANDBOX}/var/lib/sito" \
            SITO_NO_MIGRATE="${SITO_NO_MIGRATE_FOR_TEST:-0}" \
            SITO_NO_CONFIG_MIGRATE="${SITO_NO_CONFIG_MIGRATE_FOR_TEST:-0}" \
            SITO_INSTALL_COSIGN="${SITO_INSTALL_COSIGN_FOR_TEST:-0}" \
            SITO_INSTALL_COSIGN_BIN="${SANDBOX}/install/cosign" \
            FAKE_SITO_LOG="${SANDBOX}/logs/sito.log" \
            FAKE_CONFIG_MIGRATE="${FAKE_CONFIG_MIGRATE:-}" \
            FAKE_REAL_SITO_DB_INSPECT="${FAKE_REAL_SITO_DB_INSPECT:-}" \
            FAKE_DB_MIGRATE_RC="${FAKE_DB_MIGRATE_RC:-0}" \
            FAKE_DB_MIGRATE_PARTIAL="${FAKE_DB_MIGRATE_PARTIAL:-0}" \
            FAKE_DB_PATH="${SANDBOX}/var/lib/sito/stats.db" \
            FAKE_DB_BACKUP="${SANDBOX}/var/lib/sito/stats.db.v1.bak" \
            FAKE_EVENT_LOG="${SANDBOX}/logs/events.log" \
            FAKE_SETCAP_LOG="${SANDBOX}/logs/setcap.log" \
            FAKE_GETCAP_LOG="${SANDBOX}/logs/getcap.log" \
            FAKE_SETCAP_RC="${FAKE_SETCAP_RC:-0}" \
            FAKE_GETCAP_EMPTY="${FAKE_GETCAP_EMPTY:-0}" \
            FAKE_SYSTEMCTL_LOG="${SANDBOX}/logs/systemctl.log" \
            FAKE_SYSTEMCTL_ACTIVE="${FAKE_SYSTEMCTL_ACTIVE:-1}" \
            FAKE_SYSTEMCTL_START_EXEC="${FAKE_SYSTEMCTL_START_EXEC:-0}" \
            FAKE_SYSTEMCTL_START_MUTATES_CONFIG="${FAKE_SYSTEMCTL_START_MUTATES_CONFIG:-0}" \
            FAKE_INSTALL_BIN="${SANDBOX}/install/sito" \
            FAKE_START_PID_FILE="${SANDBOX}/logs/start.pid" \
            FAKE_CONFIG_FILE="${SANDBOX}/etc/sito/config.toml" \
            FAKE_CP_EXECUTABLE="${SANDBOX}/install/sito" \
            FAKE_CP_ETXTBSY="${FAKE_CP_ETXTBSY:-0}" \
            FAKE_INSTALL_FAIL="${FAKE_INSTALL_FAIL:-0}" \
            bash "${INSTALLER}" "$@"
    )
}

installed_version() {
    "${SANDBOX}/install/sito" --version
}

write_test_config() {
    local version="$1" file="${2:-${SANDBOX}/etc/sito/config.toml}"
    printf 'config_version = %s\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
        "${version}" "${SANDBOX}/var/lib/sito" >"${file}"
}

# ---------------------------------------------------------------------------
# Fresh install + live upgrade
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "fresh install failed"

assert_file_exists "${SANDBOX}/install/sito"
assert_file_exists "${SANDBOX}/systemd/sito.service"
assert_eq "sito 1.9.3" "$(installed_version)" "fresh install binary version"
grep -q 'enable sito' "${SANDBOX}/logs/systemctl.log" || fail "fresh install did not enable the service"
grep -q 'start sito' "${SANDBOX}/logs/systemctl.log" || fail "fresh install did not start the service"
assert_file_exists "${SANDBOX}/etc/sito/sito.env"
assert_eq "600" "$(stat -c '%a' "${SANDBOX}/etc/sito/sito.env")" "fresh install env file mode"
printf 'RUST_LOG=info\n' >"${SANDBOX}/etc/sito/sito.env"
grep -q 'cap_net_bind_service=+ep' "${SANDBOX}/logs/setcap.log" || fail "installer did not set cap_net_bind_service"
grep -q "${SANDBOX}/install/sito" "${SANDBOX}/logs/getcap.log" || fail "installer did not verify capabilities with getcap"

# Hold the installed inode open as an executing process. A `cp -f` replacement
# now fails with ETXTBSY; the atomic rename must succeed and leave the running
# process alive.
"${SANDBOX}/install/sito" &
HOLD_PID=$!
sleep 0.3
kill -0 "${HOLD_PID}" 2>/dev/null || fail "could not start the held binary"

printf '[dns]\nport = 0\n[web]\nenabled = false\n' >"${SANDBOX}/etc/sito/config.toml"
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.4"
: >"${SANDBOX}/logs/systemctl.log"
: >"${SANDBOX}/logs/events.log"
FAKE_CP_ETXTBSY=1 SITO_VERSION_FOR_TEST=1.9.4 run_installer >"${INSTALLER_OUT}" 2>&1 || \
    fail "live upgrade failed while the old binary was executing"
assert_eq "sito 1.9.4" "$(installed_version)" "upgraded binary version"
assert_eq "RUST_LOG=info" "$(cat "${SANDBOX}/etc/sito/sito.env")" "upgrade must preserve sito.env"
grep -q 'stop sito' "${SANDBOX}/logs/systemctl.log" || fail "upgrade did not stop the service before replacing the binary"
assert_file_exists "${SANDBOX}/etc/sito/config.toml.bak"
stop_line="$(grep -n 'systemctl stop sito' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
backup_line="$(grep -n 'cp .*config.toml.bak' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
[ -n "${stop_line}" ] || fail "upgrade did not log the service stop"
[ -n "${backup_line}" ] || fail "upgrade did not back up config.toml"
[ "${stop_line}" -lt "${backup_line}" ] || fail "config backup ran before the service was stopped"
kill -0 "${HOLD_PID}" 2>/dev/null || fail "upgrade killed the previously executing process"
kill "${HOLD_PID}" 2>/dev/null || true
HOLD_PID=""

# ---------------------------------------------------------------------------
# Failed-health rollback restores binary and config backup
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "rollback setup install failed"

printf '[dns]\nport = 0\n[web]\nenabled = false\n' >"${SANDBOX}/etc/sito/config.toml"
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.before"

write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.4"
if FAKE_SYSTEMCTL_ACTIVE=0 \
    FAKE_SYSTEMCTL_START_EXEC=1 \
    FAKE_SYSTEMCTL_START_MUTATES_CONFIG=1 \
    FAKE_CP_ETXTBSY=1 \
    SITO_VERSION_FOR_TEST=1.9.4 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a failed health check"
fi

# The fake `systemctl start` executed the new binary and appended a migration
# marker to the live config; the rollback must replace both despite ETXTBSY.
assert_file_exists "${SANDBOX}/logs/start.pid"
HOLD_PID="$(cat "${SANDBOX}/logs/start.pid")"
kill -0 "${HOLD_PID}" 2>/dev/null || fail "fake systemctl start did not hold the new binary open"
assert_eq "sito 1.9.3" "$(installed_version)" "rollback restored the previous binary"
assert_file_exists "${SANDBOX}/install/sito.bak"
assert_file_exists "${SANDBOX}/etc/sito/config.toml.bak"
cmp -s "${TMP}/config.before" "${SANDBOX}/etc/sito/config.toml" || fail "rollback did not restore the config backup"
if grep -q 'mutated by simulated startup migration' "${SANDBOX}/etc/sito/config.toml"; then
    fail "rollback left the startup-migration marker in the live config"
fi
if compgen -G "${SANDBOX}/etc/sito/.sito-config-restore.*" >/dev/null; then
    fail "rollback leaked an atomic config-restore temp file"
fi
kill "${HOLD_PID}" 2>/dev/null || true
HOLD_PID=""

# ---------------------------------------------------------------------------
# An unexpected install failure after stop restarts the existing service
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "trap setup install failed"
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.4"
: >"${SANDBOX}/logs/systemctl.log"
if FAKE_INSTALL_FAIL=1 SITO_VERSION_FOR_TEST=1.9.4 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated atomic-install failure"
fi
grep -q 'restart sito' "${SANDBOX}/logs/systemctl.log" || fail "failed install did not restart the existing service"
assert_eq "sito 1.9.3" "$(installed_version)" "failed install left the previous binary in place"

# ---------------------------------------------------------------------------
# Database migration: fresh installs skip it, upgrades run it before start
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
# A fresh install has no previous binary. Even a leftover stats.db must not be
# migrated: there is no service to stop and no upgrade to sequence.
mkdir -p "${SANDBOX}/var/lib/sito"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
printf 'config_version = 2\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "fresh install with a leftover database failed"
if grep -q '^sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "fresh install ran a database migration"
fi
assert_eq "sito 1.9.3" "$(installed_version)" "fresh install binary version"

# Upgrade with an existing stats.db: the new binary's `db migrate --config`
# must run after the old service stopped and before the new one starts.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "migration upgrade setup failed"
write_test_config 2
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "upgrade with database migration failed"
assert_eq "sito 2.0.0" "$(installed_version)" "migrated upgrade binary version"
grep -Fq -- "sito db migrate --config ${SANDBOX}/etc/sito/config.toml" "${SANDBOX}/logs/sito.log" ||
    fail "upgrade did not run the new binary's db migrate with the installed config"
stop_line="$(grep -n 'systemctl stop sito' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
migrate_line="$(grep -n 'sito db migrate' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
start_line="$(grep -n 'systemctl start sito' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
[ -n "${stop_line}" ] || fail "upgrade did not log the service stop"
[ -n "${migrate_line}" ] || fail "upgrade did not log the database migration"
[ -n "${start_line}" ] || fail "upgrade did not log the service start"
[ "${stop_line}" -lt "${migrate_line}" ] || fail "database migration ran before the old service stopped"
[ "${migrate_line}" -lt "${start_line}" ] || fail "database migration did not run before the new server started"

# A 1.9.x -> 1.9.x update must not invoke the 2.0 migration path even when the
# data directory already has a stats.db.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "1.9->1.9 setup failed"
write_test_config 1
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.4"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=1.9.4 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "1.9.x -> 1.9.x update failed"
assert_eq "sito 1.9.4" "$(installed_version)" "1.9.x update binary version"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log" "${SANDBOX}/logs/events.log"; then
    fail "1.9.x -> 1.9.x update ran the 2.0 database migration"
fi
grep -q 'Target version 1.9.4 is pre-2.0; skipping' "${INSTALLER_OUT}" ||
    fail "1.9.x update did not explain why the migration was skipped"

# --no-migrate must skip the migration entirely and must win over a preserved
# SITO_DB_AUTO_MIGRATE=1 in the unit environment. A v1 config backup is kept so
# the fail-closed rollback restores a matching pre-2.0 binary/config pair.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "--no-migrate setup failed"
write_test_config 2
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n'     "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak"
printf 'RUST_LOG=info\nSITO_DB_AUTO_MIGRATE=1\n' >"${SANDBOX}/etc/sito/sito.env"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer --no-migrate >"${INSTALLER_OUT}" 2>&1; then
    fail "installer reported success when --no-migrate left an old database for the fail-closed server"
fi
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log" "${SANDBOX}/logs/events.log"; then
    fail "--no-migrate still ran a database migration"
fi
grep -q 'SITO_NO_MIGRATE/--no-migrate is set' "${INSTALLER_OUT}" ||
    fail "--no-migrate did not explain that the migration was skipped"
grep -q 'fail closed' "${INSTALLER_OUT}" ||
    fail "--no-migrate did not warn that the new server fails closed"
assert_eq "1" "$(grep -c '^SITO_DB_AUTO_MIGRATE=' "${SANDBOX}/etc/sito/sito.env")"     "--no-migrate must leave exactly one SITO_DB_AUTO_MIGRATE assignment"
grep -q '^SITO_DB_AUTO_MIGRATE=0$' "${SANDBOX}/etc/sito/sito.env" ||
    fail "--no-migrate did not force SITO_DB_AUTO_MIGRATE=0 in sito.env"
grep -q '^RUST_LOG=info$' "${SANDBOX}/etc/sito/sito.env" ||
    fail "--no-migrate clobbered an unrelated sito.env entry"
assert_eq "sito 1.9.3" "$(installed_version)" "--no-migrate rollback restored the previous binary"
cmp -s "${SANDBOX}/etc/sito/config.toml.v1.bak" "${SANDBOX}/etc/sito/config.toml" ||
    fail "--no-migrate rollback did not restore the matching v1 config backup"

# The environment equivalent is validated like the other installer switches.
if SITO_NO_MIGRATE_FOR_TEST=maybe SITO_VERSION_FOR_TEST=1.9.3 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "invalid SITO_NO_MIGRATE was accepted"
fi
grep -q 'SITO_NO_MIGRATE must be 0 or 1' "${INSTALLER_OUT}" ||
    fail "invalid SITO_NO_MIGRATE did not report the accepted values"
run_installer --help >"${INSTALLER_OUT}" 2>&1 || fail "installer --help failed"
grep -q -- '--no-migrate' "${INSTALLER_OUT}" || fail "installer help does not document --no-migrate"
grep -q 'SITO_NO_MIGRATE=1' "${INSTALLER_OUT}" || fail "installer help does not document SITO_NO_MIGRATE"

# A failed migration with no identifiable new backup leaves the 2.0 binary
# installed and the service stopped; it must not restart the old service
# against a database whose state cannot be proven.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "migration-failure setup failed"
write_test_config 2
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_DB_MIGRATE_RC=1 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a failed database migration"
fi
grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log" || fail "failed migration was not attempted"
grep -q 'stats database migration failed' "${INSTALLER_OUT}" ||
    fail "migration failure did not produce a clear error"
grep -q 'no single new pre-migration backup' "${INSTALLER_OUT}" ||
    fail "missing-backup failure did not explain the safe stop"
grep -q 'service stays stopped' "${INSTALLER_OUT}" ||
    fail "missing-backup failure did not say the service stays stopped"
if grep -q 'systemctl start sito\|systemctl restart sito' "${SANDBOX}/logs/events.log"; then
    fail "installer started a service after a migration failure without a backup"
fi
assert_eq "sito 2.0.0" "$(installed_version)"     "missing-backup failure must leave the 2.0 binary installed for recovery"

# A partial migration failure that did write the B2 backup must restore that
# backup before the binary/config rollback restarts the old service.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "partial-migration setup failed"
write_test_config 2
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n'     "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak"
printf 'ORIGINAL DATABASE CONTENT\n' >"${SANDBOX}/var/lib/sito/stats.db"
cp "${SANDBOX}/var/lib/sito/stats.db" "${TMP}/db.before-partial"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_DB_MIGRATE_PARTIAL=1 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a partial database migration failure"
fi
grep -q 'Restored .*stats.db' "${INSTALLER_OUT}" ||
    fail "partial migration failure did not report the database restore"
cmp -s "${TMP}/db.before-partial" "${SANDBOX}/var/lib/sito/stats.db" ||
    fail "partial migration failure did not restore the pre-migration database"
grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log" ||
    fail "partial migration failure did not restart the previous service after the DB restore"
assert_eq "sito 1.9.3" "$(installed_version)" "partial migration failure restored the previous binary"
cmp -s "${SANDBOX}/etc/sito/config.toml.v1.bak" "${SANDBOX}/etc/sito/config.toml" ||
    fail "partial migration rollback did not restore the matching v1 config"

# A pre-2.0 rollback must never pair a 1.9.x binary with a v2 config. When the
# matching `<config>.v1.bak` is present it is restored and the old service works.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "pre-2.0 rollback setup failed"
write_test_config 2
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n'     "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a failed health check"
fi
grep -q 'Restoring matching v1 configuration' "${INSTALLER_OUT}" ||
    fail "pre-2.0 rollback did not report restoring the v1 config pair"
assert_eq "sito 1.9.3" "$(installed_version)" "pre-2.0 rollback restored the previous binary"
cmp -s "${SANDBOX}/etc/sito/config.toml.v1.bak" "${SANDBOX}/etc/sito/config.toml" ||
    fail "pre-2.0 rollback left a v2 config for a 1.9.x binary"
grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log" ||
    fail "pre-2.0 rollback did not restart the paired old service"

# Without that backup the rollback must keep the 2.0 binary and leave the
# service stopped instead of starting a 1.9.x binary against config v2.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "missing-v1-backup setup failed"
write_test_config 2
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a failed health check"
fi
grep -q 'refusing to restart the pre-2.0 binary' "${INSTALLER_OUT}" ||
    fail "missing-v1-backup rollback did not refuse the incompatible pair"
assert_eq "sito 2.0.0" "$(installed_version)"     "missing-v1-backup rollback must keep the 2.0 binary installed"
if grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log"; then
    fail "missing-v1-backup rollback restarted a pre-2.0 binary against config v2"
fi

# A v1 config is migrated automatically before the database migration and the
# service start. The installed 2.0 binary writes the 0600 backup and the
# installer only sequences it.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "auto-config migration setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.auto"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "upgrade with a v1 config failed"
assert_eq "sito 2.0.0" "$(installed_version)" "auto-config migration binary version"
grep -Fq -- "sito config auto-migrate --config ${SANDBOX}/etc/sito/config.toml" "${SANDBOX}/logs/sito.log" ||
    fail "upgrade did not run the installed binary's config auto-migrate"
grep -Fq -- "sito db migrate --config ${SANDBOX}/etc/sito/config.toml" "${SANDBOX}/logs/sito.log" ||
    fail "upgrade did not run db migrate after the config migration"
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "automatic config migration did not write config v2"
assert_eq "600" "$(stat -c '%a' "${SANDBOX}/etc/sito/config.toml.v1.bak")" "automatic config backup mode"
cmp -s "${TMP}/config.v1.auto" "${SANDBOX}/etc/sito/config.toml.v1.bak" ||
    fail "automatic config backup does not match the pre-upgrade document"
stop_line="$(grep -n 'systemctl stop sito' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
config_line="$(grep -n 'sito config auto-migrate' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
migrate_line="$(grep -n 'sito db migrate' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
start_line="$(grep -n 'systemctl start sito' "${SANDBOX}/logs/events.log" | head -n 1 | cut -d: -f1)"
[ -n "${stop_line}" ] && [ -n "${config_line}" ] && [ -n "${migrate_line}" ] && [ -n "${start_line}" ] ||
    fail "auto-config upgrade did not log stop/config/db/start"
[ "${stop_line}" -lt "${config_line}" ] || fail "config migration ran before the old service stopped"
[ "${config_line}" -lt "${migrate_line}" ] || fail "config migration did not run before db migrate"
[ "${migrate_line}" -lt "${start_line}" ] || fail "db migrate did not run before the new server started"

# A v1 config without a stats database also auto-migrates and starts; the
# database migration is skipped because there is no database to migrate.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "config-only upgrade setup failed"
write_test_config 1
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "config-only upgrade failed"
grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log" ||
    fail "config-only upgrade did not migrate the v1 config"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "config-only upgrade ran db migrate without a stats database"
fi
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "config-only upgrade did not write config v2"
grep -q 'systemctl start sito' "${SANDBOX}/logs/events.log" ||
    fail "config-only upgrade did not start the new service"

# A v2 config is a no-op: the installer must not invoke the auto-migration.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "v2 no-op setup failed"
write_test_config 2
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "v2 upgrade failed"
if grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log"; then
    fail "installer migrated an already-v2 config"
fi
if [ -f "${SANDBOX}/etc/sito/config.toml.v1.bak" ]; then
    fail "v2 no-op wrote a v1 backup"
fi
grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log" || fail "v2 upgrade did not run db migrate"
grep -q 'systemctl start sito' "${SANDBOX}/logs/events.log" || fail "v2 upgrade did not start the service"

# A fresh install with a preserved v1 config (for example after --uninstall)
# also migrates it; the config step is not upgrade-only.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
write_test_config 1
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "fresh install with a v1 config failed"
grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log" ||
    fail "fresh install did not migrate a preserved v1 config"
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "fresh install did not write config v2"
assert_eq "600" "$(stat -c '%a' "${SANDBOX}/etc/sito/config.toml.v1.bak")" "fresh config backup mode"
grep -q 'systemctl start sito' "${SANDBOX}/logs/events.log" ||
    fail "fresh install with a v1 config did not start the service"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "fresh install without stats.db ran db migrate"
fi

# A same-version reinstall with a preserved v1 config migrates too.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "reinstall setup failed"
write_test_config 1
: >"${SANDBOX}/logs/sito.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "reinstall with a v1 config failed"
grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log" ||
    fail "reinstall did not migrate a preserved v1 config"
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "reinstall did not write config v2"

# A fresh install (for example after --uninstall, which keeps data) must allow a
# preserved *current* schema-2 database. The real binary inspects it read-only;
# the fake installer binary delegates only the dry-run.
if [ -x "${REAL_SITO}" ] && command -v python3 >/dev/null 2>&1; then
    reset_sandbox
    write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
    write_test_config 2
    sed -i 's/^port = 0$/port = 25353/' "${SANDBOX}/etc/sito/config.toml"
    python3 - "${SANDBOX}/var/lib/sito/stats.db" <<'PY'
import sqlite3
import sys

con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE stats_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
con.execute("INSERT INTO stats_meta (key, value) VALUES ('schema_version', '2')")
con.commit()
con.close()
PY
    : >"${SANDBOX}/logs/sito.log"
    : >"${SANDBOX}/logs/events.log"
    start_dns_stub 25353
    FAKE_REAL_SITO_DB_INSPECT="${REAL_SITO}" SITO_VERSION_FOR_TEST=2.0.0 \
        run_installer >"${INSTALLER_OUT}" 2>&1 ||
        fail "fresh install blocked on an already-current schema-2 database"
    stop_dns_stub
    grep -q 'is already current; continuing without a migration' "${INSTALLER_OUT}" ||
        fail "fresh install did not report the current schema-2 database"
    if grep -q 'Migrating stats database' "${INSTALLER_OUT}"; then
        fail "fresh install migrated an already-current schema-2 database"
    fi
    grep -q 'systemctl start sito' "${SANDBOX}/logs/events.log" ||
        fail "fresh install with a current database did not start the service"
    assert_eq "sito 2.0.0" "$(installed_version)" "fresh current-DB install version"

    # A preserved legacy database is migrated explicitly on the fresh path.
    reset_sandbox
    write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
    write_test_config 1
    sed -i 's/^port = 0$/port = 25353/' "${SANDBOX}/etc/sito/config.toml"
    python3 - "${SANDBOX}/var/lib/sito/stats.db" <<'PY'
import sqlite3
import sys

con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE legacy_marker (id INTEGER)")
con.commit()
con.close()
PY
    : >"${SANDBOX}/logs/sito.log"
    : >"${SANDBOX}/logs/events.log"
    start_dns_stub 25353
    FAKE_REAL_SITO_DB_INSPECT="${REAL_SITO}" SITO_VERSION_FOR_TEST=2.0.0 \
        run_installer >"${INSTALLER_OUT}" 2>&1 ||
        fail "fresh install failed to migrate a preserved legacy database"
    stop_dns_stub
    grep -q 'Fresh install found a preserved stats database; migrating it explicitly' "${INSTALLER_OUT}" ||
        fail "fresh install did not announce the preserved legacy migration"
    grep -q 'Migrating stats database' "${INSTALLER_OUT}" ||
        fail "fresh install did not run the explicit database migration"
    sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
        fail "fresh install did not migrate the preserved config"
    grep -q 'systemctl start sito' "${SANDBOX}/logs/events.log" ||
        fail "fresh install with a migrated legacy database did not start the service"

    # A corrupt/uninspectable preserved database fails clearly, without a loop.
    reset_sandbox
    write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
    write_test_config 2
    sed -i 's/^port = 0$/port = 25353/' "${SANDBOX}/etc/sito/config.toml"
    printf 'not a sqlite database\n' >"${SANDBOX}/var/lib/sito/stats.db"
    : >"${SANDBOX}/logs/events.log"
    if FAKE_REAL_SITO_DB_INSPECT="${REAL_SITO}" SITO_VERSION_FOR_TEST=2.0.0 \
        run_installer >"${INSTALLER_OUT}" 2>&1; then
        fail "fresh install started with an uninspectable preserved database"
    fi
    grep -q 'could not inspect the preserved stats database' "${INSTALLER_OUT}" ||
        fail "uninspectable fresh database did not fail clearly"
    if grep -q 'systemctl start sito\|systemctl restart sito' "${SANDBOX}/logs/events.log"; then
        fail "fresh install started a service with an uninspectable database"
    fi
else
    echo "SKIP: real schema-2 fresh-DB checks require ${REAL_SITO} and python3" >&2
fi

# A same-version reinstall that migrates v1->v2 and then fails the database step
# must keep the migrated v2 config; restoring the v1 backup would pair the 2.0
# binary with a document it cannot read.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "reinstall-db-failure setup failed"
write_test_config 1
printf 'ORIGINAL DATABASE CONTENT\n' >"${SANDBOX}/var/lib/sito/stats.db"
cp "${SANDBOX}/var/lib/sito/stats.db" "${TMP}/db.before-reinstall"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_DB_MIGRATE_PARTIAL=1 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "reinstall succeeded despite a database failure after config migration"
fi
grep -q 'Keeping the migrated config v2' "${INSTALLER_OUT}" ||
    fail "reinstall rollback did not explain keeping config v2"
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "reinstall database rollback restored a v1 config for the 2.0 binary"
[ -f "${SANDBOX}/etc/sito/config.toml.v1.bak" ] ||
    fail "reinstall database rollback lost the v1 config backup"
cmp -s "${TMP}/db.before-reinstall" "${SANDBOX}/var/lib/sito/stats.db" ||
    fail "reinstall database rollback did not restore the database"
assert_eq "sito 2.0.0" "$(installed_version)" "reinstall database rollback restored the 2.0 binary"

# A same-version reinstall whose config migration fails must not restart a 2.0
# binary against the restored v1 config; it stays stopped with a manual path.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
SITO_VERSION_FOR_TEST=2.0.0 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "reinstall-config-failure setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.reinstall-failure"
: >"${SANDBOX}/logs/events.log"
if FAKE_CONFIG_MIGRATE=fail SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "reinstall succeeded despite a failed config migration"
fi
grep -q 'previous 2.0 binary cannot read it' "${INSTALLER_OUT}" ||
    fail "reinstall config failure did not explain the incompatible pair"
grep -q 'service stays stopped' "${INSTALLER_OUT}" ||
    fail "reinstall config failure did not leave the service stopped"
if grep -q 'systemctl start sito\|systemctl restart sito' "${SANDBOX}/logs/events.log"; then
    fail "reinstall config failure restarted a 2.0 binary against a v1 config"
fi
cmp -s "${TMP}/config.v1.reinstall-failure" "${SANDBOX}/etc/sito/config.toml" ||
    fail "reinstall config failure did not restore the v1 config"
assert_eq "sito 2.0.0" "$(installed_version)" "reinstall config failure restored the 2.0 binary"

# Without systemd the config still migrates, but the opt-out must fail closed
# instead of printing a success notice.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
write_test_config 1
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
: >"${SANDBOX}/logs/sito.log"
SITO_SYSTEMCTL_FOR_TEST=/nonexistent/systemctl SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1 || fail "no-systemd fresh install with a v1 config failed"
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "no-systemd install did not migrate a preserved v1 config"
grep -q 'systemd is not available' "${INSTALLER_OUT}" ||
    fail "no-systemd install did not warn that the service was not started"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "no-systemd install ran db migrate without service sequencing"
fi

reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.no-systemd-opt-out"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
if SITO_SYSTEMCTL_FOR_TEST=/nonexistent/systemctl SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer --no-config-migrate >"${INSTALLER_OUT}" 2>&1; then
    fail "no-systemd install accepted --no-config-migrate with a v1 config"
fi
grep -q 'SITO_NO_CONFIG_MIGRATE/--no-config-migrate is set' "${INSTALLER_OUT}" ||
    fail "no-systemd opt-out did not fail closed with the config message"
cmp -s "${TMP}/config.v1.no-systemd-opt-out" "${SANDBOX}/etc/sito/config.toml" ||
    fail "no-systemd opt-out changed the v1 config"

# --no-config-migrate fails closed on v1 and keeps the 2.0 binary installed so
# the exact recovery command printed by the installer is runnable immediately.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "no-config-migrate setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.no-auto"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if SITO_VERSION_FOR_TEST=2.0.0 run_installer --no-config-migrate >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded with --no-config-migrate on a v1 config"
fi
grep -q 'SITO_NO_CONFIG_MIGRATE/--no-config-migrate is set' "${INSTALLER_OUT}" ||
    fail "--no-config-migrate did not name the opt-out"
grep -Fq -- "${SANDBOX}/install/sito config migrate --from v1 --to v2 --backup --config ${SANDBOX}/etc/sito/config.toml" \
    "${INSTALLER_OUT}" || fail "--no-config-migrate did not print the runnable manual command"
if grep -q 'sito config auto-migrate\|sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "--no-config-migrate still attempted a migration"
fi
if grep -q 'systemctl start sito\|systemctl restart sito' "${SANDBOX}/logs/events.log"; then
    fail "--no-config-migrate started a service"
fi
assert_eq "sito 2.0.0" "$(installed_version)" "--no-config-migrate must keep the 2.0 binary installed"
cmp -s "${TMP}/config.v1.no-auto" "${SANDBOX}/etc/sito/config.toml" ||
    fail "--no-config-migrate changed the v1 config"
[ ! -e "${SANDBOX}/etc/sito/config.toml.v1.bak" ] ||
    fail "--no-config-migrate wrote a v1 backup"
if ! FAKE_SITO_LOG="${SANDBOX}/logs/sito.log" \
    "${SANDBOX}/install/sito" config migrate --from v1 --to v2 --backup \
    --config "${SANDBOX}/etc/sito/config.toml" >"${INSTALLER_OUT}" 2>&1; then
    fail "the --no-config-migrate recovery command is not runnable"
fi

# The environment equivalent is validated like the other installer switches.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "env no-config-migrate setup failed"
write_test_config 1
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
if SITO_NO_CONFIG_MIGRATE_FOR_TEST=1 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "SITO_NO_CONFIG_MIGRATE=1 did not fail closed on a v1 config"
fi
grep -q 'SITO_NO_CONFIG_MIGRATE/--no-config-migrate is set' "${INSTALLER_OUT}" ||
    fail "SITO_NO_CONFIG_MIGRATE=1 did not name the opt-out"
if SITO_NO_CONFIG_MIGRATE_FOR_TEST=maybe SITO_VERSION_FOR_TEST=1.9.3 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "invalid SITO_NO_CONFIG_MIGRATE was accepted"
fi
grep -q 'SITO_NO_CONFIG_MIGRATE must be 0 or 1' "${INSTALLER_OUT}" ||
    fail "invalid SITO_NO_CONFIG_MIGRATE did not report the accepted values"
run_installer --help >"${INSTALLER_OUT}" 2>&1 || fail "installer --help failed"
grep -q -- '--no-config-migrate' "${INSTALLER_OUT}" || fail "installer help does not document --no-config-migrate"
grep -q 'SITO_NO_CONFIG_MIGRATE=1' "${INSTALLER_OUT}" || fail "installer help does not document SITO_NO_CONFIG_MIGRATE"

# A failed automatic config migration restores the v1 config and the previous
# binary, and never runs the database migration or starts a service.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "config-failure rollback setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.failure"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_CONFIG_MIGRATE=fail SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a failed automatic config migration"
fi
grep -q 'configuration migration failed' "${INSTALLER_OUT}" ||
    fail "config migration failure did not produce a clear error"
cmp -s "${TMP}/config.v1.failure" "${SANDBOX}/etc/sito/config.toml" ||
    fail "config migration failure did not restore the original v1 config"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "installer ran db migrate after a failed config migration"
fi
assert_eq "sito 1.9.3" "$(installed_version)" "config migration failure restored the previous binary"
grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log" ||
    fail "config migration failure did not restart the previous service"

# A migration that wrote v2 but then failed must also restore the v1 bytes.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "partial config-failure setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.partial"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
if FAKE_CONFIG_MIGRATE=partial SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a post-write config migration failure"
fi
cmp -s "${TMP}/config.v1.partial" "${SANDBOX}/etc/sito/config.toml" ||
    fail "post-write config migration failure did not restore the v1 bytes"
assert_eq "sito 1.9.3" "$(installed_version)" "post-write config failure restored the previous binary"

# An existing v1 backup is never overwritten; the new backup gets a unique
# suffix and a pre-2.0 rollback restores that actual suffixed path, not the
# operator's earlier copy.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "existing-backup setup failed"
write_test_config 1
printf 'operator v1 backup\n' >"${SANDBOX}/etc/sito/config.toml.v1.bak"
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.existing-backup"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated failed health check with an existing v1 backup"
fi
assert_eq "operator v1 backup" "$(cat "${SANDBOX}/etc/sito/config.toml.v1.bak")" \
    "automatic migration overwrote an existing v1 backup"
[ -f "${SANDBOX}/etc/sito/config.toml.v1.bak.1" ] ||
    fail "automatic migration did not use a unique backup suffix"
cmp -s "${TMP}/config.v1.existing-backup" "${SANDBOX}/etc/sito/config.toml.v1.bak.1" ||
    fail "the unique config backup does not match the pre-migration document"
cmp -s "${TMP}/config.v1.existing-backup" "${SANDBOX}/etc/sito/config.toml" ||
    fail "failed-health rollback did not restore the pre-upgrade v1 config"
grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log" ||
    fail "failed-health rollback did not restart the previous service"
assert_eq "sito 1.9.3" "$(installed_version)" "failed-health rollback restored the previous binary"

# When the pre-upgrade config is already v2 (for example a manual migration) and
# only a suffixed v1 backup exists, rollback must scan `.v1.bak*` and restore it
# rather than assuming the unsuffixed path.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "suffixed-rollback setup failed"
write_test_config 2
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak.1"
cp "${SANDBOX}/etc/sito/config.toml.v1.bak.1" "${TMP}/config.v1.suffixed-rollback"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated failed health check with a suffixed v1 backup"
fi
grep -q 'Restoring matching v1 configuration from .*config.toml.v1.bak.1' "${INSTALLER_OUT}" ||
    fail "rollback did not scan and restore the suffixed v1 backup"
cmp -s "${TMP}/config.v1.suffixed-rollback" "${SANDBOX}/etc/sito/config.toml" ||
    fail "suffixed-backup rollback did not restore the v1 config"
assert_eq "sito 1.9.3" "$(installed_version)" "suffixed-backup rollback restored the previous binary"

# Without a recorded path, the newest `.v1.bak*` wins over an older unsuffixed
# operator backup.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "newest-backup setup failed"
write_test_config 2
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak"
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n# newest\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak.1"
cp "${SANDBOX}/etc/sito/config.toml.v1.bak.1" "${TMP}/config.v1.newest"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated failed health check with two v1 backups"
fi
grep -q 'Restoring matching v1 configuration from .*config.toml.v1.bak.1' "${INSTALLER_OUT}" ||
    fail "rollback did not prefer the newest suffixed v1 backup"
cmp -s "${TMP}/config.v1.newest" "${SANDBOX}/etc/sito/config.toml" ||
    fail "rollback did not restore the newest v1 backup content"

# A symlinked config is backed up/restored as regular content by `cp -aL`.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "symlink setup failed"
printf 'config_version = 1\n[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.real.toml"
ln -s config.real.toml "${SANDBOX}/etc/sito/config.toml"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if [ ! -L "${SANDBOX}/etc/sito/config.toml" ]; then
    fail "symlink setup did not create a config symlink"
fi
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated failed health check with a symlinked config"
fi
if [ -L "${SANDBOX}/etc/sito/config.toml" ]; then
    fail "rollback left a config symlink instead of restoring regular content"
fi
grep -qx 'config_version = 1' "${SANDBOX}/etc/sito/config.toml" ||
    fail "symlinked-config rollback did not restore the v1 content"

# An unversioned 1.9 config backup (no config_version key) is still config v1
# and must be accepted for a pre-2.0 rollback.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "unversioned-rollback setup failed"
write_test_config 2
printf '[server]\ndata_dir = "%s"\n[dns]\nport = 0\n[web]\nenabled = false\n' \
    "${SANDBOX}/var/lib/sito" >"${SANDBOX}/etc/sito/config.toml.v1.bak.1"
cp "${SANDBOX}/etc/sito/config.toml.v1.bak.1" "${TMP}/config.unversioned-rollback"
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/events.log"
if FAKE_SYSTEMCTL_ACTIVE=0 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a simulated failed health check with an unversioned v1 backup"
fi
grep -q 'Restoring matching v1 configuration from .*config.toml.v1.bak.1' "${INSTALLER_OUT}" ||
    fail "rollback rejected or missed the unversioned v1 backup"
cmp -s "${TMP}/config.unversioned-rollback" "${SANDBOX}/etc/sito/config.toml" ||
    fail "unversioned-backup rollback did not restore the v1 config"
assert_eq "sito 1.9.3" "$(installed_version)" "unversioned-backup rollback restored the previous binary"

# A database failure after a successful config migration restores both the
# database backup and the pre-migration v1 config (plus the previous binary).
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "db-after-config setup failed"
write_test_config 1
cp "${SANDBOX}/etc/sito/config.toml" "${TMP}/config.v1.db-failure"
printf 'ORIGINAL DATABASE CONTENT\n' >"${SANDBOX}/var/lib/sito/stats.db"
cp "${SANDBOX}/var/lib/sito/stats.db" "${TMP}/db.before-config-upgrade"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
if FAKE_DB_MIGRATE_PARTIAL=1 SITO_VERSION_FOR_TEST=2.0.0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer succeeded despite a database failure after config migration"
fi
grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log" ||
    fail "the database-failure path did not first migrate the config"
cmp -s "${TMP}/db.before-config-upgrade" "${SANDBOX}/var/lib/sito/stats.db" ||
    fail "database failure after config migration did not restore the database"
cmp -s "${TMP}/config.v1.db-failure" "${SANDBOX}/etc/sito/config.toml" ||
    fail "database failure after config migration did not restore the v1 config"
assert_eq "sito 1.9.3" "$(installed_version)" "database failure after config migration restored the previous binary"
grep -q 'systemctl restart sito' "${SANDBOX}/logs/events.log" ||
    fail "database failure after config migration did not restart the previous service"

# --no-migrate is database-only: a v1 config is still migrated, the database
# migration is skipped, and the B3 switch is pinned to 0.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1 || fail "no-migrate config setup failed"
write_test_config 1
printf 'legacy database placeholder\n' >"${SANDBOX}/var/lib/sito/stats.db"
write_fake_binary "${SANDBOX}/work/target/release/sito" "2.0.0"
: >"${SANDBOX}/logs/sito.log"
: >"${SANDBOX}/logs/events.log"
SITO_VERSION_FOR_TEST=2.0.0 run_installer --no-migrate >"${INSTALLER_OUT}" 2>&1 ||
    fail "--no-migrate failed to migrate a v1 config"
grep -q 'sito config auto-migrate' "${SANDBOX}/logs/sito.log" ||
    fail "--no-migrate incorrectly skipped the config migration"
if grep -q 'sito db migrate' "${SANDBOX}/logs/sito.log"; then
    fail "--no-migrate still ran the database migration"
fi
sed -n '1p' "${SANDBOX}/etc/sito/config.toml" | grep -qx 'config_version = 2' ||
    fail "--no-migrate left the config at v1"
grep -q '^SITO_DB_AUTO_MIGRATE=0$' "${SANDBOX}/etc/sito/sito.env" ||
    fail "--no-migrate did not pin the B3 switch"

# ---------------------------------------------------------------------------
# Uninstall keeps config and data
# ---------------------------------------------------------------------------
run_installer --uninstall >"${INSTALLER_OUT}" 2>&1 || fail "uninstall failed"
assert_file_missing "${SANDBOX}/install/sito"
assert_file_missing "${SANDBOX}/install/sito.bak"
assert_file_missing "${SANDBOX}/etc/sito/config.toml.bak"
assert_file_missing "${SANDBOX}/systemd/sito.service"
assert_file_exists "${SANDBOX}/etc/sito"
assert_file_exists "${SANDBOX}/etc/sito/sito.env"
assert_file_exists "${SANDBOX}/var/lib/sito"
grep -q 'stop sito' "${SANDBOX}/logs/systemctl.log" || fail "uninstall did not stop the service"
grep -q 'disable sito' "${SANDBOX}/logs/systemctl.log" || fail "uninstall did not disable the service"

# ---------------------------------------------------------------------------
# Capability failures are visible
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
if ! FAKE_SETCAP_RC=1 SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "a setcap failure aborted the install instead of warning"
fi
grep -q 'failed to set cap_net_bind_service' "${INSTALLER_OUT}" || \
    fail "setcap failure did not produce a visible warning"

reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
if ! FAKE_GETCAP_EMPTY=1 SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "a getcap verification mismatch aborted the install instead of warning"
fi
grep -q 'getcap did not report cap_net_bind_service' "${INSTALLER_OUT}" || \
    fail "getcap verification mismatch did not produce a visible warning"

# ---------------------------------------------------------------------------
# No systemd: warn, and still remove the unit on uninstall
# ---------------------------------------------------------------------------
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
if ! SITO_SYSTEMCTL_FOR_TEST=/nonexistent/systemctl \
    SITO_VERSION_FOR_TEST=1.9.3 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "install without systemd failed instead of warning"
fi
grep -q 'systemd is not available' "${INSTALLER_OUT}" || fail "missing systemd warning was not printed"
assert_file_exists "${SANDBOX}/install/sito"
# A stale unit must be removed even when systemctl cannot run.
: >"${SANDBOX}/systemd/sito.service"
SITO_SYSTEMCTL_FOR_TEST=/nonexistent/systemctl run_installer --uninstall >"${INSTALLER_OUT}" 2>&1 || \
    fail "uninstall without systemd failed"
assert_file_missing "${SANDBOX}/systemd/sito.service"

# ---------------------------------------------------------------------------
# Signature policy
# ---------------------------------------------------------------------------
write_fake_curl() {
    cat >"${SANDBOX}/bin/curl" <<'SH'
#!/usr/bin/env bash
out=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            out="$2"
            shift 2
            ;;
        -*)
            shift
            ;;
        *)
            url="$1"
            shift
            ;;
    esac
done
name="${url##*/}"
case "${name}" in
    "${FAKE_TARBALL_NAME}")
        [ "${FAKE_CURL_MISSING_TARBALL:-0}" = "1" ] && exit 22
        cp "${FAKE_RELEASE_DIR}/${name}" "${out}"
        ;;
    SHA256SUMS)
        cp "${FAKE_RELEASE_DIR}/SHA256SUMS" "${out}"
        ;;
    *.sig)
        [ "${FAKE_CURL_MISSING_SIG:-0}" = "1" ] && exit 22
        cp "${FAKE_RELEASE_DIR}/${name}" "${out}"
        ;;
    *.pem)
        [ "${FAKE_CURL_MISSING_PEM:-0}" = "1" ] && exit 22
        cp "${FAKE_RELEASE_DIR}/${name}" "${out}"
        ;;
    cosign-linux-* | cosign_checksums.txt)
        cp "${FAKE_RELEASE_DIR}/${name}" "${out}"
        ;;
    *) exit 22 ;;
esac
SH
    chmod +x "${SANDBOX}/bin/curl"
}

write_fake_cosign() {
    cat >"${SANDBOX}/bin/cosign" <<'SH'
#!/usr/bin/env bash
[ "${1:-}" = "verify-blob" ] || exit 0
exit "${FAKE_COSIGN_RC:-0}"
SH
    chmod +x "${SANDBOX}/bin/cosign"
}

make_release_assets() {
    local arch target archive dir
    arch="$(uname -m)"
    case "${arch}" in
        x86_64 | amd64) target="x86_64-unknown-linux-gnu" ;;
        aarch64 | arm64) target="aarch64-unknown-linux-gnu" ;;
        armv7* | armhf) target="armv7-unknown-linux-gnueabihf" ;;
        *) fail "unsupported test architecture ${arch}" ;;
    esac
    dir="${SANDBOX}/release/sito-v1.9.4-${target}"
    archive="sito-v1.9.4-${target}.tar.gz"
    mkdir -p "${dir}" "${SANDBOX}/release"
    write_fake_binary "${dir}/sito" "1.9.4"
    tar -czf "${SANDBOX}/release/${archive}" -C "${SANDBOX}/release" "sito-v1.9.4-${target}"
    (
        cd "${SANDBOX}/release"
        sha256sum "${archive}" >SHA256SUMS
    )
    printf 'signature\n' >"${SANDBOX}/release/${archive}.sig"
    printf 'certificate\n' >"${SANDBOX}/release/${archive}.pem"
    export FAKE_TARBALL_NAME="${archive}"
    export FAKE_RELEASE_DIR="${SANDBOX}/release"
}

release_install_env() {
    SITO_INSTALL_LOCAL_BINARY_FOR_TEST=0
    SITO_VERSION_FOR_TEST=1.9.4
    SITO_INSTALL_COSIGN_FOR_TEST=0
}

# ---------------------------------------------------------------------------
# cosign ownership marker
# ---------------------------------------------------------------------------
make_cosign_assets() {
    local arch asset
    arch="$(uname -m)"
    case "${arch}" in
        x86_64 | amd64) asset="cosign-linux-amd64" ;;
        aarch64 | arm64) asset="cosign-linux-arm64" ;;
        armv7* | armhf) asset="cosign-linux-arm" ;;
        *) fail "unsupported test architecture ${arch}" ;;
    esac
    printf '#!/bin/sh\nexit 0\n' >"${SANDBOX}/release/${asset}"
    chmod +x "${SANDBOX}/release/${asset}"
    (
        cd "${SANDBOX}/release"
        sha256sum "${asset}" >cosign_checksums.txt
    )
}

reset_sandbox
make_release_assets
make_cosign_assets
write_fake_curl
release_install_env
if ! SITO_INSTALL_COSIGN_FOR_TEST=1 FAKE_CURL_MISSING_SIG=1 SIGNATURE_POLICY=0 \
    run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer-managed cosign install failed"
fi
assert_file_exists "${SANDBOX}/install/cosign"
assert_file_exists "${SANDBOX}/install/cosign.installed-by-sito"
run_installer --uninstall >"${INSTALLER_OUT}" 2>&1 || fail "uninstall after cosign install failed"
assert_file_missing "${SANDBOX}/install/cosign"
assert_file_missing "${SANDBOX}/install/cosign.installed-by-sito"

# A pre-existing, unmarked cosign belongs to the user and must survive.
reset_sandbox
write_fake_binary "${SANDBOX}/work/target/release/sito" "1.9.3"
SITO_INSTALL_LOCAL_BINARY_FOR_TEST=1 SITO_VERSION_FOR_TEST=1.9.3 \
    run_installer >"${INSTALLER_OUT}" 2>&1 || fail "pre-existing cosign setup failed"
printf 'user cosign\n' >"${SANDBOX}/install/cosign"
chmod +x "${SANDBOX}/install/cosign"
run_installer --uninstall >"${INSTALLER_OUT}" 2>&1 || fail "uninstall with pre-existing cosign failed"
assert_file_exists "${SANDBOX}/install/cosign"
grep -q 'Keeping pre-existing cosign' "${INSTALLER_OUT}" || fail "uninstall did not report keeping a user cosign"

# Required by default: a missing verifier fails closed.
reset_sandbox
make_release_assets
write_fake_curl
release_install_env
if SIGNATURE_POLICY=1 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer accepted a required signature without cosign installed"
fi
grep -qi 'cosign' "${INSTALLER_OUT}" || fail "missing-cosign failure did not mention cosign"
assert_file_missing "${SANDBOX}/install/sito"

# Required by default: a release without .sig/.pem fails closed.
reset_sandbox
make_release_assets
write_fake_curl
write_fake_cosign
release_install_env
if FAKE_CURL_MISSING_SIG=1 SIGNATURE_POLICY=1 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer accepted a required signature with missing .sig/.pem assets"
fi
grep -qi 'signature' "${INSTALLER_OUT}" || fail "missing-signature failure did not mention signatures"
assert_file_missing "${SANDBOX}/install/sito"

# The default is required even when SITO_REQUIRE_SIGNATURE is not set at all.
reset_sandbox
make_release_assets
write_fake_curl
write_fake_cosign
release_install_env
if FAKE_CURL_MISSING_SIG=1 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "unset SITO_REQUIRE_SIGNATURE did not default to required"
fi
assert_file_missing "${SANDBOX}/install/sito"

# A missing certificate (.pem) with a present .sig must also fail closed.
reset_sandbox
make_release_assets
write_fake_curl
write_fake_cosign
release_install_env
if FAKE_CURL_MISSING_PEM=1 SIGNATURE_POLICY=1 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer accepted a required signature with missing .pem"
fi
grep -qi 'signature' "${INSTALLER_OUT}" || fail "missing-PEM failure did not mention signatures"
assert_file_missing "${SANDBOX}/install/sito"

# Invalid policy values are rejected instead of being treated as truthy.
reset_sandbox
make_release_assets
write_fake_curl
write_fake_cosign
release_install_env
if SIGNATURE_POLICY=yes run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "invalid SITO_REQUIRE_SIGNATURE value was accepted"
fi
grep -qi 'must be 0 or 1' "${INSTALLER_OUT}" || fail "invalid signature policy did not report the accepted values"
assert_file_missing "${SANDBOX}/install/sito"

# Required by default: signed release with cosign succeeds.
reset_sandbox
make_release_assets
write_fake_curl
write_fake_cosign
release_install_env
if ! SIGNATURE_POLICY=1 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "installer rejected a correctly signed release"
fi
assert_eq "sito 1.9.4" "$(installed_version)" "signed release binary version"

# Explicit opt-out allows SHA-256-only installs and warns.
reset_sandbox
make_release_assets
write_fake_curl
release_install_env
if ! FAKE_CURL_MISSING_SIG=1 SIGNATURE_POLICY=0 run_installer >"${INSTALLER_OUT}" 2>&1; then
    fail "SITO_REQUIRE_SIGNATURE=0 did not allow an unsigned install"
fi
grep -qi 'SITO_REQUIRE_SIGNATURE=0' "${INSTALLER_OUT}" || fail "explicit opt-out did not warn"
assert_eq "sito 1.9.4" "$(installed_version)" "unsigned release binary version"

echo "installer E2E OK"
