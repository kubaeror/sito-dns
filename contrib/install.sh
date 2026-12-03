#!/usr/bin/env bash
# sito automated installer for Linux (x86_64, aarch64, armv7)
set -Eeuo pipefail

REPO="kubaeror/sito-dns"
SITO_VERSION="${SITO_VERSION:-latest}"
COSIGN_VERSION="${COSIGN_VERSION:-v2.6.5}"
# Release signatures are required by default. Set SITO_REQUIRE_SIGNATURE=0 only
# when a SHA-256-only install is explicitly intended (for example in an offline
# mirror that cannot publish cosign assets).
SITO_REQUIRE_SIGNATURE="${SITO_REQUIRE_SIGNATURE:-1}"
case "${SITO_REQUIRE_SIGNATURE}" in
    0 | 1) ;;
    *)
        echo "Error: SITO_REQUIRE_SIGNATURE must be 0 or 1 (got '${SITO_REQUIRE_SIGNATURE}')." >&2
        exit 1
        ;;
esac
# Upgrades run the new binary's `sito db migrate` after stopping the old
# service and before starting the new one. `--no-migrate` (or the equivalent
# SITO_NO_MIGRATE=1) skips that step for a controlled upgrade; the 2.0 server
# then fails closed if the stats database still needs a migration.
NO_MIGRATE="${SITO_NO_MIGRATE:-0}"
case "${NO_MIGRATE}" in
    0 | 1) ;;
    *)
        echo "Error: SITO_NO_MIGRATE must be 0 or 1 (got '${NO_MIGRATE}')." >&2
        exit 1
        ;;
esac
# Config migration is a separate opt-out: `--no-migrate` only controls the
# statistics database. An existing v1 config is migrated automatically before
# the database migration/start unless this is set.
NO_CONFIG_MIGRATE="${SITO_NO_CONFIG_MIGRATE:-0}"
case "${NO_CONFIG_MIGRATE}" in
    0 | 1) ;;
    *)
        echo "Error: SITO_NO_CONFIG_MIGRATE must be 0 or 1 (got '${NO_CONFIG_MIGRATE}')." >&2
        exit 1
        ;;
esac
# Production defaults. Tests override these paths and the systemctl binary so
# the installer E2E can run unprivileged without touching the real system.
INSTALL_BIN="${SITO_INSTALL_BIN:-/usr/local/bin/sito}"
COSIGN_INSTALL_BIN="${SITO_INSTALL_COSIGN_BIN:-/usr/local/bin/cosign}"
# Marker proving this installer placed cosign. Only a marked binary is removed
# on --uninstall; a pre-existing user-managed cosign is left untouched.
COSIGN_MARKER="${COSIGN_INSTALL_BIN}.installed-by-sito"
CONFIG_DIR="${SITO_CONFIG_DIR:-/etc/sito}"
DATA_DIR="${SITO_DATA_DIR:-/var/lib/sito}"
SERVICE_PATH="${SITO_SERVICE_PATH:-/etc/systemd/system/sito.service}"
SYSTEMCTL="${SITO_SYSTEMCTL:-systemctl}"
CONFIG_FILE="${CONFIG_DIR}/config.toml"
ENV_FILE="${CONFIG_DIR}/sito.env"
BACKUP_BIN="${INSTALL_BIN}.bak"
CONFIG_BACKUP="${CONFIG_FILE}.bak"
CONFIG_V1_BACKUP=""
SERVICE_STOPPED=0
INSTALL_COMMITTED=0

UNINSTALL=0
for arg in "$@"; do
    case "${arg}" in
        --uninstall)
            UNINSTALL=1
            ;;
        --no-migrate)
            NO_MIGRATE=1
            ;;
        --no-config-migrate)
            NO_CONFIG_MIGRATE=1
            ;;
        -h|--help)
            echo "Usage: install.sh [--uninstall] [--no-migrate] [--no-config-migrate]"
            echo "  --uninstall     Remove the sito binary and systemd unit (keeps config, env and data)"
            echo "  --no-migrate    Do not run 'sito db migrate' before starting an upgraded server;"
            echo "                  the 2.0 server then fails closed if the stats database needs migration"
            echo "  --no-config-migrate  Do not auto-migrate a v1 config.toml before starting;"
            echo "                  fail closed and print the explicit 'sito config migrate' command"
            echo "  SITO_VERSION=<version>  Pin a specific release version (default: latest)"
            echo "  SITO_NO_MIGRATE=1       Environment equivalent of --no-migrate (database only)"
            echo "  SITO_NO_CONFIG_MIGRATE=1  Environment equivalent of --no-config-migrate"
            echo "  SITO_INSTALL_COSIGN=0   Skip automatic cosign installation"
            echo "  COSIGN_VERSION=<tag>    Pin the cosign release (default: v2.6.5)"
            echo "  SITO_REQUIRE_SIGNATURE=0  Allow an unsigned (SHA-256 only) release"
            exit 0
            ;;
    esac
done

# systemctl is resolved through SITO_SYSTEMCTL so tests can substitute a fake
# implementation. Production leaves it at the PATH entry `systemctl`.
have_systemctl() {
    command -v "${SYSTEMCTL}" >/dev/null 2>&1
}

run_systemctl() {
    "${SYSTEMCTL}" "$@"
}

# If an unexpected failure happens after the service was stopped but before a
# successful install is committed, put the existing service back into service.
restart_after_failed_install() {
    if [ "${SERVICE_STOPPED}" -eq 1 ] && [ "${INSTALL_COMMITTED}" -eq 0 ] && have_systemctl; then
        echo "Warning: install failed after stopping sito; restarting the existing service." >&2
        run_systemctl restart sito || true
    fi
}
trap restart_after_failed_install ERR

# 1. Root check. SITO_ALLOW_NON_ROOT exists only for the behavioral installer
# tests; production installs still require root.
if [ "$(id -u)" -ne 0 ] && [ "${SITO_ALLOW_NON_ROOT:-0}" != "1" ]; then
    echo "Error: This installer must be run as root (use sudo)." >&2
    exit 1
fi

if [ "${UNINSTALL}" -eq 1 ]; then
    echo "Uninstalling sito..."
    if have_systemctl; then
        run_systemctl stop sito || true
        run_systemctl disable sito || true
    fi
    # Remove the unit unconditionally: a unit may predate this installer or the
    # host may have lost systemd since it was written.
    rm -f "${SERVICE_PATH}"
    if have_systemctl; then
        run_systemctl daemon-reload || true
        run_systemctl reset-failed sito 2>/dev/null || true
    fi
    rm -f "${INSTALL_BIN}" "${BACKUP_BIN}" "${CONFIG_BACKUP}"
    if [ -f "${COSIGN_MARKER}" ]; then
        rm -f "${COSIGN_INSTALL_BIN}" "${COSIGN_MARKER}"
        echo "Removed installer-managed cosign (${COSIGN_INSTALL_BIN})."
    elif [ -e "${COSIGN_INSTALL_BIN}" ]; then
        echo "Keeping pre-existing cosign (${COSIGN_INSTALL_BIN}); it was not installed by sito."
    fi
    echo "Removed ${INSTALL_BIN} and ${SERVICE_PATH}."

    # Remove the dedicated system user/group when possible. Config and data are
    # kept on purpose, so this never uses `userdel -r`; if the account is still
    # running processes the cleanup is skipped with a warning.
    if id -u sito >/dev/null 2>&1; then
        if command -v pgrep >/dev/null 2>&1 && pgrep -u sito >/dev/null 2>&1; then
            echo "Warning: user 'sito' still has running processes; leaving the account in place." >&2
        elif userdel sito 2>/dev/null; then
            echo "Removed system user 'sito'."
        else
            echo "Warning: could not remove system user 'sito'." >&2
        fi
    fi
    if getent group sito >/dev/null 2>&1; then
        if groupdel sito 2>/dev/null; then
            echo "Removed system group 'sito'."
        else
            echo "Warning: could not remove system group 'sito' (it may still be in use)." >&2
        fi
    fi

    echo "Configuration (${CONFIG_DIR}, including sito.env) and data (${DATA_DIR}) were kept."
    exit 0
fi

# Resolve the concrete release version. `latest` is resolved through the
# GitHub releases API so the installer never pins a stale hardcoded version.
resolve_latest_version() {
    local api_url="https://api.github.com/repos/${REPO}/releases/latest"
    local response tag

    if command -v curl >/dev/null 2>&1; then
        response="$(curl -fsSL -H 'Accept: application/vnd.github+json' "${api_url}")" || {
            echo "Error: Failed to resolve the latest release from ${api_url}." >&2
            echo "Check network connectivity or set SITO_VERSION=<version> to install a specific release." >&2
            exit 1
        }
    elif command -v wget >/dev/null 2>&1; then
        response="$(wget -q -O - --header='Accept: application/vnd.github+json' "${api_url}")" || {
            echo "Error: Failed to resolve the latest release from ${api_url}." >&2
            echo "Check network connectivity or set SITO_VERSION=<version> to install a specific release." >&2
            exit 1
        }
    else
        echo "Error: Neither curl nor wget was found; cannot resolve the latest release." >&2
        echo "Set SITO_VERSION=<version> to install a specific release without tag resolution." >&2
        exit 1
    fi

    tag="$(printf '%s\n' "${response}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "${tag}" ]; then
        echo "Error: Could not determine the latest release tag from ${api_url}." >&2
        echo "Set SITO_VERSION=<version> to install a specific release." >&2
        exit 1
    fi
    printf '%s\n' "${tag#v}"
}

# Restores executable permissions and file capabilities. Called after every
# install (fresh, upgrade and rollback) so a replacement never loses the
# capability needed to bind privileged DNS ports.
apply_capabilities() {
    chmod 755 "${INSTALL_BIN}"
    # Grant ambient capabilities to bind privileged ports (53, 443, 853)
    if ! command -v setcap >/dev/null 2>&1; then
        echo "Warning: 'setcap' was not found; ${INSTALL_BIN} cannot bind ports 53/443/853" >&2
        echo "Warning: without privileges. Install libcap (or start the service with the" >&2
        echo "Warning: CAP_NET_BIND_SERVICE ambient capability) before starting sito." >&2
        return 0
    fi
    if ! setcap 'cap_net_bind_service=+ep' "${INSTALL_BIN}"; then
        echo "Warning: failed to set cap_net_bind_service on ${INSTALL_BIN}." >&2
        echo "Warning: the service may fail to bind privileged DNS ports; re-run as root" >&2
        echo "Warning: and verify with: getcap ${INSTALL_BIN}" >&2
        return 0
    fi
    if command -v getcap >/dev/null 2>&1; then
        local caps
        caps="$(getcap "${INSTALL_BIN}" 2>/dev/null || true)"
        case "${caps}" in
            *cap_net_bind_service*)
                ;;
            *)
                echo "Warning: getcap did not report cap_net_bind_service for ${INSTALL_BIN}." >&2
                echo "Warning: verify manually with: getcap ${INSTALL_BIN}" >&2
                ;;
        esac
    fi
}

# Installs `src` as `${INSTALL_BIN}` atomically. A temp file is created in the
# destination directory, flushed, then renamed over the target. Never writes
# through the destination inode: `cp -f` over a running executable fails with
# ETXTBSY on Linux, while rename replaces the directory entry atomically.
install_binary_atomic() {
    local src="$1"
    local dest="${2:-${INSTALL_BIN}}"
    local dir tmp

    if [ ! -f "${src}" ]; then
        echo "Error: binary '${src}' does not exist." >&2
        return 1
    fi

    dir="$(dirname -- "${dest}")"
    mkdir -p "${dir}" || return 1
    tmp="$(mktemp "${dir}/.sito-install.XXXXXX")" || return 1
    if ! install -m 0755 "${src}" "${tmp}"; then
        rm -f "${tmp}"
        return 1
    fi
    # Flush the file contents before the rename makes it visible.
    if command -v sync >/dev/null 2>&1; then
        sync -- "${tmp}" 2>/dev/null || sync || true
    fi
    if ! mv -f -- "${tmp}" "${dest}"; then
        rm -f "${tmp}"
        return 1
    fi
    # Persist the directory-entry replacement as well as the file contents.
    if command -v sync >/dev/null 2>&1; then
        sync -- "${dir}" 2>/dev/null || sync || true
    fi
}

# Stops the service (best effort) before the binary is replaced. If systemd is
# unavailable the caller still installs the binary; there is no running unit to
# stop in that case.
stop_service_for_install() {
    if have_systemctl; then
        run_systemctl stop sito >/dev/null 2>&1 || true
        SERVICE_STOPPED=1
    fi
}

backup_config_if_present() {
    if [ -f "${CONFIG_FILE}" ]; then
        if ! cp -aL "${CONFIG_FILE}" "${CONFIG_BACKUP}"; then
            echo "Error: failed to back up ${CONFIG_FILE} to ${CONFIG_BACKUP}." >&2
            return 1
        fi
    else
        # Never let a stale backup from an earlier run be used for rollback.
        rm -f "${CONFIG_BACKUP}"
    fi
}

# Sets KEY=VALUE in the systemd environment file atomically, replacing every
# existing assignment and preserving unrelated lines and mode 0600. Symlinks are
# followed so an operator-managed env file is not replaced by a regular file.
set_env_file_value() {
    local key="$1" value="$2" file="$3" target dir tmp owner_mode
    target="${file}"
    if [ -L "${file}" ]; then
        target="$(readlink -f "${file}" 2>/dev/null || true)"
        if [ -z "${target}" ]; then
            echo "Error: cannot resolve the symlinked environment file ${file}." >&2
            return 1
        fi
    fi
    dir="$(dirname -- "${target}")"
    tmp="$(mktemp "${dir}/.sito-env.XXXXXX")" || return 1
    if [ -f "${target}" ]; then
        owner_mode="$(stat -c '%u:%g' "${target}" 2>/dev/null || true)"
        if ! awk -v key="${key}" -v value="${value}" '
            BEGIN { replaced = 0 }
            $0 ~ "^[[:space:]]*" key "[[:space:]]*=" {
                print key "=" value
                replaced = 1
                next
            }
            { print }
            END {
                if (!replaced) {
                    print key "=" value
                }
            }
        ' "${target}" >"${tmp}"; then
            rm -f "${tmp}"
            return 1
        fi
    else
        owner_mode=""
        printf '%s=%s\n' "${key}" "${value}" >"${tmp}" || {
            rm -f "${tmp}"
            return 1
        }
    fi
    chmod 0600 "${tmp}" || {
        rm -f "${tmp}"
        return 1
    }
    if [ -n "${owner_mode}" ] && [ "$(id -u)" -eq 0 ]; then
        chown "${owner_mode}" "${tmp}" 2>/dev/null || true
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${tmp}" 2>/dev/null || sync || true
    fi
    if ! mv -f -- "${tmp}" "${target}"; then
        rm -f "${tmp}"
        return 1
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${dir}" 2>/dev/null || sync || true
    fi
}

# Restores the configuration from `src` with a temp file + rename so a crash or
# a failed write can never leave a truncated config.toml behind.
restore_config_from() {
    local src="$1" dir tmp
    dir="$(dirname -- "${CONFIG_FILE}")"
    tmp="$(mktemp "${dir}/.sito-config-restore.XXXXXX")" || return 1
    if ! cp -aL "${src}" "${tmp}"; then
        rm -f "${tmp}"
        return 1
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${tmp}" 2>/dev/null || sync || true
    fi
    if ! mv -f -- "${tmp}" "${CONFIG_FILE}"; then
        rm -f "${tmp}"
        return 1
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${dir}" 2>/dev/null || sync || true
    fi
}

restore_config_atomically() {
    restore_config_from "${CONFIG_BACKUP}"
}

# Prints the major component of a version string ("sito 1.9.5" -> 1,
# "v2.0.0-rc.2" -> 2). Unknown/empty versions produce no output.
version_major_of() {
    local version="$1" major
    version="${version#sito }"
    version="${version#v}"
    version="${version%% *}"
    version="${version%%[-+]*}"
    major="${version%%.*}"
    case "${major}" in
        '' | *[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "${major}"
}

is_pre_2_0_version() {
    local major
    major="$(version_major_of "${1:-}")" || return 1
    [ "${major}" -lt 2 ]
}

is_2_0_or_newer_version() {
    local major
    major="$(version_major_of "${1:-}")" || return 1
    [ "${major}" -ge 2 ]
}

# Restores the previous binary and configuration backup after a failed health
# check. The restore itself is atomic so the service can be started again even
# if the new binary is still executing.
#
# A pre-2.0 binary cannot read a config v2 document. On the 1.9.x -> 2.0 path
# the automatic (or manual) config migration left `<config>.v1.bak`; that
# matching document is what a pre-2.0 rollback must restore. If it is missing,
# leave the new 2.0 binary installed and the service stopped with explicit
# recovery instructions instead of starting a 1.9.x binary against a v2 file.
rollback_install() {
    local pre_two=0 restore_config="" backup_version="" binary_restored=0 keep_config=0
    local keep_stopped="${1:-0}"

    if is_pre_2_0_version "${PREV_VERSION:-}"; then
        pre_two=1
    fi

    if [ "${pre_two}" -eq 1 ]; then
        if [ -f "${CONFIG_BACKUP}" ]; then
            backup_version="$(read_config_version "${CONFIG_BACKUP}")"
        elif [ -f "${CONFIG_FILE}" ]; then
            backup_version="$(read_config_version "${CONFIG_FILE}")"
        fi
        if [ "${backup_version}" = "2" ]; then
            restore_config="$(resolve_v1_config_backup || true)"
            if [ -z "${restore_config}" ]; then
                echo "Error: refusing to restart the pre-2.0 binary from ${BACKUP_BIN}." >&2
                echo "Error: the configuration is v2 but no ${CONFIG_FILE}.v1.bak* backup exists, and 1.9.x cannot read config v2." >&2
                echo "Error: the 2.0 binary remains installed at ${INSTALL_BIN}; the service stays stopped." >&2
                echo "Error: restore a v1 configuration backup (or migrate the config and stay on 2.0), then start the service." >&2
                return 1
            fi
            backup_version="$(read_config_version "${restore_config}")"
            # An unversioned document is config v1 (1.9 did not write the key).
            if [ -n "${backup_version}" ] && [ "${backup_version}" != "1" ]; then
                echo "Error: refusing to restore '${restore_config}' for the pre-2.0 binary: it is not config v1." >&2
                echo "Error: the 2.0 binary remains installed at ${INSTALL_BIN}; the service stays stopped." >&2
                return 1
            fi
        fi
    else
        # The previous binary is 2.0+, so it needs config v2. A same-version
        # reinstall can start with a preserved v1 config, migrate it to v2 and
        # then fail the database/health check. Restoring the pre-migration v1
        # backup here would pair a 2.0 binary with a document it cannot read, so
        # keep the migrated v2 config instead.
        if [ -f "${CONFIG_BACKUP}" ]; then
            backup_version="$(read_config_version "${CONFIG_BACKUP}")"
            if [ "${backup_version}" != "2" ]; then
                keep_config=1
                if [ "$(read_config_version "${CONFIG_FILE}")" = "2" ]; then
                    echo "Keeping the migrated config v2 for the 2.0+ rollback (the pre-upgrade backup is not config v2)." >&2
                fi
            fi
        fi
    fi

    if [ -f "${BACKUP_BIN}" ]; then
        echo "Restoring previous binary from ${BACKUP_BIN}..." >&2
        if install_binary_atomic "${BACKUP_BIN}"; then
            apply_capabilities
            binary_restored=1
        else
            echo "Error: failed to restore ${BACKUP_BIN}; leaving the current binary and stopping." >&2
            echo "Error: the service stays stopped; restore ${BACKUP_BIN} manually before starting it." >&2
            return 1
        fi
    else
        echo "Error: previous binary backup ${BACKUP_BIN} is missing; leaving the service stopped." >&2
        return 1
    fi

    if [ "${binary_restored}" -ne 1 ]; then
        return 1
    fi

    if [ -n "${restore_config}" ]; then
        echo "Restoring matching v1 configuration from ${restore_config}..." >&2
        if ! restore_config_from "${restore_config}"; then
            echo "Error: failed to restore ${CONFIG_FILE} from ${restore_config}; the service stays stopped." >&2
            return 1
        fi
    elif [ "${keep_config}" -ne 1 ] && [ -f "${CONFIG_BACKUP}" ]; then
        echo "Restoring previous configuration from ${CONFIG_BACKUP}..." >&2
        if ! restore_config_atomically; then
            echo "Error: failed to restore ${CONFIG_FILE} from ${CONFIG_BACKUP}; the service stays stopped." >&2
            return 1
        fi
    fi

    if [ "${keep_stopped}" -eq 1 ]; then
        echo "The service stays stopped; start it after migrating the configuration." >&2
    elif have_systemctl; then
        run_systemctl restart sito || true
    fi
}

# Prints the `[server] data_dir` from a config file, falling back to the
# installer's DATA_DIR when the key or file is absent. Only used to decide
# whether a stats database exists for the pre-start migration.
read_config_data_dir() {
    local file="$1" value
    value="$(
        awk '
            function strip(line) {
                sub(/#.*/, "", line)
                return line
            }
            function value(line) {
                sub(/^[^=]*=[[:space:]]*/, "", line)
                gsub(/["[:space:]]/, "", line)
                return line
            }
            /^\[server\][[:space:]]*(#.*)?$/ { section="server"; next }
            /^\[/ { section="" }
            section == "server" && strip($0) ~ /^[[:space:]]*data_dir[[:space:]]*=/ {
                print value(strip($0))
                exit
            }
        ' "${file}" 2>/dev/null || true
    )"
    printf '%s\n' "${value:-${DATA_DIR}}"
}

# Prints the top-level `config_version` value, or an empty string when the
# document does not declare one (an unversioned document is config v1).
read_config_version() {
    awk '
        function strip(line) {
            sub(/#.*/, "", line)
            return line
        }
        strip($0) ~ /^[[:space:]]*config_version[[:space:]]*=/ {
            line = strip($0)
            sub(/^[^=]*=[[:space:]]*/, "", line)
            gsub(/["[:space:]]/, "", line)
            print line
            exit
        }
    ' "$1" 2>/dev/null || true
}

# Prints the existing B2 pre-migration backups for a stats database, one per
# line. The installer only restores a backup that did not exist before its own
# migration attempt, never an operator's older snapshot.
snapshot_db_backups() {
    local dir="$1" file
    for file in "${dir%/}"/stats.db.v*.bak; do
        [ -e "${file}" ] || continue
        printf '%s\n' "${file}"
    done | sort
}

# Restores exactly one newly created B2 backup over stats.db. Returns 1 when no
# single unambiguous new backup exists, so the caller can leave the service
# stopped instead of guessing.
restore_new_migration_backup() {
    local db_path="$1" before="$2" file dir tmp restored=""
    local -a candidates=()
    dir="$(dirname -- "${db_path}")"
    for file in "${dir%/}"/stats.db.v*.bak; do
        [ -e "${file}" ] || continue
        if ! printf '%s\n' "${before}" | grep -Fxq -- "${file}"; then
            candidates+=("${file}")
        fi
    done
    if [ "${#candidates[@]}" -ne 1 ]; then
        return 1
    fi
    restored="${candidates[0]}"
    echo "Restoring pre-migration stats database from ${restored}..." >&2
    rm -f "${db_path}-wal" "${db_path}-shm"
    tmp="$(mktemp "${dir}/.sito-db-restore.XXXXXX")" || return 1
    if ! cp -pf "${restored}" "${tmp}"; then
        rm -f "${tmp}"
        return 1
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${tmp}" 2>/dev/null || sync || true
    fi
    if ! mv -f -- "${tmp}" "${db_path}"; then
        rm -f "${tmp}"
        return 1
    fi
    if command -v sync >/dev/null 2>&1; then
        sync -- "${dir}" 2>/dev/null || sync || true
    fi
    echo "Restored ${db_path} from ${restored}." >&2
}

# Prints every existing `<config>.v1.bak*` backup, one per line.
snapshot_config_backups() {
    local file
    for file in "${CONFIG_FILE}.v1.bak"*; do
        [ -e "${file}" ] || continue
        printf '%s\n' "${file}"
    done | sort
}

# Prints exactly one backup created after `before` (a snapshot_config_backups
# result), or nothing when none/multiple appeared. This is how the installer
# learns the real path when a pre-existing `.v1.bak` forced `.v1.bak.1`.
find_new_config_backup() {
    local before="$1" file
    local -a candidates=()
    for file in "${CONFIG_FILE}.v1.bak"*; do
        [ -e "${file}" ] || continue
        if ! printf '%s\n' "${before}" | grep -Fxq -- "${file}"; then
            candidates+=("${file}")
        fi
    done
    if [ "${#candidates[@]}" -eq 1 ]; then
        printf '%s\n' "${candidates[0]}"
        return 0
    fi
    return 1
}

# Resolves the v1 config backup to restore for a pre-2.0 rollback: the exact
# backup this installer created first, then the conventional `.v1.bak`, then a
# unique-suffix fallback for a previous manual migration.
resolve_v1_config_backup() {
    local file
    if [ -n "${CONFIG_V1_BACKUP:-}" ] && [ -f "${CONFIG_V1_BACKUP}" ]; then
        printf '%s\n' "${CONFIG_V1_BACKUP}"
        return 0
    fi
    # No recorded path (manual migration or a prior installer run): use the
    # newest `.v1.bak*`, not the unsuffixed one, so a later unique-suffix backup
    # is preferred over an older operator copy.
    file="$(
        for file in "${CONFIG_FILE}.v1.bak"*; do
            [ -e "${file}" ] || continue
            printf '%s\n' "${file}"
        done | sort -V | tail -n 1
    )"
    if [ -n "${file}" ]; then
        printf '%s\n' "${file}"
        return 0
    fi
    return 1
}

# Restores the pre-upgrade config and binary after a config migration failure.
# A fresh install/reinstall may have no previous binary backup; in that case the
# 2.0 binary stays installed and the service stays stopped, but the original
# config is always restored.
restore_config_and_binary_after_config_failure() {
    echo "Error: restoring the pre-upgrade configuration and binary." >&2
    if ! restore_config_atomically; then
        echo "Error: failed to restore ${CONFIG_FILE} from ${CONFIG_BACKUP}; the service stays stopped." >&2
        exit 1
    fi
    if [ -f "${BACKUP_BIN}" ]; then
        local prev_two=0 restored_version="" keep_stopped=0
        if is_2_0_or_newer_version "${PREV_VERSION:-}"; then
            prev_two=1
        fi
        restored_version="$(read_config_version "${CONFIG_FILE}")"
        if [ "${prev_two}" -eq 1 ] && [ "${restored_version}" != "2" ]; then
            keep_stopped=1
            echo "Error: the restored configuration is not config v2, and the previous 2.0 binary cannot read it." >&2
            echo "Error: the service stays stopped. Migrate the configuration manually, then start it:" >&2
            echo "Error:   ${INSTALL_BIN} config migrate --from v1 --to v2 --backup --config ${CONFIG_FILE}" >&2
            echo "Error:   ${SYSTEMCTL} start sito" >&2
        fi
        if ! rollback_install "${keep_stopped}"; then
            echo "Error: rollback did not complete cleanly; inspect the service manually." >&2
        fi
    else
        echo "Error: no previous binary backup exists; the 2.0 binary remains installed at ${INSTALL_BIN} and the service stays stopped." >&2
    fi
}

# A 1.9 -> 2.0 upgrade can still carry a config v1 document. Both the new
# server and `sito db migrate` need config v2 to resolve server.data_dir, so
# the installer runs the installed binary's shared auto-migration before the
# database migration and before the service starts. The binary writes the
# 0600 `<config>.v1.bak` backup and validates the result. On any failure the
# installer restores the pre-upgrade config (backed up before the binary was
# replaced) and rolls the binary back, so a half-migrated pair never starts.
migrate_config_before_start() {
    # Only a 2.0+ binary has `config auto-migrate` and the config v2 policy.
    if ! is_2_0_or_newer_version "${SITO_VERSION}"; then
        echo "Target version ${SITO_VERSION} is pre-2.0; skipping the config migration."
        return 0
    fi

    if [ ! -f "${CONFIG_FILE}" ]; then
        echo "No configuration file at ${CONFIG_FILE}; skipping the config migration."
        return 0
    fi

    local config_version
    config_version="$(read_config_version "${CONFIG_FILE}")"
    if [ "${config_version}" = "2" ]; then
        echo "Configuration file ${CONFIG_FILE} is already config v2; no config migration needed."
        return 0
    fi

    if [ "${NO_CONFIG_MIGRATE}" -eq 1 ]; then
        echo "Error: SITO_NO_CONFIG_MIGRATE/--no-config-migrate is set and ${CONFIG_FILE} is not config v2 (config_version='${config_version}')." >&2
        echo "Error: the 2.0 binary is installed at ${INSTALL_BIN} and the service is stopped." >&2
        echo "Error: migrate the configuration with that binary, then start the service:" >&2
        echo "Error:   ${INSTALL_BIN} config migrate --from v1 --to v2 --backup --config ${CONFIG_FILE}" >&2
        echo "Error:   ${SYSTEMCTL} start sito" >&2
        echo "Error: or re-run this installer without --no-config-migrate." >&2
        exit 1
    fi

    # Remember every existing backup so the new one can be identified even when
    # an operator's earlier `.v1.bak` forces a `.v1.bak.1` suffix. The actual
    # new path is what a pre-2.0 rollback must restore.
    local backups_before new_backup
    backups_before="$(snapshot_config_backups)"
    echo "Migrating configuration ${CONFIG_FILE} to config v2 with the new binary..."
    if ! "${INSTALL_BIN}" config auto-migrate --config "${CONFIG_FILE}"; then
        echo "Error: configuration migration failed; the new server was not started." >&2
        restore_config_and_binary_after_config_failure
        exit 1
    fi

    new_backup="$(find_new_config_backup "${backups_before}" || true)"
    if [ -z "${new_backup}" ]; then
        echo "Error: automatic config migration reported success but no new .v1.bak* backup could be identified." >&2
        restore_config_and_binary_after_config_failure
        exit 1
    fi
    CONFIG_V1_BACKUP="${new_backup}"

    # The helper restores the original on its own validation failure, but the
    # installer re-checks before the database migration so a surprising result
    # can never pair a v1 document with the explicit DB migration.
    config_version="$(read_config_version "${CONFIG_FILE}")"
    if [ "${config_version}" != "2" ]; then
        echo "Error: automatic config migration did not produce config v2 (config_version='${config_version}')." >&2
        restore_config_and_binary_after_config_failure
        exit 1
    fi

    echo "Configuration migration complete; ${CONFIG_FILE} is config v2."
    echo "The v1 configuration backup is ${CONFIG_V1_BACKUP} (mode 0600)."
}

# Upgrades run the new binary's explicit migration after the old service was
# stopped and before the replacement is started. B2 owns the backup, service
# lease and migration lock; the installer only sequences it and restores the
# B2 backup plus the binary/config if the migration fails, so a half-migrated
# server never starts.
migrate_database_before_start() {
    # Only a 2.0+ target has `sito db migrate` and the schema-v2 policy. A 1.9.x
    # -> 1.9.x update must remain a plain binary/config upgrade.
    if ! is_2_0_or_newer_version "${SITO_VERSION}"; then
        echo "Target version ${SITO_VERSION} is pre-2.0; skipping the stats database migration."
        return 0
    fi

    if [ "${NO_MIGRATE}" -eq 1 ]; then
        echo "SITO_NO_MIGRATE/--no-migrate is set: skipping the stats database migration."
        echo "The 2.0 server will fail closed if the database still needs a migration."
        return 0
    fi

    if [ ! -f "${CONFIG_FILE}" ]; then
        echo "No configuration file at ${CONFIG_FILE}; skipping the stats database migration."
        return 0
    fi

    local data_dir db_path config_version backups_before fresh_inspection
    data_dir="$(read_config_data_dir "${CONFIG_FILE}")"
    db_path="${data_dir%/}/stats.db"
    if [ ! -f "${db_path}" ]; then
        echo "No stats database at ${db_path}; skipping the stats database migration."
        return 0
    fi

    # Final safety net: `sito db migrate` needs a config v2 document. The
    # installer already ran the automatic migration above; reaching this branch
    # means it was skipped or produced an unexpected version, so fail closed
    # rather than pair a v1 config with the new binary.
    config_version="$(read_config_version "${CONFIG_FILE}")"
    if [ "${config_version}" != "2" ]; then
        echo "Error: ${CONFIG_FILE} is not config v2 (config_version='${config_version}')." >&2
        echo "Error: the 2.0 binary is installed at ${INSTALL_BIN} and the service is stopped." >&2
        echo "Error: migrate the configuration with that binary, then start the service:" >&2
        echo "Error:   ${INSTALL_BIN} config migrate --from v1 --to v2 --backup --config ${CONFIG_FILE}" >&2
        echo "Error:   ${SYSTEMCTL} start sito" >&2
        echo "Error: or re-run this installer after the configuration is migrated." >&2
        exit 1
    fi

    if [ "${IS_UPGRADE}" -ne 1 ]; then
        # A fresh install can preserve a database after `--uninstall` (which
        # keeps data). Inspect it read-only: a current schema-2 database must not
        # block the install, while an old schema has no previous binary/service
        # to sequence a rollback and is migrated explicitly here.
        if ! fresh_inspection="$("${INSTALL_BIN}" db migrate --config "${CONFIG_FILE}" --dry-run 2>&1)"; then
            echo "Error: could not inspect the preserved stats database at ${db_path}." >&2
            printf '%s\n' "${fresh_inspection}" >&2
            echo "Error: the 2.0 binary remains installed and the service stays stopped." >&2
            exit 1
        fi
        if printf '%s\n' "${fresh_inspection}" | grep -q 'already at schema version'; then
            echo "Stats database ${db_path} is already current; continuing without a migration."
            return 0
        fi
        if ! printf '%s\n' "${fresh_inspection}" | grep -q 'Would migrate'; then
            echo "Error: could not determine the schema state of ${db_path}." >&2
            printf '%s\n' "${fresh_inspection}" >&2
            echo "Error: the 2.0 binary remains installed and the service stays stopped." >&2
            exit 1
        fi
        echo "Fresh install found a preserved stats database; migrating it explicitly..."
    fi

    backups_before="$(snapshot_db_backups "${data_dir}")"
    echo "Migrating stats database ${db_path} with the new binary..."
    echo "The migration takes the service lease and a 0600 backup before writing."
    if ! "${INSTALL_BIN}" db migrate --config "${CONFIG_FILE}"; then
        echo "Error: stats database migration failed; the new server was not started." >&2
        if restore_new_migration_backup "${db_path}" "${backups_before}"; then
            echo "Error: restored the pre-migration database backup." >&2
            if [ "${IS_UPGRADE}" -eq 1 ] && [ -f "${BACKUP_BIN}" ]; then
                echo "Error: rolling back the binary/config." >&2
                if ! rollback_install; then
                    echo "Error: rollback did not complete cleanly; inspect the service manually." >&2
                fi
            else
                echo "Error: the 2.0 binary remains installed and the service stays stopped." >&2
                echo "Error: fix the database, then run '${INSTALL_BIN} db migrate --config ${CONFIG_FILE}' and start the service." >&2
            fi
        else
            echo "Error: no single new pre-migration backup could be identified for ${db_path}." >&2
            echo "Error: the 2.0 binary remains installed and the service stays stopped." >&2
            echo "Error: inspect ${db_path} and any stats.db.v*.bak, restore a consistent copy," >&2
            echo "Error: then run '${INSTALL_BIN} db migrate --config ${CONFIG_FILE}' and start the service." >&2
        fi
        exit 1
    fi
}

# A locally built binary can be installed without any network access, in which
# case the version is read from the binary itself.
USE_LOCAL_BINARY=0
if [ "${SITO_INSTALL_LOCAL_BINARY:-0}" = "1" ] && [ -f "target/release/sito" ]; then
    USE_LOCAL_BINARY=1
fi

if [ "${SITO_VERSION}" = "latest" ]; then
    if [ "${USE_LOCAL_BINARY}" -eq 1 ]; then
        LOCAL_VERSION="$(./target/release/sito --version 2>/dev/null | awk '{print $2}' || true)"
        SITO_VERSION="${LOCAL_VERSION:-local}"
    else
        SITO_VERSION="$(resolve_latest_version)"
    fi
fi
SITO_VERSION="${SITO_VERSION#v}"

# Reject characters that could escape the release URL paths.
case "${SITO_VERSION}" in
    ""|*[!0-9A-Za-z._+-]*)
        echo "Error: Invalid release version '${SITO_VERSION}'." >&2
        exit 1
        ;;
esac

# Directory containing this script, when executed from a real file (e.g. an
# extracted release archive). Used to install the packaged systemd unit instead
# of the embedded fallback. Piped execution (`curl | bash`) has no script file
# and uses the fallback.
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)" || SCRIPT_DIR=""
else
    SCRIPT_DIR=""
fi

echo "=================================================="
echo "    sito DNS Server Installer — v${SITO_VERSION}"
echo "=================================================="

# 2. Architecture detection
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    aarch64|arm64)
        TARGET="aarch64-unknown-linux-gnu"
        ;;
    armv7*|armhf)
        TARGET="armv7-unknown-linux-gnueabihf"
        ;;
    *)
        echo "Error: Unsupported CPU architecture: ${ARCH}" >&2
        exit 1
        ;;
esac
echo "Detected architecture: ${ARCH} (target: ${TARGET})"

# 3. Create dedicated system user and group if missing. Test runs are
# unprivileged and use paths owned by the invoking user.
if [ "$(id -u)" -eq 0 ]; then
    if ! getent group sito >/dev/null 2>&1; then
        echo "Creating system group 'sito'..."
        groupadd --system sito
    fi

    if ! id -u sito >/dev/null 2>&1; then
        echo "Creating system user 'sito'..."
        useradd --system -g sito -d "${DATA_DIR}" -s /usr/sbin/nologin sito
    fi
fi

# 4. Create directories
mkdir -p "${CONFIG_DIR}" "${DATA_DIR}"
if [ "$(id -u)" -eq 0 ]; then
    chown -R sito:sito "${CONFIG_DIR}" "${DATA_DIR}"
fi
chmod 750 "${CONFIG_DIR}" "${DATA_DIR}"

# Optional systemd environment file. Create it empty with mode 0600 only when
# it is missing: upgrades must preserve operator-provided values, and the unit
# reads it with `EnvironmentFile=-`, so an absent file is equally valid.
if [ ! -e "${ENV_FILE}" ] && [ ! -L "${ENV_FILE}" ]; then
    (umask 077 && : >"${ENV_FILE}")
    if [ "$(id -u)" -eq 0 ]; then
        chown sito:sito "${ENV_FILE}"
    fi
    chmod 0600 "${ENV_FILE}"
fi

# `--no-migrate` must win over a preserved B3 opt-in. Pin the B3 switch to 0 in
# the unit environment file so a stale `SITO_DB_AUTO_MIGRATE=1` cannot silently
# auto-migrate in the new server after the installer explicitly skipped it.
if [ "${NO_MIGRATE}" -eq 1 ]; then
    echo "SITO_NO_MIGRATE is set; forcing SITO_DB_AUTO_MIGRATE=0 in ${ENV_FILE}."
    if ! set_env_file_value "SITO_DB_AUTO_MIGRATE" "0" "${ENV_FILE}"; then
        echo "Error: failed to disable SITO_DB_AUTO_MIGRATE in ${ENV_FILE}." >&2
        exit 1
    fi
fi

# 5. Detect upgrade vs fresh install and backup existing binary
IS_UPGRADE=0
if [ -x "${INSTALL_BIN}" ]; then
    PREV_VERSION="$("${INSTALL_BIN}" --version 2>/dev/null || true)"
    if [ -n "${PREV_VERSION}" ]; then
        IS_UPGRADE=1
        echo "Detected existing installation: ${PREV_VERSION}"
        echo "Backing up existing binary to ${BACKUP_BIN}..."
        cp -pf "${INSTALL_BIN}" "${BACKUP_BIN}"
        echo "Upgrading sito ${PREV_VERSION} → v${SITO_VERSION}..."
    fi
fi
if [ "${IS_UPGRADE}" -eq 0 ]; then
    echo "Fresh install of sito v${SITO_VERSION}..."
fi

# 6. Obtain and verify binary
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

TARBALL_NAME="sito-v${SITO_VERSION}-${TARGET}.tar.gz"
DOWNLOAD_URL="https://github.com/${REPO}/releases/download/v${SITO_VERSION}/${TARBALL_NAME}"
CHECKSUMS_URL="https://github.com/${REPO}/releases/download/v${SITO_VERSION}/SHA256SUMS"
SIG_NAME="${TARBALL_NAME}.sig"
CERT_NAME="${TARBALL_NAME}.pem"
SIG_URL="https://github.com/${REPO}/releases/download/v${SITO_VERSION}/${SIG_NAME}"
CERT_URL="https://github.com/${REPO}/releases/download/v${SITO_VERSION}/${CERT_NAME}"

download_file() {
    local url="$1"
    local output="$2"
    local max_attempts=3
    local attempt=1
    local delay=2

    while [ "${attempt}" -le "${max_attempts}" ]; do
        echo "Downloading ${url} (attempt ${attempt}/${max_attempts})..."
        if command -v curl >/dev/null 2>&1; then
            if curl -fsSL "${url}" -o "${output}"; then
                return 0
            fi
        elif command -v wget >/dev/null 2>&1; then
            if wget -q "${url}" -O "${output}"; then
                return 0
            fi
        else
            echo "Error: Neither curl nor wget was found on the system." >&2
            exit 1
        fi

        echo "Download attempt ${attempt} failed. Retrying in ${delay}s..." >&2
        sleep "${delay}"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
    done

    echo "Error: Failed to download ${url} after ${max_attempts} attempts." >&2
    return 1
}

# Installs a checksum-verified cosign binary when the host has none. The
# updater requires cosign while server.update_require_signature keeps its
# default (true), so a fresh systemd install must ship the verifier or the
# documented `sito update` command cannot run.
install_cosign_if_missing() {
    if command -v cosign >/dev/null 2>&1; then
        echo "cosign already installed: $(command -v cosign)"
        return 0
    fi

    if [ "${SITO_INSTALL_COSIGN:-1}" != "1" ]; then
        echo "Warning: 'cosign' is not installed and SITO_INSTALL_COSIGN=${SITO_INSTALL_COSIGN:-1}." >&2
        echo "Warning: 'sito update' will refuse to run until cosign is installed or" >&2
        echo "Warning: server.update_require_signature is set to false." >&2
        return 0
    fi

    case "${COSIGN_VERSION}" in
        v[0-9]* ) ;;
        *)
            echo "Error: COSIGN_VERSION must look like v2.6.5 (got '${COSIGN_VERSION}')." >&2
            exit 1
            ;;
    esac
    case "${COSIGN_VERSION}" in
        *[!0-9A-Za-z._-]* )
            echo "Error: Invalid COSIGN_VERSION '${COSIGN_VERSION}'." >&2
            exit 1
            ;;
    esac

    local asset
    case "${TARGET}" in
        x86_64-unknown-linux-gnu)
            asset="cosign-linux-amd64"
            ;;
        aarch64-unknown-linux-gnu)
            asset="cosign-linux-arm64"
            ;;
        armv7-unknown-linux-gnueabihf)
            asset="cosign-linux-arm"
            ;;
        *)
            echo "Error: No cosign release asset for target ${TARGET}." >&2
            exit 1
            ;;
    esac

    local base_url="https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}"
    echo "Installing cosign ${COSIGN_VERSION} (${asset}) for self-update verification..."
    download_file "${base_url}/${asset}" "${TMP_DIR}/${asset}"
    download_file "${base_url}/cosign_checksums.txt" "${TMP_DIR}/cosign_checksums.txt"

    (
        cd "${TMP_DIR}"
        if ! awk -v asset="${asset}" '$2 == asset { found = 1 } END { exit found ? 0 : 1 }' cosign_checksums.txt; then
            echo "Error: cosign checksum entry for ${asset} was not found." >&2
            exit 1
        fi
        if ! awk -v asset="${asset}" '$2 == asset' cosign_checksums.txt | sha256sum -c -; then
            echo "Error: cosign checksum verification failed for ${asset}!" >&2
            exit 1
        fi
    )

    install -m 0755 "${TMP_DIR}/${asset}" "${COSIGN_INSTALL_BIN}"
    if ! printf 'installed by sito installer %s\n' "${SITO_VERSION:-unknown}" >"${COSIGN_MARKER}"; then
        echo "Warning: installed cosign but could not write ${COSIGN_MARKER}." >&2
        echo "Warning: --uninstall will keep ${COSIGN_INSTALL_BIN} because ownership is unproven." >&2
    fi
    echo "Installed cosign to ${COSIGN_INSTALL_BIN}."
}

# Best-effort download of an optional artifact. Unlike download_file it does
# not retry or print noisy progress: a missing signature must fail closed.
try_download_file() {
    local url="$1"
    local output="$2"
    rm -f "${output}"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "${url}" -o "${output}" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -q "${url}" -O "${output}" 2>/dev/null
    else
        return 1
    fi
}

# Support installing a locally built binary only when explicitly requested
# (verification cannot be performed for local builds).
if [ "${USE_LOCAL_BINARY}" -eq 1 ]; then
    echo "Using existing local release binary target/release/sito (verification skipped)..."
    stop_service_for_install
    # Back up only after the service stopped: a running service can still write
    # config.toml, so an earlier copy would capture a half-applied state.
    backup_config_if_present
    install_binary_atomic "target/release/sito"
else
    install_cosign_if_missing

    if [ "${SITO_REQUIRE_SIGNATURE}" = "1" ] && ! command -v cosign >/dev/null 2>&1; then
        echo "Error: release signatures are required but 'cosign' is not installed." >&2
        echo "Install cosign, allow the installer to install it (SITO_INSTALL_COSIGN=1)," >&2
        echo "or opt out explicitly with SITO_REQUIRE_SIGNATURE=0." >&2
        exit 1
    fi

    download_file "${DOWNLOAD_URL}" "${TMP_DIR}/${TARBALL_NAME}"
    download_file "${CHECKSUMS_URL}" "${TMP_DIR}/SHA256SUMS"

    HAVE_SIG=0
    if try_download_file "${SIG_URL}" "${TMP_DIR}/${SIG_NAME}" && \
       try_download_file "${CERT_URL}" "${TMP_DIR}/${CERT_NAME}"; then
        HAVE_SIG=1
    fi

    if [ "${SITO_REQUIRE_SIGNATURE}" = "1" ] && [ "${HAVE_SIG}" -eq 0 ]; then
        echo "Error: release signatures are required but ${SIG_NAME} and/or ${CERT_NAME}" >&2
        echo "were not found for v${SITO_VERSION}." >&2
        echo "Refusing to install from a release channel without cosign assets." >&2
        echo "Set SITO_REQUIRE_SIGNATURE=0 only if you intentionally accept SHA-256-only integrity." >&2
        exit 1
    fi

    if [ "${HAVE_SIG}" -eq 1 ] && command -v cosign >/dev/null 2>&1; then
        echo "Verifying cosign keyless signature..."
        if cosign verify-blob \
            --certificate "${TMP_DIR}/${CERT_NAME}" \
            --signature "${TMP_DIR}/${SIG_NAME}" \
            --certificate-identity-regexp "^https://github.com/${REPO}/\.github/workflows/release\.yml@refs/tags/.*$" \
            --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
            "${TMP_DIR}/${TARBALL_NAME}"; then
            echo "Cosign keyless signature verified successfully."
        else
            echo "Error: Cosign signature verification failed for ${TARBALL_NAME}!" >&2
            exit 1
        fi
    else
        if [ "${HAVE_SIG}" -eq 0 ]; then
            echo "Warning: SITO_REQUIRE_SIGNATURE=0: no cosign signature artifacts found for release v${SITO_VERSION}." >&2
            echo "Warning: Relying solely on SHA-256 checksum verification." >&2
        elif ! command -v cosign >/dev/null 2>&1; then
            echo "Warning: SITO_REQUIRE_SIGNATURE=0: release ships cosign signatures, but 'cosign' is not installed." >&2
            echo "Warning: Relying solely on SHA-256 checksum verification." >&2
            echo "Warning: 'sito update' will refuse to run until cosign is installed or" >&2
            echo "Warning: server.update_require_signature is set to false." >&2
        fi
    fi

    echo "Verifying SHA256 checksum..."
    (
        cd "${TMP_DIR}"
        if ! grep -F "${TARBALL_NAME}" SHA256SUMS >/dev/null 2>&1; then
            echo "Error: Checksum entry for ${TARBALL_NAME} was not found in SHA256SUMS." >&2
            exit 1
        fi

        if ! grep -F "${TARBALL_NAME}" SHA256SUMS | sha256sum -c -; then
            echo "Error: SHA256 checksum verification failed for ${TARBALL_NAME}!" >&2
            echo "The downloaded archive does not match the published release checksum." >&2
            echo "This could indicate a corrupted download or security tampering." >&2
            exit 1
        fi
    )

    # The release archive contains a top-level directory; strip it so the binary
    # lands directly in TMP_DIR.
    tar -xzf "${TMP_DIR}/${TARBALL_NAME}" --strip-components=1 -C "${TMP_DIR}"
    if [ ! -f "${TMP_DIR}/sito" ]; then
        echo "Error: 'sito' binary not found inside ${TARBALL_NAME}." >&2
        exit 1
    fi
    stop_service_for_install
    # Back up only after the service stopped: a running service can still write
    # config.toml, so an earlier copy would capture a half-applied state.
    backup_config_if_present
    install_binary_atomic "${TMP_DIR}/sito"
fi

if [ -f "${INSTALL_BIN}" ]; then
    apply_capabilities
fi

# 6b. Migrate an existing v1 config (upgrade, reinstall or fresh install with a
# preserved config) before the stats database migration/start. The config step
# runs even without systemd so a supervised deployment is left ready; the
# database step needs the new binary's service sequencing and only runs in the
# systemd branch.
migrate_config_before_start
if have_systemctl; then
    migrate_database_before_start
elif [ "${IS_UPGRADE}" -eq 1 ]; then
    echo "Notice: systemd is unavailable, so the service was not started." >&2
    echo "Notice: run '${INSTALL_BIN} db migrate --config ${CONFIG_FILE}' manually before starting the new binary." >&2
fi

# 7. Install systemd service. Prefer the unit shipped in the release archive
# (contrib/systemd/sito.service) so it cannot drift from the source of truth;
# fall back to the embedded copy below when running via `curl | bash`.
if have_systemctl; then
    UNIT_SRC=""
    if [ -n "${SCRIPT_DIR}" ]; then
        for candidate in "${SCRIPT_DIR}/systemd/sito.service" "${SCRIPT_DIR}/contrib/systemd/sito.service"; do
            if [ -f "${candidate}" ]; then
                UNIT_SRC="${candidate}"
                break
            fi
        done
    fi

    mkdir -p "$(dirname -- "${SERVICE_PATH}")"
    if [ -n "${UNIT_SRC}" ]; then
        echo "Installing packaged systemd service unit from ${UNIT_SRC}..."
        install -m 0644 "${UNIT_SRC}" "${SERVICE_PATH}"
    else
        echo "Installing embedded systemd service unit to ${SERVICE_PATH}..."
        cat > "${SERVICE_PATH}" << 'EOF'
[Unit]
Description=sito high-performance filtering DNS server
Documentation=https://github.com/kubaeror/sito-dns
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=sito
Group=sito
ExecStart=/usr/local/bin/sito --config /etc/sito/config.toml
# Optional environment overrides (for example RUST_LOG). The leading '-' keeps
# the unit valid when the file is absent; the installer creates it mode 0600.
EnvironmentFile=-/etc/sito/sito.env
# The service runs unprivileged with ProtectSystem=strict, so in-app updates
# cannot replace the binary in /usr/local/bin. Updates must be applied as root
# while the service is stopped: sudo systemctl stop sito && sudo sito update
# (or re-run this installer). The installer also installs cosign because
# server.update_require_signature defaults to true. See docs/installation.md
# "Updating sito".
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectProc=invisible
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallFilter=@system-service
SystemCallArchitectures=native
UMask=0077
PrivateTmp=true
ReadWritePaths=/var/lib/sito /etc/sito
LimitNOFILE=1048576
Restart=on-failure
RestartSec=2s
TimeoutStopSec=180

[Install]
WantedBy=multi-user.target
EOF
    fi

    run_systemctl daemon-reload
    run_systemctl enable sito || true
    echo "Starting sito service..."
    run_systemctl start sito || true

    # Post-install health check. The systemd service and the DNS listener are
    # the primary checks; the HTTP probe is advisory because the web UI can be
    # disabled (`web.enabled = false`) or bound to a non-loopback address.
    echo "Performing post-install health check..."
    sleep 2

    # Prints "dns_port|web_enabled|web_bind|web_port" for the [dns]/[web]
    # sections, with the documented defaults when a key or file is missing.
    read_service_config() {
        awk '
            function strip(line) {
                sub(/#.*/, "", line)
                return line
            }
            function value(line) {
                sub(/^[^=]*=[[:space:]]*/, "", line)
                gsub(/["[:space:]]/, "", line)
                return line
            }
            /^\[dns\][[:space:]]*(#.*)?$/ { section="dns"; next }
            /^\[web\][[:space:]]*(#.*)?$/ { section="web"; next }
            /^\[/ { section="" }
            section == "dns" && strip($0) ~ /^[[:space:]]*port[[:space:]]*=/ {
                dns_port=value(strip($0))
            }
            section == "web" && strip($0) ~ /^[[:space:]]*enabled[[:space:]]*=/ {
                web_enabled=value(strip($0))
            }
            section == "web" && strip($0) ~ /^[[:space:]]*bind[[:space:]]*=/ {
                web_bind=value(strip($0))
            }
            section == "web" && strip($0) ~ /^[[:space:]]*port[[:space:]]*=/ {
                web_port=value(strip($0))
            }
            END {
                if (dns_port == "") dns_port=53
                if (web_enabled == "") web_enabled="true"
                if (web_bind == "") web_bind="0.0.0.0"
                if (web_port == "") web_port=8080
                print dns_port "|" web_enabled "|" web_bind "|" web_port
            }
        ' "$1"
    }

    DNS_PORT=53
    WEB_ENABLED="true"
    WEB_BIND="0.0.0.0"
    CONFIG_WEB_PORT=""
    if [ -f "${CONFIG_FILE}" ]; then
        IFS='|' read -r DNS_PORT WEB_ENABLED WEB_BIND CONFIG_WEB_PORT <<< "$(read_service_config "${CONFIG_FILE}")"
    fi
    WEB_PORT="${SITO_WEB_PORT:-${CONFIG_WEB_PORT:-8080}}"

    HEALTH_OK=1
    if ! run_systemctl is-active --quiet sito 2>/dev/null; then
        HEALTH_OK=0
        echo "Error: sito service failed to start or is not active!" >&2
    fi

    # DNS port check (primary): a config file means setup is complete and the
    # DNS listeners must be up. Fresh installs have no config yet - listeners
    # start after the wizard - so the check is skipped there.
    if [ -f "${CONFIG_FILE}" ] && [ "${DNS_PORT}" != "0" ]; then
        if command -v ss >/dev/null 2>&1; then
            # Capture the listener rows instead of piping into `grep -q`:
            # with `set -o pipefail`, grep exiting early can make the pipeline
            # fail even when the port is bound (SIGPIPE on ss).
            DNS_UDP_LISTENERS="$(ss -H -lun "sport = :${DNS_PORT}" 2>/dev/null || true)"
            DNS_TCP_LISTENERS="$(ss -H -ltn "sport = :${DNS_PORT}" 2>/dev/null || true)"
            if [ -z "${DNS_UDP_LISTENERS}" ] || [ -z "${DNS_TCP_LISTENERS}" ]; then
                HEALTH_OK=0
                echo "Error: sito is not listening on DNS port ${DNS_PORT} (UDP/TCP)!" >&2
            fi
        else
            echo "Notice: 'ss' not found; skipping the DNS port check." >&2
        fi
    fi

    # HTTP probe (advisory only): probe the configured bind, mapping wildcard
    # addresses to loopback because the unspecified address is not routable.
    if [ "${WEB_ENABLED}" = "false" ]; then
        echo "Notice: web UI is disabled (web.enabled = false); skipping the HTTP probe."
    elif command -v curl >/dev/null 2>&1; then
        case "${WEB_BIND}" in
            0.0.0.0) WEB_PROBE_HOST="127.0.0.1" ;;
            ::) WEB_PROBE_HOST="[::1]" ;;
            *:*) WEB_PROBE_HOST="[${WEB_BIND}]" ;;
            *) WEB_PROBE_HOST="${WEB_BIND}" ;;
        esac
        if ! curl -fsS "http://${WEB_PROBE_HOST}:${WEB_PORT}/" >/dev/null 2>&1 && \
           ! curl -fsS "http://${WEB_PROBE_HOST}:${WEB_PORT}/wizard" >/dev/null 2>&1; then
            echo "Warning: sito web server did not respond on http://${WEB_PROBE_HOST}:${WEB_PORT} (web.enabled=${WEB_ENABLED}, web.bind=${WEB_BIND})." >&2
            echo "Warning: DNS service checks passed; verify the web bind/port if the panel is needed." >&2
        fi
    else
        echo "Notice: curl not found; skipping the HTTP probe." >&2
    fi

    if [ "${HEALTH_OK}" -eq 0 ]; then
        echo "==================================================" >&2
        echo "Service startup diagnostics (journalctl -u sito):" >&2
        echo "==================================================" >&2
        journalctl -u sito -n 50 --no-pager >&2 || true
        echo "" >&2
        echo "Troubleshooting hints:" >&2
        echo " - Check if port ${DNS_PORT} or port ${WEB_PORT} is already in use: ss -tulpn | grep -E ':(${DNS_PORT}|${WEB_PORT})'" >&2
        echo " - Check system logs: journalctl -u sito -e" >&2
        echo " - Restoring previous binary and configuration backup (if present)..." >&2
        if ! rollback_install; then
            echo "Error: rollback did not complete cleanly; inspect the service manually." >&2
        fi
        exit 1
    else
        echo "sito service is active and responding."
    fi
else
    echo "Warning: systemd is not available (systemctl not found); no service unit was" >&2
    echo "Warning: installed and sito was not started. The binary is at ${INSTALL_BIN}." >&2
    echo "Warning: supervise it with your init system, or install systemd and re-run this" >&2
    echo "Warning: installer. Use SITO_SYSTEMCTL=<path> to point at a non-standard systemctl." >&2
fi

INSTALL_COMMITTED=1

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "localhost")"
if [ -z "${HOST_IP}" ]; then
    HOST_IP="localhost"
fi

echo ""
echo "=================================================="
echo " sito v${SITO_VERSION} installed successfully!"
echo ""
echo " Complete First-Time Setup:"
echo "   Open http://${HOST_IP}:8080 from the server or your LAN (1.9.x default)."
echo "   A 2.0 config-v2 install binds the admin UI to 127.0.0.1; use the SSH"
echo "   tunnel below instead of the LAN address."
echo "   The admin UI is plain HTTP. Do not expose port 8080 to the internet."
echo ""
echo " Firewall guidance (LAN-only by default):"
echo "   sito binds DNS on all interfaces. The 1.9.x admin default is"
echo "   0.0.0.0:8080; 2.0 config-v2 defaults to 127.0.0.1."
echo "   Allow only your LAN; replace 192.168.0.0/24 with your subnet."
echo "   UFW (allow SSH first so a remote session survives enabling the firewall):"
echo "     ufw allow OpenSSH"
echo "     ufw default deny incoming"
echo "     ufw allow from 192.168.0.0/24 to any port 53 proto udp comment 'sito DNS (UDP, LAN)'"
echo "     ufw allow from 192.168.0.0/24 to any port 53 proto tcp comment 'sito DNS (TCP, LAN)'"
echo "   firewalld:"
echo "     firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.0.0/24\" port port=\"53\" protocol=\"udp\" accept'"
echo "     firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"192.168.0.0/24\" port port=\"53\" protocol=\"tcp\" accept'"
echo "     firewall-cmd --reload"
echo "   The rules above do not open 8080. After 'ufw enable', use the SSH"
echo "   tunnel below, or add this temporary LAN-only rule for setup and"
echo "   remove it once setup is complete:"
echo "     ufw allow from 192.168.0.0/24 to any port 8080 proto tcp"
echo "   Admin access: do not open 8080 publicly. Use an SSH tunnel:"
echo "     ssh -L 8080:127.0.0.1:8080 user@server"
echo "   then browse http://127.0.0.1:8080. For remote access, put a"
echo "   reverse proxy with TLS in front and set web.bind = \"127.0.0.1\"."
echo "   DoT/DoH/DoH3 (853/443) are optional; if enabled, restrict them"
echo "   to the clients that need them instead of opening them to everyone."
echo ""
echo " Service Management:"
echo "   Status:  systemctl status sito"
echo "   Logs:    journalctl -u sito -f"
echo "   Restart: systemctl restart sito"
echo "=================================================="
