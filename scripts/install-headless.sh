#!/bin/sh
# Online POSIX installer for Waldo Headless (No-GUI MCP Server & Worker Node CLI)
# Supports Linux (x86_64, aarch64/arm64) and macOS (aarch64/arm64, x86_64).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --gui
#   curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --dir /usr/local/bin
#   curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sudo sh -s -- --systemd

set -eu

REPO="${WALDO_GITHUB_REPO:-izhimu/Waldo}"
GITHUB_BASE="${WALDO_GITHUB_URL:-https://github.com}"
GITHUB_API_BASE="${WALDO_GITHUB_API_URL:-https://api.github.com}"
REQUESTED_VERSION="${WALDO_VERSION:-}"
INSTALL_DIR="${WALDO_INSTALL_DIR:-}"
EXPLICIT_INSTALL_DIR=0
if [ -n "$INSTALL_DIR" ]; then
    EXPLICIT_INSTALL_DIR=1
fi
VERIFY_CHECKSUM=1
FROM_SOURCE=0
INSTALL_GUI=0
INSTALL_SYSTEMD=0
SYSTEMD_SERVICE="waldo"
SYSTEMD_UNIT_OVERRIDE="${WALDO_SYSTEMD_UNIT_PATH:-}"
SYSTEMD_USER="$(id -un)"
SYSTEMD_HOME="${HOME:-}"
SYSTEMD_CONFIG=""
SYSTEMD_WORKSPACE=""
SERVICE_BIN=""

usage() {
    cat <<'EOF'
Install Waldo on Linux or macOS (defaults to zero-GUI Headless edition; pass --gui to install/upgrade to full Desktop GUI)

Options:
      --gui               Install or upgrade to the full GPUI Desktop GUI edition (includes all headless CLI commands)
      --headless          Install the zero-GUI-dependency Headless edition (default)
      --systemd           Linux root install: run waldo.service as the current user with its existing config
  -d, --dir <DIR>         Target CLI directory (default: /usr/local/bin as root, ~/.local/bin otherwise)
  -v, --version <TAG>     Release tag to install (e.g. v0.1.6; default: latest stable release)
      --from-source       Build and install via `cargo install`
      --no-verify         Skip SHA-256 digest verification
  -h, --help              Show this help message

Environment overrides:
  WALDO_INSTALL_DIR       Same as --dir
  WALDO_VERSION           Same as --version
  GITHUB_TOKEN            Optional GitHub token to avoid API rate limits
EOF
}

log_info() {
    printf '[waldo-install] %s\n' "$*"
}

log_err() {
    printf '[waldo-install] ERROR: %s\n' "$*" >&2
}

log_warn() {
    printf '[waldo-install] WARNING: %s\n' "$*" >&2
}

# Parse the effective executable path from ExecStart= directives on standard input.
parse_systemd_exec_start() {
    awk '
    BEGIN { in_service = 0; exe = "" }
    /^[[:space:]]*#/ || /^[[:space:]]*;/ { next }
    /^[[:space:]]*\[/ {
        line = $0
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        in_service = (line == "[Service]")
        next
    }
    in_service && /^[[:space:]]*ExecStart[[:space:]]*=/ {
        val = $0
        sub(/^[[:space:]]*ExecStart[[:space:]]*=[[:space:]]*/, "", val)
        if (val == "") {
            exe = ""
            next
        }
        while (val ~ /^[-@:+!]/) {
            val = substr(val, 2)
        }
        gsub(/^[[:space:]]+/, "", val)
        if (substr(val, 1, 1) == "\"") {
            rest = substr(val, 2)
            idx = index(rest, "\"")
            if (idx > 1) exe = substr(rest, 1, idx - 1)
        } else if (substr(val, 1, 1) == "\047") {
            rest = substr(val, 2)
            idx = index(rest, "\047")
            if (idx > 1) exe = substr(rest, 1, idx - 1)
        } else {
            sub(/[[:space:]].*$/, "", val)
            if (val != "") exe = val
        }
    }
    END { if (exe != "") print exe }
    ' 2>/dev/null
}

detect_systemd_service_bin() {
    if [ -n "$SYSTEMD_UNIT_OVERRIDE" ]; then
        if [ -f "$SYSTEMD_UNIT_OVERRIDE" ]; then
            parse_systemd_exec_start < "$SYSTEMD_UNIT_OVERRIDE"
        fi
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1; then
        if unit_content="$(systemctl --no-pager cat "${SYSTEMD_SERVICE}.service" </dev/null 2>/dev/null)"; then
            printf '%s\n' "$unit_content" | parse_systemd_exec_start
            return 0
        fi
    fi

    unit_file=""
    if [ -f "/etc/systemd/system/${SYSTEMD_SERVICE}.service" ]; then
        unit_file="/etc/systemd/system/${SYSTEMD_SERVICE}.service"
    elif [ -f "/usr/lib/systemd/system/${SYSTEMD_SERVICE}.service" ]; then
        unit_file="/usr/lib/systemd/system/${SYSTEMD_SERVICE}.service"
    elif [ -f "/lib/systemd/system/${SYSTEMD_SERVICE}.service" ]; then
        unit_file="/lib/systemd/system/${SYSTEMD_SERVICE}.service"
    fi
    [ -n "$unit_file" ] || return 0
    parse_systemd_exec_start < "$unit_file"
}

paths_refer_to_same_file() {
    [ "$1" = "$2" ] && return 0
    [ -e "$1" ] && [ -e "$2" ] && [ "$1" -ef "$2" ]
}

strip_trailing_slash() {
    case "$1" in
        /) printf '/' ;;
        */) printf '%s' "${1%/}" ;;
        *) printf '%s' "$1" ;;
    esac
}

setup_systemd() {
    log_info "Configuring ${SYSTEMD_SERVICE}.service to run as $SYSTEMD_USER..."
    mkdir -p "${SYSTEMD_HOME}/.config/waldo" "$SYSTEMD_WORKSPACE"
    chown "$SYSTEMD_USER" "${SYSTEMD_HOME}/.config/waldo" "$SYSTEMD_WORKSPACE"
    chmod 700 "${SYSTEMD_HOME}/.config/waldo" "$SYSTEMD_WORKSPACE"

    if [ ! -f "$SYSTEMD_CONFIG" ]; then
        log_info "Creating service configuration at $SYSTEMD_CONFIG..."
        "${INSTALL_DIR}/waldo" init --output "$SYSTEMD_CONFIG"
        cat >> "$SYSTEMD_CONFIG" <<EOF

[[workspaces]]
id = "workspace"
alias = "Workspace"
path = "$SYSTEMD_WORKSPACE"
mode = "workspace-write"
require_git_repo_for_write = true
EOF
    else
        log_info "Preserving existing service configuration at $SYSTEMD_CONFIG."
    fi
    chown "$SYSTEMD_USER" "$SYSTEMD_CONFIG"
    if [ -f "${SYSTEMD_HOME}/.config/waldo/secrets.json" ]; then
        chown "$SYSTEMD_USER" "${SYSTEMD_HOME}/.config/waldo/secrets.json"
    fi

    if ! "${INSTALL_DIR}/waldo" check --config "$SYSTEMD_CONFIG" >/dev/null; then
        log_err "Service configuration check failed: $SYSTEMD_CONFIG"
        exit 1
    fi

    log_info "Installing ${SYSTEMD_SERVICE}.service..."
    cat > "/etc/systemd/system/${SYSTEMD_SERVICE}.service" <<EOF
[Unit]
Description=Waldo Headless MCP Server
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=${SYSTEMD_USER}
WorkingDirectory=${SYSTEMD_HOME}
Environment=HOME=${SYSTEMD_HOME}
Environment=XDG_CONFIG_HOME=${SYSTEMD_HOME}/.config
Environment=XDG_DATA_HOME=${SYSTEMD_HOME}/.local/share
Environment=RUST_LOG=info
ExecStart=${INSTALL_DIR}/waldo serve --config ${SYSTEMD_CONFIG} --transport http
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SYSTEMD_SERVICE}

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "/etc/systemd/system/${SYSTEMD_SERVICE}.service"

    systemctl daemon-reload
    systemctl enable "${SYSTEMD_SERVICE}.service"
    if ! systemctl restart "${SYSTEMD_SERVICE}.service"; then
        log_err "Failed to start ${SYSTEMD_SERVICE}.service; inspect: journalctl -u ${SYSTEMD_SERVICE} -n 50"
        exit 1
    fi
    log_info "Enabled and started ${SYSTEMD_SERVICE}.service (config: $SYSTEMD_CONFIG)."
}

while [ $# -gt 0 ]; do
    case "$1" in
        -d|--dir)
            [ $# -ge 2 ] || { log_err "Missing directory argument for $1"; exit 1; }
            INSTALL_DIR="$2"
            EXPLICIT_INSTALL_DIR=1
            shift 2
            ;;
        -v|--version)
            [ $# -ge 2 ] || { log_err "Missing version argument for $1"; exit 1; }
            REQUESTED_VERSION="$2"
            shift 2
            ;;
        --gui)
            INSTALL_GUI=1
            shift
            ;;
        --headless)
            INSTALL_GUI=0
            shift
            ;;
        --systemd)
            INSTALL_SYSTEMD=1
            shift
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        --no-verify)
            VERIFY_CHECKSUM=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_err "Unknown option: $1 (pass --help for usage)"
            exit 1
            ;;
    esac
done

if [ "$FROM_SOURCE" -eq 1 ] && [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    log_err "--systemd currently requires a prebuilt release; omit --from-source."
    exit 1
fi

if [ "$FROM_SOURCE" -eq 1 ]; then
    command -v cargo >/dev/null 2>&1 || {
        log_err "cargo is not installed. Install Rust via https://rustup.rs first."
        exit 1
    }
    CARGO_FEAT_ARG="--no-default-features"
    EDITION_LABEL="Headless (--no-default-features)"
    if [ "$INSTALL_GUI" -eq 1 ]; then
        CARGO_FEAT_ARG=""
        EDITION_LABEL="Full Desktop GUI (includes headless CLI)"
    fi
    log_info "Building and installing Waldo ${EDITION_LABEL} from source..."
    if [ -n "$REQUESTED_VERSION" ]; then
        case "$REQUESTED_VERSION" in
            v*) TAG="$REQUESTED_VERSION" ;;
            *)  TAG="v$REQUESTED_VERSION" ;;
        esac
        # shellcheck disable=SC2086
        cargo install --git "${GITHUB_BASE}/${REPO}.git" --tag "$TAG" $CARGO_FEAT_ARG
    else
        # shellcheck disable=SC2086
        cargo install --git "${GITHUB_BASE}/${REPO}.git" $CARGO_FEAT_ARG
    fi
    exit 0
fi

command -v curl >/dev/null 2>&1 || { log_err "'curl' is required to download Waldo."; exit 1; }
command -v tar >/dev/null 2>&1 || { log_err "'tar' is required to extract Waldo."; exit 1; }

RAW_OS="$(uname -s)"
case "$RAW_OS" in
    Linux)  OS="linux" ;;
    Darwin) OS="macos" ;;
    *)
        log_err "Unsupported operating system '$RAW_OS' (supported: Linux, macOS)."
        exit 1
        ;;
esac

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    [ "$OS" = "linux" ] || {
        log_err "--systemd is only supported on Linux."
        exit 1
    }
    [ "$(id -u)" -eq 0 ] || {
        log_err "--systemd requires root; run: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install-headless.sh | sudo sh -s -- --systemd"
        exit 1
    }
    command -v systemctl >/dev/null 2>&1 || {
        log_err "--systemd requires systemctl."
        exit 1
    }
    if command -v getent >/dev/null 2>&1; then
        SYSTEMD_HOME="$(getent passwd "$SYSTEMD_USER" | cut -d: -f6)"
    fi
    [ -n "$SYSTEMD_HOME" ] || SYSTEMD_HOME="${HOME:-}"
    [ -n "$SYSTEMD_HOME" ] || {
        log_err "--systemd requires HOME to be set for the current user ($SYSTEMD_USER)."
        exit 1
    }
    case "$SYSTEMD_HOME" in
        /*) ;;
        *)
            log_err "--systemd requires an absolute home directory; got '$SYSTEMD_HOME'."
            exit 1
            ;;
    esac
    SYSTEMD_CONFIG="${SYSTEMD_HOME}/.config/waldo/waldo.toml"
    SYSTEMD_WORKSPACE="${SYSTEMD_HOME}/.local/share/waldo/workspace"
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
    x86_64|amd64)   ARCH="x86_64" ;;
    aarch64|arm64)  ARCH="aarch64" ;;
    *)
        log_err "Unsupported CPU architecture '$RAW_ARCH' (supported: x86_64, aarch64/arm64)."
        exit 1
        ;;
esac

if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        INSTALL_DIR="/usr/local/bin"
    else
        [ -n "${HOME:-}" ] || { log_err "HOME is not set; pass --dir <DIR> explicitly."; exit 1; }
        INSTALL_DIR="${HOME}/.local/bin"
    fi
fi
INSTALL_DIR="$(strip_trailing_slash "$INSTALL_DIR")"

if [ "$OS" = "linux" ]; then
    SERVICE_BIN="$(detect_systemd_service_bin)"
    TARGET_BIN="${INSTALL_DIR}/waldo"
    if [ -n "$SERVICE_BIN" ] && ! paths_refer_to_same_file "$TARGET_BIN" "$SERVICE_BIN"; then
        if [ "$EXPLICIT_INSTALL_DIR" -eq 0 ]; then
            if [ "$(id -u)" -eq 0 ]; then
                case "$SERVICE_BIN" in
                    /waldo|/*/waldo)
                        INSTALL_DIR="$(strip_trailing_slash "$(dirname "$SERVICE_BIN")")"
                        TARGET_BIN="${INSTALL_DIR}/waldo"
                        log_info "Detected ${SYSTEMD_SERVICE}.service using ${SERVICE_BIN}; installing to ${INSTALL_DIR} to update it in place."
                        ;;
                    *)
                        log_err "Cannot derive a waldo install directory from ${SYSTEMD_SERVICE}.service executable ${SERVICE_BIN}."
                        log_err "Update that executable directly, or pass --dir explicitly to install a separate copy."
                        exit 1
                        ;;
                esac
            else
                log_err "Detected ${SYSTEMD_SERVICE}.service configured to run ${SERVICE_BIN}."
                log_err "Installing as non-root into ${TARGET_BIN} would create a shadow binary and leave ${SYSTEMD_SERVICE}.service on the old version."
                log_err "Upgrade the systemd service instead:"
                log_err "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install-headless.sh | sudo sh -s -- --systemd"
                log_err "Or upgrade in place:"
                log_err "  sudo ${SERVICE_BIN} update --yes"
                log_err "(Pass --dir ${INSTALL_DIR} explicitly if you intentionally want a separate user-local copy.)"
                exit 1
            fi
        else
            log_warn "${SYSTEMD_SERVICE}.service is configured to run ${SERVICE_BIN}, not ${TARGET_BIN}."
            log_warn "This install will NOT update ${SYSTEMD_SERVICE}.service."
        fi
    elif [ "$(id -u)" -ne 0 ] && [ "$EXPLICIT_INSTALL_DIR" -eq 0 ] && [ -x "/usr/local/bin/waldo" ] && [ "$TARGET_BIN" != "/usr/local/bin/waldo" ]; then
        log_warn "A system-wide Waldo binary already exists at /usr/local/bin/waldo."
        log_warn "Installing into ${TARGET_BIN} will create a second copy that shadows /usr/local/bin/waldo in PATH."
        log_warn "To upgrade /usr/local/bin/waldo instead, re-run with sudo."
    fi
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    case "$INSTALL_DIR" in
        *[!A-Za-z0-9_./-]*)
            log_err "--systemd requires an install directory containing only letters, digits, '_', '.', '/', and '-'."
            exit 1
            ;;
    esac
    case "$SYSTEMD_HOME" in
        *[!A-Za-z0-9_./-]*)
            log_err "--systemd requires a home directory containing only letters, digits, '_', '.', '/', and '-'."
            exit 1
            ;;
    esac
fi

umask 077
TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t waldo-install)"
cleanup() {
    rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT INT TERM HUP

fetch_api_json() {
    api_url="$1"
    out_file="$2"
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        curl -fsSL \
            -H "Accept: application/vnd.github+json" \
            -H "Authorization: Bearer ${GITHUB_TOKEN}" \
            "$api_url" -o "$out_file" 2>/dev/null
    else
        curl -fsSL \
            -H "Accept: application/vnd.github+json" \
            "$api_url" -o "$out_file" 2>/dev/null
    fi
}

extract_tag_from_json() {
    tr '\n\r\t' '   ' < "$1" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

# Brace-depth-aware JSON asset SHA-256 extractor: handles both pretty-printed and single-line
# minified GitHub Releases JSON, nested `uploader: {...}` objects, and any key ordering.
extract_asset_sha256_from_json() {
    json_file="$1"
    target_name="$2"
    tr '\n\r\t' '   ' < "$json_file" | awk -v target="$target_name" '
    {
        s = $0
        pos = index(s, "\"assets\"")
        if (pos == 0) exit
        s = substr(s, pos + 8)
        br = index(s, "[")
        if (br == 0) exit
        s = substr(s, br + 1)

        depth = 0
        in_str = 0
        esc = 0
        obj = ""
        n = length(s)
        for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (in_str) {
                if (depth == 1) obj = obj c
                if (esc) { esc = 0 }
                else if (c == "\\") { esc = 1 }
                else if (c == "\"") { in_str = 0 }
            } else {
                if (c == "\"") {
                    in_str = 1
                    if (depth == 1) obj = obj c
                } else if (c == "{") {
                    depth++
                    if (depth == 1) obj = ""
                } else if (c == "}") {
                    if (depth == 1) {
                        gsub(/[[:space:]]+/, "", obj)
                        if (index(obj, "\"name\":\"" target "\"") > 0) {
                            dpos = index(obj, "\"digest\":\"sha256:")
                            if (dpos > 0) {
                                rest = substr(obj, dpos + 17, 64)
                                if (length(rest) == 64) print tolower(rest)
                            }
                            exit
                        }
                        obj = ""
                    }
                    depth--
                } else if (c == "]" && depth == 0) {
                    exit
                } else if (depth == 1) {
                    obj = obj c
                }
            }
        }
    }'
}

compute_sha256() {
    target_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target_file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$target_file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$target_file" | awk '{print tolower($NF)}'
    else
        return 1
    fi
}

META_JSON="$TMP_DIR/release.json"
HAS_META=0

if [ -n "$REQUESTED_VERSION" ]; then
    case "$REQUESTED_VERSION" in
        v*) TAG="$REQUESTED_VERSION" ;;
        *)  TAG="v$REQUESTED_VERSION" ;;
    esac
    if fetch_api_json "${GITHUB_API_BASE}/repos/${REPO}/releases/tags/${TAG}" "$META_JSON"; then
        HAS_META=1
    fi
else
    if fetch_api_json "${GITHUB_API_BASE}/repos/${REPO}/releases/latest" "$META_JSON"; then
        HAS_META=1
        TAG="$(extract_tag_from_json "$META_JSON")"
    fi
    if [ -z "${TAG:-}" ]; then
        # Fallback to GitHub HTML redirect when anonymous API rate limit is reached
        EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${GITHUB_BASE}/${REPO}/releases/latest")"
        TAG="$(basename "$EFFECTIVE_URL")"
    fi
fi

case "${TAG:-}" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *)
        log_err "Failed to resolve valid release tag from ${REPO} (got '${TAG:-empty}')."
        exit 1
        ;;
esac

VER="${TAG#v}"
if [ "$INSTALL_GUI" -eq 1 ]; then
    if [ "$OS" = "macos" ]; then
        BUNDLE="waldo-${VER}-macos-${ARCH}"
        ARCHIVE="${BUNDLE}.dmg"
    else
        BUNDLE="waldo-${VER}-${OS}-${ARCH}"
        ARCHIVE="${BUNDLE}.tar.gz"
    fi
else
    BUNDLE="waldo-${VER}-${OS}-${ARCH}-headless"
    ARCHIVE="${BUNDLE}.tar.gz"
fi
DOWNLOAD_URL="${GITHUB_BASE}/${REPO}/releases/download/${TAG}/${ARCHIVE}"
ARCHIVE_PATH="$TMP_DIR/$ARCHIVE"

log_info "Downloading ${ARCHIVE} (${TAG})..."
if ! curl -fsSL --retry 2 --connect-timeout 15 "$DOWNLOAD_URL" -o "$ARCHIVE_PATH"; then
    log_err "Could not download ${DOWNLOAD_URL}."
    if [ "$INSTALL_GUI" -eq 0 ]; then
        log_err "If ${TAG} predates prebuilt headless archives, install from source with:"
        log_err "  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/scripts/install-headless.sh | sh -s -- --from-source"
    fi
    exit 1
fi

if [ "$VERIFY_CHECKSUM" -eq 1 ] && [ "$HAS_META" -eq 1 ]; then
    EXPECTED_SHA="$(extract_asset_sha256_from_json "$META_JSON" "$ARCHIVE")"
    if [ -n "$EXPECTED_SHA" ]; then
        if ACTUAL_SHA="$(compute_sha256 "$ARCHIVE_PATH")"; then
            if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
                log_err "SHA-256 checksum mismatch for ${ARCHIVE}!"
                log_err "  Expected: ${EXPECTED_SHA}"
                log_err "  Actual  : ${ACTUAL_SHA}"
                exit 1
            fi
            log_info "Verified SHA-256 digest (${ACTUAL_SHA})."
        else
            log_info "Warning: sha256sum/shasum not found; skipping SHA-256 check."
        fi
    fi
fi

mkdir -p "$INSTALL_DIR"

if [ "$INSTALL_GUI" -eq 1 ] && [ "$OS" = "macos" ]; then
    MOUNT_DIR="$TMP_DIR/dmg_mount"
    mkdir -p "$MOUNT_DIR"
    hdiutil attach -quiet -readonly -nobrowse -mountpoint "$MOUNT_DIR" "$ARCHIVE_PATH"
    if [ -w "/Applications" ]; then
        APP_DEST="/Applications/Waldo.app"
    else
        mkdir -p "${HOME}/Applications"
        APP_DEST="${HOME}/Applications/Waldo.app"
    fi
    rm -rf -- "$APP_DEST"
    cp -R "${MOUNT_DIR}/Waldo.app" "$APP_DEST"
    hdiutil detach -quiet "$MOUNT_DIR" || true
    # Replace any previous headless binary in INSTALL_DIR with a symlink to Waldo.app's unified GUI+CLI binary
    ln -sf "${APP_DEST}/Contents/MacOS/waldo" "${INSTALL_DIR}/waldo"
    INSTALLED_VER="$("${INSTALL_DIR}/waldo" --version)"
    log_info "Installed Waldo Desktop (${INSTALLED_VER}) -> ${APP_DEST} (CLI linked at ${INSTALL_DIR}/waldo)"
else
    tar -xzf "$ARCHIVE_PATH" -C "$TMP_DIR" "${BUNDLE}/waldo"
    EXTRACTED_BIN="${TMP_DIR}/${BUNDLE}/waldo"
    if [ ! -f "$EXTRACTED_BIN" ]; then
        log_err "Extracted archive did not contain ${BUNDLE}/waldo."
        exit 1
    fi
    chmod 755 "$EXTRACTED_BIN"
    if ! "$EXTRACTED_BIN" --version >/dev/null 2>&1; then
        log_err "Downloaded binary could not start on this host (missing system libraries such as libfontconfig1 / libxkbcommon0 for --gui)."
        log_err "Existing installation was NOT modified."
        exit 1
    fi
    # Atomic staging + rename avoids ETXTBSY if an older `waldo serve` binary is currently running.
    STAGED_DEST="${INSTALL_DIR}/.waldo.new.$$"
    cp "$EXTRACTED_BIN" "$STAGED_DEST"
    chmod 755 "$STAGED_DEST"
    mv -f "$STAGED_DEST" "${INSTALL_DIR}/waldo"

    if [ "$INSTALL_GUI" -eq 1 ] && [ "$OS" = "linux" ]; then
        "${INSTALL_DIR}/waldo" --install-desktop >/dev/null 2>&1 || true
    fi
    INSTALLED_VER="$("${INSTALL_DIR}/waldo" --version)"
    log_info "Installed ${INSTALLED_VER} -> ${INSTALL_DIR}/waldo"
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
    setup_systemd
elif [ "$OS" = "linux" ] && [ -n "$SERVICE_BIN" ] && paths_refer_to_same_file "${INSTALL_DIR}/waldo" "$SERVICE_BIN"; then
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${SYSTEMD_SERVICE}.service" 2>/dev/null; then
        if [ "$(id -u)" -eq 0 ]; then
            if systemctl restart "${SYSTEMD_SERVICE}.service"; then
                log_info "Restarted active ${SYSTEMD_SERVICE}.service to load ${INSTALLED_VER}."
            else
                log_err "Updated ${SERVICE_BIN}, but failed to restart ${SYSTEMD_SERVICE}.service; inspect: journalctl -u ${SYSTEMD_SERVICE} -n 50"
                exit 1
            fi
        else
            log_warn "${SYSTEMD_SERVICE}.service is active; restart it to load ${INSTALLED_VER}: sudo systemctl restart ${SYSTEMD_SERVICE}"
        fi
    fi
fi

# Warn if another `waldo` binary shadows the installed binary in PATH (or in the invoking sudo user's ~/.local/bin).
RESOLVED_WALDO="$(command -v waldo 2>/dev/null || true)"
if [ -n "$RESOLVED_WALDO" ] && ! paths_refer_to_same_file "$RESOLVED_WALDO" "${INSTALL_DIR}/waldo"; then
    log_warn "'waldo' in your current PATH resolves to ${RESOLVED_WALDO}, which shadows ${INSTALL_DIR}/waldo."
    log_warn "Remove the duplicate binary or adjust PATH to avoid running a stale version."
fi
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    SUDO_HOME=""
    if command -v getent >/dev/null 2>&1; then
        SUDO_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    fi
    if [ -n "$SUDO_HOME" ] && [ -x "${SUDO_HOME}/.local/bin/waldo" ] && ! paths_refer_to_same_file "${SUDO_HOME}/.local/bin/waldo" "${INSTALL_DIR}/waldo"; then
        log_warn "Found duplicate user-local binary at ${SUDO_HOME}/.local/bin/waldo (shadows ${INSTALL_DIR}/waldo for user '${SUDO_USER}')."
        log_warn "Remove it to keep CLI and service in sync: rm -f ${SUDO_HOME}/.local/bin/waldo"
    fi
fi

case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        printf '\n[waldo-install] Add %s to your PATH:\n' "$INSTALL_DIR"
        printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        ;;
esac

printf '\nQuick start:\n'
if [ "$INSTALL_SYSTEMD" -eq 1 ] || { [ -n "$SERVICE_BIN" ] && paths_refer_to_same_file "${INSTALL_DIR}/waldo" "$SERVICE_BIN"; }; then
    printf '  systemctl status waldo                 # Inspect the systemd service\n'
    printf '  journalctl -u waldo -f                 # Follow service logs\n'
    printf '  curl -fsS http://127.0.0.1:8787/health # Check the MCP HTTP server\n'
    if [ -n "$SYSTEMD_CONFIG" ]; then
        printf '  sudo %s/waldo node status --config %s\n' "$INSTALL_DIR" "$SYSTEMD_CONFIG"
    fi
    printf '  sudo %s/waldo update --yes\n' "$INSTALL_DIR"
else
    printf '  waldo serve                          # Start headless MCP HTTP server\n'
    printf '  waldo node join "waldo://join/..."   # Join a remote Gateway as a Worker Node\n'
    printf '  waldo update --yes                   # Upgrade headless binary online\n'
fi
