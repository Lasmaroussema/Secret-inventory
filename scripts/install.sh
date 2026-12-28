#!/usr/bin/env sh
# Cross-platform installer for Secrets Sprawl Inventory (`ssi`) on Linux and macOS.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Lasmaroussema/Secret-inventory/main/scripts/install.sh | sh
#   ./scripts/install.sh [--from-source] [--no-aws] [--install-dir DIR] [--version TAG]
#
# Environment variables:
#   SSI_VERSION      Release tag to install (default: latest)
#   SSI_INSTALL_DIR  Destination directory (default: $HOME/.local/bin)
#   SSI_REPO         GitHub repository (default: Lasmaroussema/Secret-inventory)
#   SSI_NO_AWS       Set to 1 to skip the AWS connector when building from source
#   SSI_FROM_SOURCE  Set to 1 to build from source instead of downloading a binary

set -eu

REPO="${SSI_REPO:-Lasmaroussema/Secret-inventory}"
VERSION="${SSI_VERSION:-latest}"
INSTALL_DIR="${SSI_INSTALL_DIR:-$HOME/.local/bin}"
FROM_SOURCE="${SSI_FROM_SOURCE:-0}"
NO_AWS="${SSI_NO_AWS:-0}"

TMP_DIR=""

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT INT TERM

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
}

usage() {
    cat <<EOF
Install Secrets Sprawl Inventory (ssi) on Linux or macOS.

Options:
  --version <TAG>      Release tag to install (default: latest)
  --install-dir <DIR>  Destination directory (default: \$HOME/.local/bin)
  --from-source        Build from source with Cargo instead of downloading a binary
  --no-aws             Omit the AWS connector when building from source
  -h, --help           Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || { err "missing value for --version"; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --install-dir)
            [ $# -ge 2 ] || { err "missing value for --install-dir"; exit 2; }
            INSTALL_DIR="$2"
            shift 2
            ;;
        --from-source)
            FROM_SOURCE=1
            shift
            ;;
        --no-aws)
            NO_AWS=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            err "unknown option: $1"
            usage >&2
            exit 2
            ;;
    esac
done

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux) os_part="unknown-linux-gnu" ;;
        Darwin) os_part="apple-darwin" ;;
        *)
            err "unsupported OS: $os"
            exit 1
            ;;
    esac

    case "$arch" in
        x86_64|amd64) arch_part="x86_64" ;;
        arm64|aarch64) arch_part="aarch64" ;;
        *)
            err "unsupported architecture: $arch"
            exit 1
            ;;
    esac

    TARGET="${arch_part}-${os_part}"
}

sha256_file() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        err "neither sha256sum nor shasum is available to verify the download"
        return 1
    fi
}

download() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        err "neither curl nor wget is installed"
        return 1
    fi
}

print_path_hint() {
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "Note: ${INSTALL_DIR} is not on your PATH yet. Add it with:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

print_source_prereqs() {
    os="$(uname -s)"
    say ""
    say "To build from source instead, install:"
    say "  1. Rust 1.94.1+ (or 1.89+ with --no-aws): https://rustup.rs"
    case "$os" in
        Darwin)
            say "  2. Xcode Command Line Tools: xcode-select --install"
            say "  3. CMake (only needed with AWS): brew install cmake"
            ;;
        Linux)
            say "  2. C compiler & CMake (Debian/Ubuntu): sudo apt install build-essential cmake"
            ;;
    esac
    say ""
    say "Then run:"
    if [ "$NO_AWS" = "1" ]; then
        say "  cargo install --git https://github.com/${REPO}.git --no-default-features"
    else
        say "  cargo install --git https://github.com/${REPO}.git"
    fi
}

install_from_source() {
    if ! command -v cargo >/dev/null 2>&1; then
        err "cargo is not installed."
        print_source_prereqs
        exit 1
    fi

    # Check if run from inside a checkout of this repository.
    local_root="$(find_local_checkout)"
    set -- cargo install --locked --force
    if [ "$NO_AWS" = "1" ]; then
        set -- "$@" --no-default-features
    fi

    if [ -n "$local_root" ]; then
        say "Building ssi from local source (${local_root})..."
        set -- "$@" --path "$local_root"
    else
        say "Building ssi from https://github.com/${REPO}.git..."
        set -- "$@" --git "https://github.com/${REPO}.git"
        if [ "$VERSION" != "latest" ]; then
            set -- "$@" --tag "$VERSION"
        fi
    fi

    "$@"
    say "Installed ssi via Cargo."
    say "Run 'ssi --version' to verify."
}

find_local_checkout() {
    case "${0:-}" in
        */install.sh|install.sh)
            if [ -f "$0" ]; then
                script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
                if [ -f "${script_dir}/../Cargo.toml" ] && grep -q 'name = "secrets-sprawl-inventory"' "${script_dir}/../Cargo.toml" 2>/dev/null; then
                    CDPATH= cd -- "${script_dir}/.." && pwd
                    return 0
                fi
            fi
            ;;
    esac
    if [ -f "./Cargo.toml" ] && grep -q 'name = "secrets-sprawl-inventory"' ./Cargo.toml 2>/dev/null; then
        pwd
        return 0
    fi
    return 0
}

install_from_release() {
    detect_target
    archive="ssi-${TARGET}.tar.gz"
    if [ "$VERSION" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    TMP_DIR="$(mktemp -d)"
    say "Downloading ${archive} (${VERSION})..."
    if ! download "${base_url}/${archive}" "${TMP_DIR}/${archive}"; then
        return 1
    fi

    say "Downloading SHA256SUMS..."
    if ! download "${base_url}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"; then
        err "could not download SHA256SUMS to verify ${archive}"
        exit 1
    fi

    expected="$(awk -v file="$archive" '$2 == file || $2 == "*"file {print $1}' "${TMP_DIR}/SHA256SUMS")"
    if [ -z "$expected" ]; then
        err "checksum entry for ${archive} not found in SHA256SUMS"
        exit 1
    fi

    actual="$(sha256_file "${TMP_DIR}/${archive}")"
    if [ "$expected" != "$actual" ]; then
        err "checksum mismatch for ${archive}"
        err "  expected: ${expected}"
        err "  actual:   ${actual}"
        exit 1
    fi

    say "Checksum verified."
    tar -xzf "${TMP_DIR}/${archive}" -C "${TMP_DIR}"

    if [ ! -f "${TMP_DIR}/ssi" ]; then
        err "archive did not contain the 'ssi' binary"
        exit 1
    fi

    mkdir -p "${INSTALL_DIR}"
    install -m 0755 "${TMP_DIR}/ssi" "${INSTALL_DIR}/ssi"

    say "Installed ssi to ${INSTALL_DIR}/ssi"
    print_path_hint
    say "Run 'ssi --version' to verify."
}

if [ "$FROM_SOURCE" = "1" ]; then
    install_from_source
    exit 0
fi

if ! install_from_release; then
    say ""
    say "No prebuilt release binary found for ${TARGET} (${VERSION})."
    if [ -n "$(find_local_checkout)" ] && command -v cargo >/dev/null 2>&1; then
        say "Falling back to building from the local checkout..."
        install_from_source
        exit 0
    fi
    print_source_prereqs
    exit 1
fi
