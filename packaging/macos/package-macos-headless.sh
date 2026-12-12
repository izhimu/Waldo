#!/usr/bin/env bash
set -euo pipefail

# Build a headless (no-GUI, zero AppKit/Metal windowing dependencies) macOS CLI & daemon archive.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

[[ $(uname -s) == Darwin ]] || { echo 'Build macOS packages on macOS.' >&2; exit 1; }

if [[ $# -gt 0 ]]; then
    if [[ $# -ne 1 || ! $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        echo "Usage: $0 [vMAJOR.MINOR.PATCH]" >&2
        exit 1
    fi
    expected=${1#v}
    manifest_version=$(awk -F' *= *' '/^\[package\]/{in_pkg=1; next} /^\[/{in_pkg=0} in_pkg && $1=="version"{gsub(/"/, "", $2); print $2; exit}' Cargo.toml)
    if [[ $manifest_version != "$expected" ]]; then
        printf 'Cargo.toml version (%s) does not match release tag %s\n' "$manifest_version" "$1" >&2
        exit 1
    fi
fi

build_dir=${CARGO_TARGET_DIR:-target}
WALDO_RELEASE_BUILD=headless cargo build --release --no-default-features --bin waldo --target-dir "$build_dir"
binary="$build_dir/release/waldo"
raw_version=$("$binary" --version)
if [[ $# -eq 1 && $raw_version != "waldo $expected" ]]; then
    printf 'Executable version (%s) does not match release tag %s\n' "$raw_version" "$1" >&2
    exit 1
fi
version=${raw_version#waldo }

arch=${RELEASE_ARCH:-$(uname -m)}
[[ $arch == arm64 ]] && arch=aarch64

dest=${WALDO_DIST_DIR:-"$PWD/target/dist"}
mkdir -p "$dest"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

bundle="waldo-${version}-macos-${arch}-headless"
name="${bundle}.tar.gz"
mkdir -p "$stage/$bundle"
cp "$binary" "$stage/$bundle/waldo"
chmod 755 "$stage/$bundle/waldo"
strip -x "$stage/$bundle/waldo" 2>/dev/null || true
cp waldo.example.toml README.md LICENSE "$stage/$bundle/"

if "$stage/$bundle/waldo" --has-gui; then
    echo "Headless macOS binary unexpectedly compiled with GUI feature!" >&2
    exit 1
fi

tar -czf "$dest/$name" -C "$stage" "$bundle"
printf '%s\n' "$dest/$name"
