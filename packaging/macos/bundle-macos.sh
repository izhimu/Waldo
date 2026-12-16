#!/usr/bin/env bash
set -euo pipefail

# Build a native macOS Waldo.app bundle (supports Apple Silicon, Intel, or Universal binary).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

if [[ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]] && command -v xcrun >/dev/null 2>&1; then
  export BINDGEN_EXTRA_CLANG_ARGS="-isysroot $(xcrun --sdk macosx --show-sdk-path)"
fi

TARGET="${1:-}"
if [[ -n "$TARGET" ]]; then
  WALDO_RELEASE_BUILD="${WALDO_RELEASE_BUILD:-1}" cargo build --release --target "$TARGET"
  BIN_PATH="target/$TARGET/release/waldo"
else
  WALDO_RELEASE_BUILD="${WALDO_RELEASE_BUILD:-1}" cargo build --release
  BIN_PATH="target/release/waldo"
fi

APP_DIR="target/macos/Waldo.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$BIN_PATH" "$APP_DIR/Contents/MacOS/waldo"
chmod +x "$APP_DIR/Contents/MacOS/waldo"
cp "packaging/macos/Info.plist" "$APP_DIR/Contents/Info.plist"
MANIFEST_VERSION="$(awk -F' *= *' '/^\[package\]/{in_pkg=1; next} /^\[/{in_pkg=0} in_pkg && $1=="version"{gsub(/"/, "", $2); print $2; exit}' Cargo.toml)"
if [[ -x /usr/libexec/PlistBuddy && -n "$MANIFEST_VERSION" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $MANIFEST_VERSION" "$APP_DIR/Contents/Info.plist"
fi
cp "LICENSE" "$APP_DIR/Contents/Resources/LICENSE"
mkdir -p "$APP_DIR/Contents/Resources/licenses"
cp "licenses/gpui-input-APACHE-2.0.txt" "$APP_DIR/Contents/Resources/licenses/gpui-input-APACHE-2.0.txt"

if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICONSET_DIR="$(mktemp -d)/AppIcon.iconset"
  mkdir -p "$ICONSET_DIR"
  for sz in 16 32 128 256; do
    sips -z "$sz" "$sz" "assets/icon.png" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "assets/icon.png" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET_DIR" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
fi

if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "$APP_DIR"
  codesign --verify --strict "$APP_DIR"
fi

echo "Built macOS bundle: $APP_DIR"
