#!/usr/bin/env bash
set -euo pipefail

version=${1#v}
arch=$(uname -m)
deb_arch=$(dpkg --print-architecture)
dist=$(realpath "${WALDO_DIST_DIR:-target/dist}")
bundle="waldo-$version-linux-$arch"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

cd "$stage"
tar -xzf "$dist/$bundle.tar.gz"
test "$("./$bundle/waldo" --version)" = "waldo $version"
"./$bundle/waldo" --has-gui
test -s "./$bundle/licenses/gpui-input-APACHE-2.0.txt"

headless_bundle="${bundle}-headless"
tar -xzf "$dist/${headless_bundle}.tar.gz"
test "$("./$headless_bundle/waldo" --version)" = "waldo $version"
test -s "./$headless_bundle/waldo.example.toml"
test -s "./$headless_bundle/LICENSE"
if "./$headless_bundle/waldo" --has-gui; then
    echo "Headless Linux binary unexpectedly compiled with GUI feature!" >&2
    exit 1
fi
if ldd "./$headless_bundle/waldo" | grep -E 'libwayland|libX11|libxcb|libxkbcommon|libfontconfig' >/dev/null; then
    echo "Headless Linux binary unexpectedly linked against GUI/display shared libraries!" >&2
    ldd "./$headless_bundle/waldo" >&2
    exit 1
fi

deb="$dist/waldo_${version}_$deb_arch.deb"
test "$(dpkg-deb -f "$deb" Version)" = "$version"
test "$(dpkg-deb -f "$deb" Architecture)" = "$deb_arch"
dpkg-deb -x "$deb" deb

rpm="$dist/$bundle.rpm"
mkdir rpmdb
test "$(rpm --dbpath "$stage/rpmdb" -qp --queryformat '%{VERSION} %{ARCH}' "$rpm")" = "$version $arch"
mkdir rpm
(cd rpm && rpm2cpio "$rpm" | cpio -idm --quiet)

for root in deb rpm; do
    test "$("$root/usr/bin/waldo" --version)" = "waldo $version"
    test -s "$root/usr/share/applications/io.waldo.mcp.desktop"
    test -s "$root/usr/share/doc/waldo/LICENSE"
    test -s "$root/usr/share/doc/waldo/licenses/gpui-input-APACHE-2.0.txt"
    test -s "$root/usr/share/waldo/waldo.example.toml"
done

image="$dist/$bundle.AppImage"
test "$(APPIMAGE_EXTRACT_AND_RUN=1 "$image" --version)" = "waldo $version"
mkdir config data
HOME="$stage" XDG_CONFIG_HOME="$stage/config" XDG_DATA_HOME="$stage/data" \
    APPIMAGE_EXTRACT_AND_RUN=1 "$image" --install-desktop
grep -Fx "Exec=\"$image\"" data/applications/io.waldo.mcp.desktop
