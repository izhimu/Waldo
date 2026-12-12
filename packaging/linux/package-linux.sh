#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/../.."
[[ $(uname -s) == Linux ]] || { echo 'Build Linux packages on Linux.' >&2; exit 1; }

release_build=1
case ${1:-} in
    --deb|--rpm|--appimage|--headless) release_build=${1#--}; shift ;;
esac

if [[ $# -gt 0 ]]; then
    if [[ $# -ne 1 || ! $1 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        echo "Usage: $0 [--deb|--rpm|--appimage|--headless] [vMAJOR.MINOR.PATCH]" >&2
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
if [[ $release_build == headless ]]; then
    WALDO_RELEASE_BUILD=headless cargo build --release --no-default-features --bin waldo --target-dir "$build_dir"
else
    WALDO_RELEASE_BUILD=$release_build cargo build --release --bin waldo --target-dir "$build_dir"
fi
binary="$build_dir/release/waldo"
raw_version=$("$binary" --version)
if [[ $# -eq 1 && $raw_version != "waldo $expected" ]]; then
    printf 'Executable version (%s) does not match release tag %s\n' "$raw_version" "$1" >&2
    exit 1
fi
version=${raw_version#waldo }

dest=${WALDO_DIST_DIR:-"$PWD/target/dist"}
mkdir -p "$dest"
dest=$(realpath -- "$dest")
stage=$(mktemp -d "$dest/.waldo-package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

arch=$(uname -m)
bundle="waldo-$version-linux-$arch"
app_id="io.waldo.mcp"

if [[ $release_build != 1 && $release_build != headless ]]; then
    root="$stage/debian/waldo"
    install -Dm755 "$binary" "$root/usr/bin/waldo"
    strip --strip-unneeded "$root/usr/bin/waldo"
    install -d -m755 "$root/usr/share/applications"
    sed 's|^Exec=waldo$|Exec=/usr/bin/waldo|' "packaging/linux/$app_id.desktop" \
        > "$root/usr/share/applications/$app_id.desktop"
    chmod 644 "$root/usr/share/applications/$app_id.desktop"
    install -Dm644 assets/logo.svg "$root/usr/share/icons/hicolor/scalable/apps/$app_id.svg"
    install -Dm644 assets/icon.png "$root/usr/share/icons/hicolor/256x256/apps/$app_id.png"
    install -Dm644 LICENSE "$root/usr/share/doc/waldo/LICENSE"
    install -Dm644 licenses/gpui-input-APACHE-2.0.txt "$root/usr/share/doc/waldo/licenses/gpui-input-APACHE-2.0.txt"
    install -Dm644 README.md "$root/usr/share/doc/waldo/README.md"
    install -Dm644 waldo.example.toml "$root/usr/share/waldo/waldo.example.toml"
fi

if [[ $release_build == rpm ]]; then
    name="$bundle.rpm"
    mkdir -p "$stage/rpmbuild/SOURCES"
    tar -czf "$stage/rpmbuild/SOURCES/waldo.tar.gz" -C "$root" usr
    rpmbuild -bb --target "$arch" --define "_topdir $stage/rpmbuild" \
        --define "waldo_version $version" packaging/linux/waldo.spec
    mv -- "$stage/rpmbuild/RPMS/$arch/waldo-$version-1.$arch.rpm" "$dest/$name"
elif [[ $release_build == appimage ]]; then
    name="$bundle.AppImage"
    ./packaging/linux/build-appimage.sh "$root" "$arch" "$stage/$name"
    mv -- "$stage/$name" "$dest/$name"
elif [[ $release_build == deb ]]; then
    deb_arch=$(dpkg --print-architecture)
    name="waldo_${version}_${deb_arch}.deb"
    installed_size=$(du -sk "$root" | cut -f1)
    install -d -m755 "$root/DEBIAN"
    cat > "$stage/debian/control" <<'EOF'
Source: waldo

Package: waldo
Architecture: any
Description: Secure remote-to-local AI MCP gateway and OAuth 2.1 desktop console
EOF
    dependencies=$(cd "$stage" && dpkg-shlibdeps -O -e "debian/waldo/usr/bin/waldo")
    [[ $dependencies == shlibs:Depends=* ]]
    cat > "$root/DEBIAN/control" <<EOF
Package: waldo
Version: $version
Section: devel
Priority: optional
Architecture: $deb_arch
Maintainer: Haoran <haoran@izhimu.cn>
Homepage: https://github.com/izhimu/Waldo
Installed-Size: $installed_size
Depends: ${dependencies#shlibs:Depends=}, apt, pkexec | policykit-1, ca-certificates, fontconfig, hicolor-icon-theme
Recommends: libwayland-client0 | libx11-6, libxkbcommon0
Description: Secure remote-to-local AI MCP gateway and OAuth 2.1 desktop console
 Waldo connects cloud AI platforms (Gemini, ChatGPT, Claude, Muse) to local
 project workspaces with OAuth 2.1 + PKCE local approval, per-workspace
 sandboxing, and redacted JSONL audit logging.
EOF
    dpkg-deb --root-owner-group -Zxz --build "$root" "$stage/$name"
    mv -- "$stage/$name" "$dest/$name"
elif [[ $release_build == headless ]]; then
    headless_bundle="${bundle}-headless"
    name="${headless_bundle}.tar.gz"
    install -Dm755 "$binary" "$stage/$headless_bundle/waldo"
    strip --strip-unneeded "$stage/$headless_bundle/waldo"
    cp waldo.example.toml README.md LICENSE "$stage/$headless_bundle/"
    tar -czf "$stage/$name" -C "$stage" "$headless_bundle"
    mv -- "$stage/$name" "$dest/$name"
else
    name="$bundle.tar.gz"
    install -Dm755 "$binary" "$stage/$bundle/waldo"
    strip --strip-unneeded "$stage/$bundle/waldo"
    cp waldo.example.toml README.md LICENSE assets/icon.png assets/logo.svg \
        "packaging/linux/$app_id.desktop" "$stage/$bundle/"
    install -Dm644 licenses/gpui-input-APACHE-2.0.txt "$stage/$bundle/licenses/gpui-input-APACHE-2.0.txt"
    tar -czf "$stage/$name" -C "$stage" "$bundle"
    mv -- "$stage/$name" "$dest/$name"
fi

printf '%s\n' "$dest/$name"
