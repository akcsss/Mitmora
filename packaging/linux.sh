#!/usr/bin/env bash
# Called by unix.sh with a fresh staging directory.
set -euo pipefail

bin=$1
version=$2
arch=$3
work=$4
output=$5

stage_desktop() {
    local stage=$1
    install -Dm755 "$bin/mitmora-desktop" "$stage/usr/bin/mitmora-desktop"
    install -Dm644 packaging/mitmora.desktop "$stage/usr/share/applications/mitmora.desktop"
    install -Dm644 docs/images/logo.png "$stage/usr/share/icons/hicolor/192x192/apps/mitmora.png"
    install -Dm644 LICENSE "$stage/usr/share/doc/mitmora/copyright"
    install -Dm644 THIRD_PARTY_NOTICES.md "$stage/usr/share/doc/mitmora/THIRD_PARTY_NOTICES.md"
}

build_deb() {
    local deb="$work/deb"
    stage_desktop "$deb"
    install -m755 "$bin/mitmora" "$deb/usr/bin/"
    install -Dm755 packaging/ca-trust "$deb/usr/libexec/mitmora/ca-trust"
    mkdir "$deb/DEBIAN"
    local installed_kb
    installed_kb=$(du -ks "$deb" | cut -f1)
    cat > "$deb/DEBIAN/control" <<EOF
Package: mitmora
Version: $version
Section: net
Priority: optional
Architecture: $(dpkg --print-architecture)
Installed-Size: $installed_kb
Maintainer: nomukii <nomukii@mitmora.com>
Depends: libc6, libgcc-s1, libxkbcommon0, libgl1, libegl1, libwayland-client0, libx11-6
Recommends: xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-kde | zenity, fonts-noto-cjk, pkexec, ca-certificates, openssl
Description: Mitmora desktop and command-line debugging proxy
 Interactive HTTP(S), WebSocket and TCP debugging proxy with native desktop UI,
 command-line interface, plugin sandbox and MCP server support.
EOF
    dpkg-deb --root-owner-group --build "$deb" "$output.deb"
    dpkg-deb --info "$output.deb"
}

fetch_runtime() {
    local digest
    case "$arch" in
        x86_64) digest=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d ;;
        aarch64) digest=00cbdfcf917cc6c0ff6d3347d59e0ca1f7f45a6df1a428a0d6d8a78664d87444 ;;
        *) echo "Unsupported AppImage architecture: $arch" >&2; return 1 ;;
    esac
    curl -fsSL --retry 3 -o "$1" "https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-$arch"
    printf '%s  %s\n' "$digest" "$1" | sha256sum --check
}

build_appimage() {
    local stage="$work/AppDir" runtime="$work/runtime" image="$work/Mitmora.AppImage"
    stage_desktop "$stage"
    fetch_runtime "$runtime"
    install -m644 packaging/AppImage-LICENSE "$stage/usr/share/doc/mitmora/"
    ln -s usr/bin/mitmora-desktop "$stage/AppRun"
    ln -s usr/share/applications/mitmora.desktop "$stage/mitmora.desktop"
    ln -s usr/share/icons/hicolor/192x192/apps/mitmora.png "$stage/mitmora.png"
    ln -s mitmora.png "$stage/.DirIcon"

    # Type 2 images store the SquashFS filesystem directly after the ELF runtime.
    mksquashfs "$stage" "$stage.squashfs" -noappend -all-root -no-progress -comp zstd
    cat "$runtime" "$stage.squashfs" > "$image"
    chmod 755 "$image"
    "$image" --appimage-extract-and-run --version | grep -F "mitmora-desktop $version "
    install -m755 "$image" "$output.AppImage"
}

build_deb
build_appimage
