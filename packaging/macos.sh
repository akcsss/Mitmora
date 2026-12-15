#!/usr/bin/env bash
# Called by unix.sh with a fresh staging directory.
set -euo pipefail

bin=$1
version=$2
work=$3
output=$4
stage="$work/package"
app="$stage/Mitmora.app"
identity=${MITMORA_MACOS_SIGN_IDENTITY:--}

build_bundle() {
    local contents="$app/Contents" iconset="$work/Mitmora.iconset"
    local plist="$contents/Info.plist"
    mkdir -p "$contents/MacOS" "$contents/Resources"
    install -m 755 "$bin/mitmora-desktop" "$contents/MacOS/Mitmora"
    cp LICENSE THIRD_PARTY_NOTICES.md "$contents/Resources/"

    cargo run --locked --release -p mitmora-ui --example macos_iconset -- "$iconset"
    iconutil -c icns "$iconset" -o "$contents/Resources/Mitmora.icns"
    cp packaging/macos/Info.plist "$plist"
    # Apple requires a numeric marketing version even for prerelease builds.
    plutil -insert CFBundleShortVersionString -string "${version%%[-+]*}" "$plist"
    plutil -insert CFBundleVersion -string "${GITHUB_RUN_NUMBER:-1}" "$plist"
    plutil -lint "$plist"
}

sign_bundle() {
    if [[ "$identity" == "-" ]]; then
        codesign --force --sign - "$app"
    else
        codesign --force --sign "$identity" --options runtime --timestamp "$app"
    fi
    codesign --verify --strict "$app"
}

build_dmg() {
    ln -s /Applications "$stage/Applications"
    hdiutil create -format UDZO -volname Mitmora -srcfolder "$stage" "$work/Mitmora.dmg"
    if [[ "$identity" != "-" ]]; then
        codesign --sign "$identity" --timestamp "$work/Mitmora.dmg"
        codesign --verify --strict "$work/Mitmora.dmg"
    fi
    hdiutil verify "$work/Mitmora.dmg"
}

verify_dmg() (
    local mount="$work/mounted"
    mkdir "$mount"
    hdiutil attach -readonly -nobrowse -mountpoint "$mount" "$work/Mitmora.dmg"
    trap 'hdiutil detach "$mount"' EXIT
    [[ $(readlink "$mount/Applications") == /Applications ]]
    [[ -s "$mount/Mitmora.app/Contents/Resources/Mitmora.icns" ]]
    codesign --verify --strict "$mount/Mitmora.app"
    "$mount/Mitmora.app/Contents/MacOS/Mitmora" --version | grep -F "mitmora-desktop $version "
)

build_bundle
sign_bundle
build_dmg
verify_dmg
mv "$work/Mitmora.dmg" "$output"
