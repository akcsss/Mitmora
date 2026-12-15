#!/usr/bin/env bash
# Only ship the complete, versioned set. Leave intermediate build files behind.
set -euo pipefail

version=$1
source_dir=$2
destination=$3
assets=(
    "Mitmora_${version}_x64-portable.exe"
    "Mitmora_${version}_x64-setup.exe"
    "Mitmora_${version}_x64_zh-CN.msi"
    "Mitmora_${version}_x64_en-US.msi"
    "mitmora-cli_${version}_x86_64-pc-windows-msvc.zip"
    "Mitmora-$version-linux-x86_64.deb"
    "Mitmora-$version-linux-x86_64.AppImage"
    "Mitmora-$version-linux-x86_64-cli.tar.gz"
    "Mitmora-$version-macos-arm64.dmg"
    "Mitmora-$version-macos-arm64-cli.tar.gz"
    THIRD_PARTY_NOTICES.md
    WINDOWS-REDIRECTOR-LICENSE.txt
)

for asset in "${assets[@]}"; do
    if [[ ! -f "$source_dir/$asset" || ! -s "$source_dir/$asset" ]]; then
        echo "Missing or empty release asset: $asset" >&2
        exit 1
    fi
done

mkdir "$destination"
for asset in "${assets[@]}"; do
    cp "$source_dir/$asset" "$destination/"
done
