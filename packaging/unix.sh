#!/usr/bin/env bash
# Run from the workspace root on a native Linux or macOS runner.
set -euo pipefail

bin=target/release
version=$1
"$bin/mitmora" --version | grep -Fx "mitmora $version"
"$bin/mitmora-desktop" --version | grep -F "mitmora-desktop $version "

out=target/dist
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
arch=$(uname -m)
case "$(uname -s)" in
    Darwin)
        name="Mitmora-$version-macos-$arch"
        bash packaging/macos.sh "$bin" "$version" "$work" "$out/$name.dmg"
        ;;
    Linux)
        name="Mitmora-$version-linux-$arch"
        bash packaging/linux.sh "$bin" "$version" "$arch" "$work" "$out/$name"
        ;;
    *) exit 1 ;;
esac
tar -czf "$out/$name-cli.tar.gz" LICENSE THIRD_PARTY_NOTICES.md -C "$bin" mitmora
