<div align="center">
  <img src="docs/images/logo.png" width="84" alt="Mitmora">
  <h1>Mitmora</h1>
  <p>A native debugging proxy for Windows, macOS and Linux with phone capture and a built-in MCP server.</p>
  <p>
    <a href="https://github.com/nomukii/Mitmora/releases/latest"><img src="https://img.shields.io/github/v/release/nomukii/Mitmora?color=5856df" alt="Latest release"></a>
    <a href="https://github.com/nomukii/Mitmora/releases"><img src="https://img.shields.io/github/downloads/nomukii/Mitmora/total?color=16835c" alt="Release downloads"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/nomukii/Mitmora" alt="MIT License"></a>
  </p>
  <p><a href="https://github.com/nomukii/Mitmora/releases/latest">Download</a> · <a href="#quick-start">Quick start</a> · <a href="docs/user-guide.md">User guide (中文)</a> · <a href="https://github.com/nomukii/Mitmora-Plugins">Official plugins</a> · <a href="README.md">中文</a></p>
</div>

![Mitmora showing the host list, captured requests and a JSON response](docs/images/flows-en.png)

## Features

- **Inspect traffic** · Capture HTTP/1, HTTP/2 and WebSocket traffic. Filter by host, search URLs, headers and bodies, or use mitmproxy filter expressions.
- **Debug APIs** · Set breakpoints, edit and replay requests, and compare responses. Serve a local file with Map Local or redirect a request to a test server with Map Remote.
- **Share sessions** · Export selected, filtered or all HTTP flows as HAR 1.2. Drop a HAR file into the window to inspect it. Mitmora also supports mitmproxy flow files.
- **Native desktop UI** · Built with Rust and egui, with English and Chinese interfaces and light and dark themes. The portable executable runs without WebView.

## Quick start

Choose a package from [GitHub Releases](https://github.com/nomukii/Mitmora/releases). If your platform is missing from a release, see the source build instructions below.

| Platform | Package |
| --- | --- |
| Windows x64 | Portable EXE, per-user setup EXE or MSI |
| macOS Apple Silicon | Open the DMG and drag Mitmora to Applications |
| Linux x86_64 | Install the DEB or make the AppImage executable and run it |

1. Launch Mitmora and start the listener.
2. Enable the system proxy under **Settings → System** where supported. To inspect HTTPS bodies, install the root certificate. On Linux this changes system trust for all users.
3. Trigger a request in your app. Select the host and a flow, then switch between **Request** and **Response**. For apps with separate proxy settings, use the address in the status bar, normally `127.0.0.1:8080`.

Capture only authorized traffic. Turn off the system proxy when finished and remove the certificate if it was temporary. Check cookies, tokens and bodies for sensitive data before sharing a HAR.

## Phone and process capture

Choose a traffic source under **Capture modes**.

- **Phone** · Connect both devices to the same LAN. Select the computer’s LAN address, start WireGuard and scan the QR code with WireGuard on your phone to enable the tunnel.
- **Windows process** · Select an entire app or expand it to choose a single PID. Only process 2236 of DemoApp is selected below.

![WireGuard listener and per-process selection in Capture modes](docs/images/capture-en.png)

## Analyze traffic with MCP

Under **Settings → MCP server**, enable read-only mode and require an access token. Start the server and copy the configuration JSON into your MCP client. Try asking your assistant, “Group requests that returned 5xx by host and list the most frequent path for each host.”

![MCP server settings with read-only mode and token authentication enabled](docs/images/mcp-en.png)

## Plugins

Browse themes, language packs and scripts under **Plugins → Repository**. Review permissions before installing. To build an extension, start with the [TypeScript definitions](plugins/sdk/) and [example plugins](plugins/examples/).

![Plugin repository showing a theme, Japanese language pack and Token Decoder](docs/images/plugins-en.png)

## Documentation and contributing

[User guide (Chinese)](docs/user-guide.md) · [Changelog](CHANGELOG.md) · [Packaging](docs/PACKAGING.md) · [Contributing](CONTRIBUTING.md)

<details>
<summary>Desktop and CLI commands, certificates, MCP, plugins and rewrite rules</summary>

```powershell
cargo run -p mitmora-desktop                            # launch native egui desktop UI (default 127.0.0.1:8080)
cargo run -p mitmora-cli -- run                         # headless proxy on 127.0.0.1:8080, print flows
cargo run -p mitmora-cli -- run --mcp                   # also enable embedded MCP server (127.0.0.1:8000/mcp with bearer token)
cargo run -p mitmora-cli -- run -w capture.mitm         # save completed flows to a new mitmproxy file
cargo run -p mitmora-cli -- run -r capture.mitm         # read and print the file offline, then exit
cargo run -p mitmora-cli -- run -p 9090 --flow-detail 2 # other port, also print headers
curl.exe -x http://127.0.0.1:8080 http://mitmora.com/
curl.exe -x http://127.0.0.1:8080 --cacert "$env:APPDATA\Mitmora\mitmproxy-ca-cert.pem" --ssl-no-revoke https://mitmora.com/
```

Visit `http://c.mitmora.com/` through the proxy to open the CA certificate download page (`.pem` / `.cer`). It works with manual proxy, WireGuard and local process capture; `mitmora.local` and `mitm.it` remain aliases.

MCP flags (in the desktop app, toggle MCP and copy the client config JSON under Settings → MCP Server):
`--mcp`, `--mcp-port PORT` (default 8000, bound to `127.0.0.1`), `--mcp-read-only`,
`--mcp-token TOKEN` (random by default), `--mcp-show-config` (prints client configuration), `--mcp-no-token`.

External plugins (resource packs and sandboxed QuickJS script plugins, managed on the Plugins page and under Settings → Appearance):
- Dev mode with live hot reload: `mitmora run --plugin plugins/examples/api-rewrite`
- Package CLI: `mitmora plugin pack <dir> <out.mitmora-plugin>`, `inspect`, `install`, `uninstall`, `list`, `exec`
- TypeScript SDK definitions and examples live in `plugins/sdk/` and `plugins/examples/` (API rewrite script, Japanese locale pack, Sunset Dark theme).
- Official plugin registry: <https://github.com/nomukii/Mitmora-Plugins>, built into the desktop app's repository list.

Open Settings → About to check for stable releases and read the release notes. Update downloads the matching package and verifies its SHA-256 digest. If no package matches, open the project release page to download manually.

- On Windows, the helper installs the update after Mitmora exits and restarts the app.
- On macOS and Linux, choose a destination folder. Finish installing the DMG or DEB with your system tools. For AppImage, quit the old version and run the newly saved executable.
- **macOS first launch**: macOS releases are ad-hoc signed and not notarized yet. If Gatekeeper blocks launch, open **System Settings → Privacy & Security** and click **Open Anyway**, or run `xattr -dr com.apple.quarantine /Applications/Mitmora.app`.
- **Linux compatibility**: official Linux packages are built on Ubuntu 24.04 and require glibc 2.39+ (e.g. Ubuntu 24.04+, Debian 13+).

HTTPS: on first start Mitmora creates a mitmproxy-compatible CA (`mitmproxy-ca.pem`,
`mitmproxy-ca-cert.pem/.cer`, and PKCS#12 `.p12` bundles) in its data directory (`%APPDATA%\Mitmora`
for both the installer and the portable exe, or `--data-dir` for CLI). An existing
mitmproxy CA in `~/.mitmproxy` is copied and reused (the original is left in place). In the desktop
app, Settings → System provides one-click current-user CA install/uninstall, system proxy toggle
with crash recovery and upstream chaining detection, tray integration, and the first-run setup
guide; the CLI provides `mitmora cert status|path|export|install|uninstall` and `mitmora selftest`.
The curl bundled with Windows reports `CERT_TRUST_REVOCATION_STATUS_UNKNOWN` for CAs without
revocation information; pass `--ssl-no-revoke`.

Common flags: `--listen HOST:PORT`, `--listen-host`, `-p/--listen-port`, `--data-dir`,
`--ignore-hosts REGEX`, `--allow-hosts REGEX`, `-k/--ssl-insecure`, `--set option=value`
(mitmproxy option names, e.g. `body_size_limit=10m`, `stream_large_bodies=1m`, `upstream_cert=false`, `ignore_hosts=…`),
`--flow-detail 0-3`, `-q`, `--showhost`.

Proxy modes use mitmproxy's `--mode` syntax and can be repeated to run several side by side (one
listening port each): `-m regular` (default, port 8080), `-m socks5` (default port 1080),
`-m upstream:http://127.0.0.1:10809` (everything goes through another proxy; authenticate with
`--set upstream_auth=user:password`), `-m reverse:https://mitmora.com@8443` (reverse proxy),
`-m regular@8081 -m socks5@127.0.0.1:1081`.

Rewrite rules use mitmproxy's syntax (`/` may be any separator; the filter is optional):

```powershell
mitmora run --map-local "|mitmora.com/static|D:\site" `
  -M "|^https://api\.mitmora\.com/|http://localhost:3000/" `
  -H "/~q/X-Debug/1" -B "/~s/foo/bar" `
  --set "block_list=/~d ads.mitmora.com/404" --anticache --anticomp --stickycookie "~d mitmora.com"
```

</details>

<details>
<summary>Build and package from source</summary>

Use rustup to install the pinned Rust toolchain. Build on the target OS with the following dependencies.

- Windows uses the Visual Studio C++ build tools, NSIS and WiX. See [packaging](docs/PACKAGING.md).
- macOS uses Xcode Command Line Tools.
- Ubuntu uses `build-essential libwayland-dev libxkbcommon-dev curl squashfs-tools`. File dialogs use XDG Desktop Portal.

```sh
cargo build --workspace
cargo xtask ci
cargo xtask dist all
cargo xtask checksums target/dist
```

**macOS** Builds use ad hoc signing by default.
To sign both the app and DMG with a Developer ID Application certificate in your keychain,
set `MITMORA_MACOS_SIGN_IDENTITY` to the full signing identity name before building.
Neither mode submits the build to Apple for notarization.

**Linux** Packaging downloads and verifies the x86_64 or aarch64 AppImage runtime from GitHub.
After downloading, run `chmod +x Mitmora-*.AppImage` and then `./Mitmora-*.AppImage`.
Append `--appimage-extract-and-run` if FUSE is unavailable. The desktop-only AppImage
uses the host's glibc, graphics libraries and fonts.

On macOS, GNOME and KDE Plasma 5/6, start the listener and enable the system proxy.
macOS requests permission to change network settings and saves each enabled service in the current location.
Linux uses GNOME's `gsettings` or KDE's `kreadconfig`, `kwriteconfig` and `dbus-send`.
Bypass lists stay in place. Mitmora restores settings on disable or exit and attempts recovery on startup after a crash.
On other desktops, set the application's HTTP and HTTPS proxy manually to `127.0.0.1:8080` by default.
After startup, test a single request without changing the system trust store:

```sh
curl --proxy http://127.0.0.1:8080 --cacert "$HOME/.mitmora/mitmproxy-ca-cert.pem" https://example.com/
```

Manage the CA in system settings or with `mitmora cert status`, `mitmora cert install` and
`mitmora cert uninstall`. macOS adds TLS trust in the current user's default keychain.
**On Linux, authorization changes system trust for all users.** Remove the CA after debugging.
Apps using separate trust stores may need additional setup.

The DEB includes the CA helper. It requires Polkit's `pkexec`, OpenSSL and the distribution's CA tools.
For the AppImage, a source build or the standalone CLI, install the helper from the repository root with
`sudo install -D -m 0755 packaging/ca-trust /usr/libexec/mitmora/ca-trust`.
Supported layouts include Debian/Ubuntu's `update-ca-certificates` and Fedora/RHEL and Arch's `update-ca-trust`.

The macOS menu bar and Linux tray can show the window, toggle the system proxy when available,
or quit. Linux needs a StatusNotifierItem host, such as the AppIndicator extension on GNOME.
Close-to-tray is available on macOS and X11. Closing a native Wayland window or a window
without a working tray exits the app.

Process capture is Windows-only.

</details>

[HAR walkthrough](docs/har-example.en.md) · [Packaging](docs/PACKAGING.md) · [Contributing](CONTRIBUTING.md)

## Acknowledgments and license

Mitmora is available under the [MIT License](LICENSE). Thanks to [mitmproxy](https://github.com/mitmproxy/mitmproxy) for the design foundations and [mitmproxy_rs](https://github.com/mitmproxy/mitmproxy_rs) for low-level components. See the [third-party notices](THIRD_PARTY_NOTICES.md) for attribution.

## Community

Supported by the [LINUX DO](https://linux.do/) community.
