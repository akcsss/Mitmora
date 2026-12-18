# Changelog

All notable changes to Mitmora are documented in this file.

## [1.1.6] - 2026-12-18

### Capture

- **Identify local processes on Windows**. Enable `client_process` to see which app opened a local HTTP or SOCKS5 proxy connection in the Process column and filter by name or PID with `~proc`. The setting defaults to off. When enabled, Mitmora checks the OS TCP table once per new local connection.

### Desktop UI

- **Windows tray CPU usage**. Fixed an intermittent busy loop after hiding the window. Background capture continues while the UI waits for events.

## [1.1.5] - 2026-12-18

### Certificate Page & Capture

- **Certificate page at `c.mitmora.com`**: the onboarding page moves from `mitmora.local` to `http://c.mitmora.com/`, a real public name, so it opens over manual Wi-Fi proxy, WireGuard and local process capture alike. `mitmora.local` and `mitm.it` remain aliases; visiting the name without Mitmora shows a one-line notice that traffic is not passing through it.
- **WireGuard resolves the page locally**: while the certificate page plugin is on, the WireGuard resolver answers the certificate page names (class `IN`) with the reserved virtual host address `198.18.0.1` (empty answers for other record types) without contacting any DNS server, so the page also opens offline. `.local` names never reached the tunnel's DNS on phones, which is why `http://mitmora.local/` could not be opened over WireGuard.
- **Virtual host address**: captured connections to `198.18.0.1` are never dialed and only serve pages answered inside the proxy (UDP to it, such as QUIC, is dropped so clients fall back to TCP). Plain HTTP is matched by its `Host` header and TLS by its SNI with a certificate minted by Mitmora's CA, so `https://c.mitmora.com/` also works (after a browser warning until the certificate is trusted); requests no addon answers get `502`, and `ignore_hosts`, `allow_hosts`, `tcp_hosts` (matched against the address, SNI and every request's `Host`) and the `tls_clienthello` hook still apply: a connection or request they would pass through is refused.

### Desktop UI

- **Certificate hint on the Capture page**: a hint below the LAN proxy and WireGuard cards shows where other devices install the certificate, with a clickable link and a copy button; the WireGuard QR dialog repeats the address.
- **Device-neutral wording**: Capture page texts speak of other devices instead of only phones.
- **Process column and `~proc` filter**: an optional flow list column (off by default, first to drop when narrow) shows the client process file name of flows from local process capture (the PID when no name is known), with its PID on hover and sorting by process; `~proc <regex>` filters by the same file name or the PID. The name is extracted once per flow update rather than on every frame.
- **System proxy notice in local capture**: while the OS system proxy points at Mitmora, the local process card explains that other apps' traffic also appears and offers a one-click "Turn off system proxy".

## [1.1.4] - 2026-12-17

### Proxy & Capture

- **LAN access for the HTTP proxy**: add an "Allow LAN connections" switch to the Capture page (off by default). Turning it on rebinds the HTTP proxy from `127.0.0.1` to `0.0.0.0` on the same port without touching SOCKS5, WireGuard or other modes; the setting is persisted.
- **Editable proxy port**: the HTTP proxy port can now be changed from Settings. The new port is bound before the old listener is retired; if binding fails the previous listener is restored. A manually stopped proxy stays stopped after a port change.
- **System proxy follows the listener**: when Mitmora owns the system proxy, it is re-pointed to the new address after a port or LAN change and is not overwritten if another program changed it meanwhile.
- **Real addresses everywhere**: the toolbar copy button, empty flow list, status bar, Capture page, Settings and onboarding all show the actual LAN IP and running port; when no LAN address exists, phones are no longer pointed at a loopback address.
- **WireGuard start fix**: fix the WireGuard "Start" button doing nothing because the address picker cleared the pending start command.

### Desktop UI

- **Editable settings**: body size limit, streaming threshold, host allow/ignore lists, intercept expression and rewrite rules can be edited with validation; invalid input is rejected and the previous value kept, and drafts survive switching between settings.
- **Compact layouts**: the Capture page shows LAN proxy and WireGuard side by side with local process capture full width below, the WireGuard QR code opens on demand, and repeated titles and hints are trimmed across Home, Settings, Plugins, MCP and onboarding while keeping permission and risk notices.
- **Release notes rendering**: render structured Markdown in release notes, including tables, callouts and clickable links.

## [1.1.3] - 2026-12-16

### Desktop UI, Rendering & Memory

- **Windows DX12 renderer with OpenGL fallback**: switch Windows desktop rendering to `wgpu` + DirectX 12 by default with automatic `Lost`/`Outdated` surface recreation to prevent UI freezes and driver crashes after display changes, screen-off, or remote-desktop reconnections; automatically fall back to OpenGL if DX12 initialization fails before window creation. macOS and Linux remain unchanged.
- **Lower DX12 memory footprint**: configure `wgpu::MemoryHints::MemoryUsage` to reduce idle DX12 working-set and private-commit memory without degrading 144Hz frame pacing or UI responsiveness.
- **Release cleared flow memory**: drop peak capacities of flow list buffers and clear rendered detail caches, edit drafts, diff results, and stale plugin tab views when clearing flows from either the UI or runtime.
- **Opt-in render diagnostics**: add `MITMORA_RENDER_LOG` diagnostic logging and silence verbose `wgpu_hal`/`naga` shader info output on the default console filter.

## [1.1.2] - 2026-12-15

### Proxy Engine, Routing & Security

- **Pre-send streaming rules**: evaluate header-only `block_list`, `map_remote`, `map_local`, `anticache`, `anticomp`, and `stickycookie` rules during `request_headers` before large streaming requests touch upstream servers; expose `Filter::inspects_body()`.
- **Upstream proxy TLS separation & hop-by-hop isolation**: separate outer HTTPS proxy TLS from target server TLS (`target_tls` / `start_proxy_tls`), and strip client `Proxy-Connection` and `Proxy-Authorization` headers uniformly across HTTP/1, HTTP/2, and proxy chains.
- **Replay routing, timeouts & bounds**: route replayed requests through active upstream proxy settings with self-connect protection and a 60s overall timeout; tighten initial HTTP/1 request-head timeout to 15s (60s keep-alive idle); lock HTTP/1 inbound response framing before `response_headers` hooks run; cap kept WebSocket messages per flow (10,000); format rustls handshake errors cleanly; match `stickycookie` on `pretty_host()`.

### MCP, CLI, Formats & Plugins

- **CLI & MCP fixes**: fix `mitmora plugin exec` extension point lookup (`mitmora.cliCommand`), apply `update_flow` edits on `resume_flow` / `resume_all`, expose runtime rule options via `OptionService` with typed `RuleOptions::references_local_file()` MCP protection, print WireGuard client config and honor `--listen` host in CLI, and bind MCP plugin invocations to a single `PluginSession` generation.
- **Format integrity & redaction**: preserve `Body::Truncated` state across HAR (`_mitmoraTruncatedSize`) and `.mitm` round-trips so truncated requests are never replayed as complete; harden the official `redact-export` plugin for binary request bodies, `queryString`, `Cookie` vs `Set-Cookie`, `_webSocketMessages`, and flow comments.
- **Server & sandbox hardening**: enforce a 16 MiB budget on host-side `mitmora.flows.har()`, gracefully shut down MCP accept/connection tasks on `Drop`, log request-stage script `response` warnings via `tracing::warn!`, let `--plugin` dev dirs override installed copies without `DuplicateId`, and align `plugin list` columns.

### Store, Platform, Desktop UI & Packaging

- **Store & runtime consistency**: add optimistic CAS concurrency retries to `FlowStore::mutate`, separate runtime lifecycle updates from user undo snapshots, kill pending interceptions on delete/clear/mode stop, materialize spilled bodies at resume/replay boundaries, and write HAR exports via unique `.part` temp files with single-pass body reads.
- **Platform integration**: allow Linux `cert install`/`uninstall` directly as `root` without `pkexec`, map macOS system proxy authorization cancellation to `auth_cancelled`, discover Unix LAN IPv4 addresses even without a default route, recover interrupted Windows partial registry writes safely, track exact system-proxy listener bindings with RAII swap guards, align `selftest` trust reporting, restrict WireGuard key file permissions, and add retry tolerance for single-instance wakeups.
- **Desktop UI & docs**: reset edit drafts immediately on flow selection and guard against stale background-render drafts, validate edited status codes and header lines strictly, add in-app two-click confirmation before CA uninstall, refresh system state on window focus, keep non-default ports in URL/host lists, localize WebSocket/transport message counts and built-in plugin descriptions, clear stale notices on language switch, move toasts to bottom-right with distinct neutral cancellation styling, fix HAR HTTP-only export counts, default file dialogs to Downloads/Home, fix onboarding empty-LAN key (`system-lan-empty`) with a static i18n key verification test, update `docs/user-guide.md` for Windows/macOS/Linux, and add email to DEB `Maintainer`.

## [1.1.1] - 2026-12-15

### Security & Robustness

- **Self-connect loop protection**: detect and reject proxy requests targeting the proxy's own listening sockets with `502 Bad Gateway`, preventing FD exhaustion and proxy lockup.
- **Untrusted input limits & handshake timeouts**: count leading CRLFs toward HTTP/1 head limits, reject empty/oversized TLS ClientHello records, cap WebSocket fragment counts and default per-message size (16 MiB), and enforce 30-second timeouts on protocol sniffing, ClientHello, SOCKS5, and TLS handshakes.
- **HTTP/1 header injection defense**: validate header names/values, methods, URLs, and reason phrases against CR/LF/NUL on edit entry points and defensively sanitize during HTTP/1 wire encoding.
- **MCP security**: protect `validate_inbound_headers` from MCP modification, include `clipboard`/`notifications` permissions in read-only plugin checks, and back off on accept errors.

### Engine, CLI & MCP

- **Unified store event delivery**: route all `FlowStore` mutations through a synchronous event sink so replays, interception resumes, and evictions never miss UI/MCP notifications.
- **Search, diff & protocol fixes**: decode compressed bodies and search WebSocket messages in full-text search; replace positional diff with LCS line diff; return `502` on `reverse:https` upstream TLS verification failures; enforce RFC 6265 host-only cookies in `stickycookie`; stop deflate bomb fallback on size limit errors.
- **MCP & CLI improvements**: reject unknown fields in MCP `patch`, support incremental `set_headers`/`remove_headers`, re-encode MCP `body` updates according to `Content-Encoding`, preserve marks/comments on `revert_flow`, include WebSocket messages in `get_flow`, add CLI console filter (`[FILTER]` / `--set dumper_filter`), add interactive permission confirmation to `plugin install`, validate `--flow-detail` (0–3), fail with non-zero exit on unknown `plugin exec` commands, and fill standard HTTP/2 reason phrases in console output.
- **Plugin runtime**: switch script deadlines to a monotonic clock and prevent burst queue backpressure from auto-disabling healthy plugins; warn on unknown or misplaced hook patch fields.

### Desktop, Platform & Packaging

- **Desktop UX & i18n**: apply direct edits on intercepted flows upon resume without losing drafts; only advertise LAN proxy addresses when the listener is reachable from LAN; show error details on failed TLS/response tabs; render binary WebSocket frames as hex previews; reset WebSocket tab on non-WS flows; fix paused-capture deletion, MCP port validation, HAR default `.har` extension, TCP row spacing, system proxy switch layout shift, and first-run preferences log noise.
- **Platform & packaging**: surface structured `Cancelled` / `AuthUnavailable` authorization errors with localized notices; wake existing desktop windows on secondary Unix launches via domain socket; align `selftest` trust status with `cert status`; treat Windows MSI `3010`/`1641` exit codes as success; complete Debian package metadata (`Section`, `Priority`, `Installed-Size`, `copyright`, and file chooser backend recommends).
