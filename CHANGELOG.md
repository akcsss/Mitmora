# Changelog

All notable changes to Mitmora are documented in this file.

## [Unreleased]

## [1.4.2] - 2026-12-23

### WireGuard

- Connected devices resolve names like the computer does: with its hosts file, and with the DNS servers of all its networks if the first one does not know a name, as is common while a VPN is up. A test host that opens on the computer opens on the phone, too. Entries with a loopback address are left out, as the device would connect to itself.
- New client configurations use addresses that no local network has, 198.19.0.1 for the device and 198.19.0.53 for its DNS server, instead of 10.0.0.1 and 10.0.0.53. Many routers have the address 10.0.0.1, which could not be reached through the tunnel. Devices already set up keep working; one that scans the new QR code appears with the new address in the list of sources.
- A DNS server for connected devices can be set on the Capture page, right from a failed query, in the settings or with `--set dns_server=192.168.1.1`. The tunnel replaces the DNS server of the phone's Wi-Fi, so names only that server knew could not be opened. It applies to the next query, without a restart or a new QR code; the hosts file is not used then.

### Interface

- The image gallery shows even tiles and can save images: "Save as" in the context menu for one, check boxes, Ctrl, Shift and "Select all" for several, which go into a folder under the names of their URLs without replacing files. A click shows the details beside the gallery instead of leaving it.
- Images are copied as images instead of Base64, in the gallery and in the details, where they can be saved, too.
- The status bar only says that MCP is running. A click opens the settings with the address, which can now be selected there.
- A host selected in the sidebar stays listed while it filters the table, also after the flows were cleared or while other hosts are searched. Before, the filter was still on but nowhere to be seen, and new traffic seemed to be missing. The empty list offers to show all hosts.
- DNS flows are listed under the name they ask for instead of the DNS server, with the result, and the search finds them by name or address. A failed one counts as an error, and over WireGuard its details say why the device cannot open the name and lead to the DNS setting.

## [1.4.1] - 2026-12-23

### Interface

- Korean text shows instead of boxes, in the Korean language pack as well as in captured traffic: a system font for Korean is loaded when the one for Chinese lacks its characters.
- A damaged system font is passed over instead of ending the program at its start.
- The Request tab lists the parameters of the URL next to body and headers, and opens with them when the request has no body. The edit form lists those of the edited URL. They no longer have a tab of their own.

### Plugins

- The plugin repository and the review before an installation show names and descriptions in the language of the interface. Plugins may bring translations, for some languages or the name only; the rest appears as its author wrote it. The index of a repository lists them as `translations`.
- An installed plugin that is not translated into the language of the interface appears as its author wrote it, too, instead of in English.

## [1.4.0] - 2026-12-22

### Changed behaviour

- Stopping a listener (or changing its port or LAN access) ends its connections the regular way: every open flow gets its final hook and is recorded with the error "Proxy stopped." instead of staying in progress. Stopping can take up to 5 seconds; a listener that changes serves new connections in the meantime. The CLI writes such flows to the `-w` file.
- A request whose client went away is cancelled upstream, too. A client that half-closes its connection counts as gone.
- Flows deleted or cleared while in progress do not come back, and marks and comments added meanwhile are kept.
- WireGuard mode does not start if its new key file cannot be protected from other users; before, this was only a warning.
- Message bodies stay in memory; the unused option of the library to spill them to disk is gone.
- In the message editor, bodies longer than 256 KiB are saved, edited in another program and loaded again, as laying out long text blocked the window on every keystroke.
- Installing, enabling or changing a plugin restarts only that plugin. What the others keep in memory and their logs survive; the SDK documents how long a script lives.

### Proxy

- Retry on a new connection when the server closed a kept-alive connection or refused the stream with HTTP/2 `GOAWAY`, instead of answering 502.
- Keep the recorded part of a streamed response that was cut off, and count and hold only the bytes that belong to a body or TCP message. Like WebSockets, TCP connections keep at most their first 10 000 messages unless streamed content is stored in full.
- Relay both directions of a WebSocket at once, so that large transfers in both cannot block each other, and accept messages in many fragments up to the size limit.
- Send valid responses when a hook or plugin replaces the body or framing headers of a response at its headers; the body of the server is not passed on.
- Accept `Content-Length` on `HEAD` and `304` responses from HTTP/2 servers, give up on upstream proxies that do not answer `CONNECT`, and do not let one unreachable HTTP/2 server hold up later streams.
- Decrypt sites whose certificates contain names outside ASCII.
- Datagram modes follow option changes without a restart.
- On Linux and macOS, changing LAN access or restarting the proxy no longer fails at times because Mitmora is reading the system settings.
- Sticky cookies match paths as RFC 6265 requires: `/app` no longer matches `/apple`.

### Interface

- Filtering and searching large captures run in the background, and only new or changed flows are looked at again. Flows keep their number when older ones are dropped at the capacity limit, and dropping them no longer rebuilds the list.
- Body views show every rendered line and stay fluent with minified files; compressed gRPC messages are unpacked in the background within a limit of 16 MiB.
- A view chosen while a large body is being rendered is the one that shows. SVG files count as images.
- Dropped files of several formats are all imported, and files nothing can open are reported.
- Preferences that cannot be read, after going back to an older version for example, no longer reset all the others. A copy of the settings file is kept.
- Switching the system proxy and reading its state no longer block the window.

### Filters and body views

- `~replay`, `~replayq` and `~replays` match replayed flows. In the CLI, `~b` searches decoded bodies and long non-ASCII bodies print as text.
- Nested Protobuf messages are no longer taken for text, and long bodies are cut between characters.

### Plugins

- Requests of `mitmora.fetch` fail if the response was cut off. Bodies too large to decode are reported as such to plugins, and invalid URL, TCP and TLS patches appear in the plugin log.
- Update checks ignore third-party entries that use official plugin IDs. Downloaded packages are deleted after use. Watching plugin folders in development skips `node_modules`.
- Files from plugins that are too large or invalid to save are reported.

### Official plugins

- **Redacted HAR Export 1.0.2** masks WebSocket messages, OAuth codes in `queryString`, binary request bodies and comments, which the published 1.0.1 did not, as well as multipart, line-by-line and large JSON bodies and passwords in URLs. **Files shared earlier may contain such values.** Text bodies above 2 MB are left out, as they cannot be checked.
- **Code & Collection Export 1.0.1** quotes curly quotes for PowerShell and request methods for HTTPie. Generated commands could run code from a captured request.
- **AI Triage Prompts 1.0.1** and **Secret & Security Scanner 1.0.1** mask credentials in JSON, form and multipart fields and in reported URLs. The scanner returns what it found when the time runs out.
- **Protobuf & Binary Decoder 1.0.1** recognizes nested messages that look like text and leaves bodies above 256 KiB or with very many fields alone instead of getting disabled over them. **Endpoint Profiler 1.0.1** opens working filters.
- **OpenAPI & Type Generator 1.0.1** leaves out path segments and field names that are data, **Traffic Alerts 1.0.1** sends addresses without parameters, **Import from Other Tools 1.0.1** keeps `#` and `//` lines of bodies, **Auth Flow Tracer 1.0.1** copes with invalid expiry times, **Streams & LLM Viewer 1.0.2** lists tool calls once and **CORS Unblocker 1.0.1** accepts `http://localhost` without a port. The language packs cover the new texts.

### System integration

- A damaged recovery file no longer blocks switching the system proxy on or off. The bypass list covers all of 172.16.0.0/12, and SOCKS system proxies are not taken for HTTP upstreams.
- Files with settings, keys, exports and recovery data reach the disk before they replace the old ones. WireGuard keys are protected before they are written.
- On Linux, fontconfig finds a font for Chinese text.
- The MSI restores the system proxy when it is uninstalled. The per-user uninstaller asks to quit Mitmora first and stays available if files could not be deleted.

### Project

- `docs/ARCHITECTURE.md` describes the crates, invariants and layering rules. Releases require all CI checks, which now include the fuzz targets.

## [1.3.1] - 2026-12-21

### Interface

- Dialogs share one layout: roomier padding, muted explanatory text, an icon close button and actions aligned to the right; long lists use the window height. Session library entries show their details under the title, and deleting one asks for confirmation in red.
- Plugin repository categories follow the interface language (`Inspect`, `Export`, `Rewrite`, `Security`, `AI`, `Themes`, `Languages`); unknown categories show as published.

### Official plugins

- **Code & Collection Export** (11 code generators; Postman, Insomnia and `.http` exporters) and **CORS Unblocker** (local preflight answers and allow headers for development origins).
- **Mock & Fault Lab**, **OpenAPI & Type Generator**, **Secret & Security Scanner**, **Protobuf & Binary Decoder** (Protobuf, gRPC, gRPC-Web, MessagePack, CBOR), **Import from Other Tools** (Fiddler `.saz`, Charles `.chlsj`, Postman, Insomnia, `.http`), **MCP & JSON-RPC Inspector**, **Endpoint Profiler**, **Auth Flow Tracer**, **Traffic Alerts**, **AI Triage Prompts**, **Developer Themes** (8 themes) and complete **Japanese**, **Korean** and **Traditional Chinese** language packs.

## [1.3.0] - 2026-12-20

### Plugin API 1.2 (backward compatible with `^1.0` / `^1.1` plugins)

- **Exporters & code generators in the desktop app**: `mitmora.exporter` plugins appear in the pre-export review dialog (text or `dataBase64` binary output); `mitmora.codeGenerator` plugins join "Copy as…" in flow details, the flow context menu and editor draft export.
- **Body codecs, importers, filter predicates & keymaps**: `mitmora.bodyCodec` plugs into body inspection and `~b` filtering (decoded views stay read-only unless the codec can re-encode); `mitmora.importer` adds "More → Import via plugin" and drag-and-drop detection; `mitmora.filterPredicate` adds the namespaced `~ext <name>[:<arg>]` filter syntax evaluated off the UI thread; `mitmora.keymap` packs can be selected and persisted in Settings → Appearance.
- **Richer flow access**: `mitmora.flows.get()` now returns `websocketMessages`, `tcpMessages`, `tls`, `serverConn` and `ruleTrace`; new `flows.setMark`, `flows.setComment` and `flows.replay` with re-entrancy protection.
- **Host primitives**: pure, I/O-free `mitmora.encoding` (Base64 / gzip / deflate / zlib with a 4 MiB decompression cap), `mitmora.crypto` (SHA-256, HMAC-SHA256), path-safe `mitmora.assets.readText` / `readBase64`, and `mitmora.extensions.list(point)`.
- **Tiered timeouts & binary I/O**: proxy hot-path hooks keep the 100 ms budget, while actions, jobs, exporters, importers and code generators get a 10 s task budget; `mitmora.fetch` and `saveFile` support Base64 binary payloads.
- **Declarative UI**: new `Collapsible`, `Tabs` and `Bar` nodes, weighted table columns, selectable code blocks with a copy button, and `Textarea` / `Secret` / `Number` form controls.

### Permissions & Plugin Repository

- **Graded flow access** `none < read < annotate < write`: `annotate` lets analysis plugins set marks and comments without being able to rewrite traffic.
- **User-approved fetch hosts**: plugins may declare `fetch_user_hosts`, letting users grant per-plugin destinations (empty by default, desktop-only, never widened over MCP).
- **Repository metadata**: index entries carry `category`, `tags`, `author`, `homepage` and `permissions`; the store filters by category, shows permissions before install and warns when an update requests new permissions.

### Updates

- **New-version notice in the status bar**: a few seconds after launch Mitmora asks GitHub once, in the background, for a newer stable release and shows a quiet notice at the right of the status bar. Clicking it opens Settings → About; closing it hides that version for good until a newer one ships. Failures stay silent, and the check can be turned off with "Check for updates on start-up" in Settings → About.

### Fixes

- Built-in plugin names and descriptions now follow the application language, and external plugins can localize theirs via `plugin-name-<id>` / `plugin-desc-<id>` keys.
- Built-in plugins show their real permissions instead of "no permissions required".
- Plugin lifecycle, rule changes, intercept filter changes and MCP server start/stop are recorded in the plugin log panel.

## [1.2.0] - 2026-12-20

### Proxy, Routing & Network Simulation

- **SOCKS5 / SOCKS5h outbound proxy chaining**: configure direct, HTTP/HTTPS, SOCKS5 (local DNS) or SOCKS5h (remote DNS) upstream proxies with in-memory authentication credentials bound strictly to the configured proxy endpoint (never written to `settings.json` and automatically cleared when switching upstreams). Client replay honors the same upstream routing and records the effective outbound path in flow details.
- **Per-device HTTPS / TLS diagnostics**: inspect per-source client IP onboarding status to distinguish untrusted CA certificates, TLS handshake failures, ignored/pass-through hosts, and filter-hidden flows, with a dedicated HTTPS self-test endpoint.
- **Network condition simulation**: add delay, timeout (disconnect without contacting upstream), byte-accurate response disconnect, and download throttling rules inside rule groups, covering buffered and streaming responses across HTTP/1, HTTP/2 (per-stream reset) and un-decrypted `CONNECT` handshakes.
- **Recording controls & capacity limits**: separate recording toggle (`Ctrl/Cmd+B`, pass-through without hidden breakpoints when paused) from list freezing (`Ctrl/Cmd+P`), add pre-capture scope filtering and configurable flow limits while protecting held intercepted flows from eviction.

### Rules, Inspection & Replay

- **Rule groups, field rewriting & dry-run preview**: organize standard, field-rewrite and network rules into named or mutually exclusive groups with ordering, move-to-top, selective JSON import/export (disabled by default on import), JSON Pointer in-place value patching (including gzip bodies and typed conditions), attribute-preserving Cookie updates, dynamic header variables, and side-effect-free rule preview with request/response diffs.
- **Rule execution trace & jump-to-definition**: inspect the exact hook execution order, hits, overrides and skip reasons per flow, and jump straight to the matching rule definition in Settings or the group editor.
- **Search navigation, saved filters & inspection views**: highlight and step through matches across headers, bodies and WebSocket messages (`F3` / `Shift+F3`) with virtual scrolling into long raw payloads; save named filter presets across restarts; fold/expand JSON trees with search-to-path auto-expansion; filter active WebSocket connections and messages with lossless per-message saving; browse captured PNG/JPEG/GIF/BMP/WebP responses in an image gallery; copy merged `Cookie` headers and save raw, decoded, single-message or full-exchange HTTP payloads without corrupting binary bytes.
- **Batch & scheduled replay queue**: replay selected flows in display order with repeat count (up to 10,000), interval (up to 24h), millisecond scheduling with explicit UTC offset, and upfront spilled-body materialization so clearing or evicting the store cannot break waiting queues.

### Sessions, Editor, MCP & Plugins

- **Profile session library, recovery & mock playback**: save named captures by selection/filter/all, bookmark favorites, search across saved archives and reopen hits in context, import/export portable `.mitm` collections, enable opt-in periodic autosave (built off the UI thread) and unsent draft recovery, and serve saved responses as an independent local mock session (`Mock ×`).
- **Lossless HTTP editor & templates**: edit requests/responses as structured fields, Raw HTTP, hexadecimal bytes, or individual multipart upload headers without touching binary file parts; load/save bodies externally; save named header/request templates (up to 128 KiB) with explicit opt-in `{{name}}` / `{{timestamp}}` / `{{timestamp_ms}}` expansion (bindings stay in memory).
- **Read-only MCP session sharing & script binary write-back**: opt in per named session to expose `list_saved_sessions`, `search_saved_sessions` and `get_saved_flow` over MCP with typed scope isolation, cached archive indexing, byte budgets and concurrency limits; support `bodyBase64` write-back (up to 2 MiB) and `clientIp` in JavaScript script hooks.

### Desktop UI & Hardening

- **Clear protection & pre-export review**: confirm clear operations with hidden and held-flow counts; review retained request/response body bytes, truncated/in-progress counts and excluded non-HTTP counts before exporting HAR, `.mitm`, HTTP or cURL batches, with unified decoding and `@`-prefix safety.
- **Client source aliases & full table column persistence**: filter and alias client source IPs, include sanitized aliases in single-source export names, and persist all visible flow table columns across restarts.
- **Reliability & i18n**: enforce strict Fluent syntax and placeholder checks across `zh-CN` and `en`, localize all editor/template/rule-transfer validation errors, guard async rule previews on `current_thread` runtimes, add RAII concurrency guards for image decoding, unify modal shortcut gating, and surface single-flow replay failures without discarding unsaved drafts.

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
