# Changelog

All notable changes to Mitmora are documented in this file.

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
