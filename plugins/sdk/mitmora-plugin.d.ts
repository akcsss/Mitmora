/**
 * Mitmora Plugin API v1.2 — TypeScript type definitions (ADR-0010, FR-PLUG-015).
 *
 * Plugins run inside a sandboxed QuickJS runtime with no direct filesystem, process or raw socket
 * access. Every privileged capability must be declared under `permissions` in `plugin.json`.
 *
 * A script runs from the moment its plugin is enabled until it is disabled, its files change or
 * the user reloads all plugins. Changes to other plugins do not restart it, so what it holds in
 * memory stays. Look up `mitmora.extensions.list` when it is needed instead of once at the start,
 * and keep what must survive a restart in `mitmora.storage`.
 */

export type HookStage =
  | "httpConnect"
  | "tlsClienthello"
  | "requestHeaders"
  | "request"
  | "responseHeaders"
  | "response"
  | "error"
  | "websocketStart"
  | "websocketMessage"
  | "websocketEnd"
  | "tcpStart"
  | "tcpMessage"
  | "tcpEnd"
  | "tcpError";

export type HeaderPair = [name: string, value: string];

export interface RequestSnapshot {
  method: string;
  scheme: string;
  host: string;
  port: number;
  path: string;
  url: string;
  headers: HeaderPair[];
  /** The body decoded from its Content-Encoding, when it is UTF-8 text (up to 2 MiB). */
  bodyText?: string;
  /** The decoded body in base64, when it is binary (up to 2 MiB). */
  bodyBase64?: string;
  bodySize: number;
}

export interface ResponseSnapshot {
  statusCode: number;
  reason: string;
  headers: HeaderPair[];
  /** The body decoded from its Content-Encoding, when it is UTF-8 text (up to 2 MiB). */
  bodyText?: string;
  /** The decoded body in base64, when it is binary (up to 2 MiB). */
  bodyBase64?: string;
  bodySize: number;
}

export interface MessageSnapshot {
  fromClient: boolean;
  text: string;
  size: number;
}

export interface HttpFlowSnapshot {
  stage: HookStage;
  id: string;
  /** Address observed at the proxy. Several devices can share it. */
  clientIp: string;
  request: RequestSnapshot;
  response: ResponseSnapshot | null;
  mark: string;
  comment: string;
  intercepted: boolean;
  websocketMessage: MessageSnapshot | null;
}

/** Payload of a flow hook registered for a TCP stage (`tcpStart`, `tcpMessage`, ...). */
export interface TcpFlowSnapshot {
  stage: HookStage;
  id: string;
  /** Address observed at the proxy. Several devices can share it. */
  clientIp: string;
  serverHost: string | null;
  serverPort: number | null;
  /** The latest message (text up to the script body limit). */
  message: MessageSnapshot | null;
}

/** Payload of a flow hook registered for `tlsClienthello`. */
export interface TlsClientHelloSnapshot {
  stage: "tlsClienthello";
  sni: string | null;
  alpn: string[];
  /** `host:port` of the server, when known. */
  server: string | null;
}

/** Patch a `tlsClienthello` hook may return: `ignore: true` passes the connection through. */
export interface TlsClientHelloPatch {
  ignore?: boolean;
}

/** What a flow hook receives, depending on the stage it runs at. */
export type FlowHookPayload = HttpFlowSnapshot | TcpFlowSnapshot | TlsClientHelloSnapshot;

export interface RequestPatch {
  method?: string;
  url?: string;
  setHeaders?: HeaderPair[];
  removeHeaders?: string[];
  bodyText?: string;
  /** Decoded binary body (max 2 MiB). Mutually exclusive with bodyText. */
  bodyBase64?: string;
}

export interface ResponsePatch {
  statusCode?: number;
  reason?: string;
  setHeaders?: HeaderPair[];
  removeHeaders?: string[];
  bodyText?: string;
  /** Decoded binary body (max 2 MiB). Mutually exclusive with bodyText. */
  bodyBase64?: string;
}

export interface SyntheticResponse {
  statusCode: number;
  reason?: string;
  headers?: HeaderPair[];
  bodyText?: string;
  /** Decoded binary body (max 2 MiB). Mutually exclusive with bodyText. */
  bodyBase64?: string;
}

/**
 * Mutations returned by a flow hook.
 * - With `flows: "annotate"`, only `mark` and `comment` are applied.
 * - With `flows: "write"`, all fields may be applied.
 */
export interface FlowHookPatch {
  request?: RequestPatch;
  response?: ResponsePatch;
  /** Short-circuit the upstream request and answer immediately with a synthetic response. */
  respond?: SyntheticResponse;
  kill?: boolean;
  intercept?: boolean;
  mark?: string;
  comment?: string;
  dropMessage?: boolean;
  messageText?: string;
}

export interface PluginFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  /** UTF-8 request body. Mutually exclusive with `bodyBase64`. */
  body?: string;
  /** Base64-encoded binary request body. Mutually exclusive with `body`. */
  bodyBase64?: string;
}

export interface PluginFetchResponse {
  status: number;
  headers: Record<string, string>;
  /** Response body as UTF-8 text (lossy for binary payloads). */
  body: string;
  /** Exact Base64-encoded response bytes. */
  bodyBase64?: string;
}

export type TextTone =
  | "normal"
  | "muted"
  | "strong"
  | "accent"
  | "success"
  | "warning"
  | "error";

export type LocalizedText = string | { key: string; default: string };

export type FormField = { id: string; label: string } & (
  | { type: "text"; value: string }
  | { type: "textarea"; value: string; rows?: number }
  | { type: "secret"; value: string }
  | { type: "number"; value: number; min?: number; max?: number; step?: number }
  | { type: "checkbox"; value: boolean }
  | { type: "select"; value: string; options: { value: string; label: string }[] }
);

export interface TabItem {
  id: string;
  label: string;
  content: UiNode;
}

export type UiNode =
  | { type: "text"; text: string; tone?: TextTone }
  | { type: "code"; language?: string; content: string }
  | { type: "keyValue"; rows: [string, string][] }
  | { type: "table"; columns: string[]; rows: string[][]; weights?: number[] }
  | {
      type: "actionTable";
      columns: string[];
      rows: { cells: string[]; value: string }[];
      label: string;
      action: string;
      weights?: number[];
    }
  | { type: "badge"; label: string; tone?: TextTone }
  | { type: "button"; label: string; action: string }
  | { type: "form"; id: string; fields: FormField[]; label: string; action: string }
  | { type: "collapsible"; title: string; open?: boolean; children: UiNode[] }
  | { type: "tabs"; id: string; tabs: TabItem[] }
  | { type: "bar"; label: string; value: number; detail?: string; tone?: TextTone }
  | { type: "divider" }
  | { type: "column"; children: UiNode[] }
  | { type: "row"; children: UiNode[] };

/** Optional entry in the descriptor's `extensions["mitmora.toolWindow"]` array. */
export interface ToolWindowContribution {
  id: string;
  title?: LocalizedText;
  icon?: "chart" | "code" | "shield" | "stream" | "search";
}

/** Optional plugin settings page listed on the installed plugin's card. */
export type SettingsPageContribution = Omit<ToolWindowContribution, "icon">;
/** Optional filterable traffic column. */
export type FlowColumnContribution = Pick<ToolWindowContribution, "id" | "title">;
/** Optional detail tab; live tabs are refreshed as selected flow snapshots arrive. */
export interface FlowDetailTabContribution {
  id: string;
  title?: LocalizedText;
  live?: boolean;
}

export type UiRenderContext =
  | { flowId: string; locale: string }
  | { toolWindowId: string; flowIds: string[]; locale: string }
  | { settingsPageId: string; flowIds: string[]; locale: string };

export interface ContentSpan {
  kind?:
    | "plain"
    | "key"
    | "string"
    | "number"
    | "bool"
    | "null"
    | "punctuation"
    | "keyword"
    | "comment"
    | "tag"
    | "attr"
    | "header"
    | "offset"
    | "hex"
    | "error";
  text: string;
}

export interface ContentViewOutput {
  description: string;
  lines: { spans: ContentSpan[] }[];
}

/** One flow in `mitmora.flows.list()`. */
export interface FlowSummary {
  id: string;
  /** Address observed at the proxy. Several devices can share it. */
  clientIp: string;
  type: "http" | "tcp" | "udp" | "dns";
  method?: string;
  url?: string;
  host?: string;
  statusCode?: number | null;
  contentType?: string | null;
  size?: number;
  timestamp?: number;
  durationMs?: number | null;
  mark?: string;
  comment?: string;
  error?: string | null;
}

/** A message in `mitmora.flows.get()`, with its decoded body. */
export interface FlowMessage {
  headers: HeaderPair[];
  httpVersion: string;
  bodySize: number;
  bodyText?: string;
  bodyBase64?: string;
}

export interface TlsHandshakeDetail {
  sni: string | null;
  version: string | null;
  cipher: string | null;
  alpn: string | null;
}

export interface ServerConnDetail {
  address: string | null;
  peername: string | null;
  via: string | null;
}

export interface WebSocketMessageDetail {
  fromClient: boolean;
  isText: boolean;
  text: string | null;
  base64: string | null;
  size: number;
  truncated: boolean;
  timestamp: number;
}

export interface TcpMessageDetail {
  fromClient: boolean;
  text: string | null;
  base64: string;
  size: number;
  truncated: boolean;
  timestamp: number;
}

export interface RuleTraceDetail {
  steps: { option: string; source: string; stage: string; outcome: string }[];
  omitted: number;
}

/** One flow in full, from `mitmora.flows.get()` and passed to `mitmora.codeGenerator`. */
export interface FlowDetail extends FlowSummary {
  request?: FlowMessage & { method: string; url: string };
  response?: (FlowMessage & { statusCode: number; reason: string }) | null;
  serverConn?: ServerConnDetail;
  tls?: { client: TlsHandshakeDetail | null; server: TlsHandshakeDetail | null };
  websocketMessages?: WebSocketMessageDetail[];
  websocketOmitted?: number;
  websocketOmittedBytes?: number;
  tcpMessages?: TcpMessageDetail[];
  tcpOmitted?: number;
  tcpOmittedBytes?: number;
  ruleTrace?: RuleTraceDetail;
}

export interface ActionContext {
  flowIds: string[];
  locale: string;
  toolWindowId?: string;
  settingsPageId?: string;
  detailTabId?: string;
  /** Form fields by id (text/number/boolean) or a clicked action table row under `row`. */
  values?: Record<string, string | number | boolean>;
}

export interface PluginJob {
  label: string;
  /** Id registered with onJobStep. */
  step: string;
  /** The host invokes the step once per item, with at most 500 items. */
  items: unknown[];
  /** Optional id registered with onJobFinish; only called on successful completion. */
  finish?: string;
}

/** What an action handler may ask the interface to do. */
export interface ActionResult {
  /** Shown as a toast. */
  notify?: string;
  /** Put on the clipboard. */
  copy?: string;
  /** Offered for saving through a file dialog (give either `text` or `base64`). */
  saveFile?: { name: string; text?: string; base64?: string };
  navigate?:
    | { type: "flow"; id: string }
    | { type: "filter"; query: string }
    | { type: "tool"; id: string };
  job?: PluginJob;
}

/** Input of a content view: the body, already decoded. */
export interface ContentViewInput {
  contentType: string;
  bodyText?: string;
  bodyBase64?: string;
  size: number;
}

/**
 * Input of a `mitmora.bodyCodec` decoder (runs in read-only evaluation mode; side-effecting
 * host bindings are rejected). UTF-8 bodies arrive in `bodyText`; binary bodies arrive in
 * `bodyBase64` (mutually exclusive, max 2 MiB). Requires `permissions.flows >= "read"`.
 */
export interface BodyCodecInput {
  /** `null` when a built-in decoder already stripped `Content-Encoding` or none was present. */
  contentEncoding: string | null;
  contentType: string | null;
  bodyBase64: string | null;
  bodyText: string | null;
  size: number;
}

/** Return value of a `mitmora.bodyCodec` decoder (`null` skips decoding). */
export type BodyCodecOutput =
  | string
  | { bodyText?: string; bodyBase64?: string }
  | null
  | void;

/**
 * Input of a `mitmora.filterPredicate` handler (`~ext name`, `~ext name:arg`,
 * `~ext pluginId:id[:arg]` or `~ext pluginId/id[:arg]`).
 *
 * Runs in read-only evaluation mode (side-effecting host bindings are rejected) and requires
 * `permissions.flows >= "read"`. HTTP flows are supplied without bodies (`FlowBodies::None`).
 */
export interface FilterPredicateInput {
  arg: string | null;
  flow: FlowDetail;
}

/**
 * Return value of a `mitmora.exporter` handler (text string or structured text/base64,
 * max 16 MiB). `filename` and `mimeType` are forwarded to MCP callers; desktop Save dialogs
 * derive their default extension from the manifest's `extension` field.
 */
export type ExporterOutput =
  | string
  | { text?: string; base64?: string; filename?: string; mimeType?: string };

/**
 * Input of a `mitmora.importer` handler (max 2 MiB). UTF-8 files arrive in `text`; binary files
 * arrive in `base64` (mutually exclusive).
 */
export interface ImporterInput {
  fileName: string;
  text: string | null;
  base64: string | null;
  size: number;
}

/** One HTTP exchange produced by a `mitmora.importer` handler. */
export interface ImportedFlowSpec {
  method?: string;
  url: string;
  requestHeaders?: HeaderPair[];
  requestBodyText?: string;
  requestBodyBase64?: string;
  statusCode?: number;
  reason?: string;
  responseHeaders?: HeaderPair[];
  responseBodyText?: string;
  responseBodyBase64?: string;
  comment?: string;
  mark?: string;
  timestamp?: number;
}

/** Binary or UTF-8 input accepted by `mitmora.encoding` and `mitmora.crypto`. */
export type BytesInput = string | { base64: string };

export interface MitmoraApi {
  log(level: "info" | "warn" | "error", message: string): void;
  storage: {
    get<T = unknown>(key: string): T | null;
    set(key: string, value: unknown): void;
    delete(key: string): boolean;
    keys(): string[];
  };
  /**
   * Outbound HTTP(S) client gated by `permissions.fetch` and optional user-granted hosts
   * (`permissions.fetchUserHosts`).
   */
  fetch(url: string, options?: PluginFetchOptions): PluginFetchResponse;
  notify(title: string, body: string): void;
  /** Captured flows; gated by `permissions.flows` (`read`, `annotate` or `write`). */
  flows: {
    /** The newest flows matching a mitmproxy filter (all if omitted), oldest first; at most 1000. */
    list(filter?: string | null, limit?: number): FlowSummary[];
    /** One flow with headers, decoded bodies, TLS, WebSocket/TCP messages and rule trace, or `null`. */
    get(id: string, options?: { body?: "all" | "request" | "none" }): FlowDetail | null;
    /** The HTTP flows among `ids` as a HAR 1.2 JSON string. */
    har(ids: string[]): string;
    /** Sets the flow marker string (requires `flows: "annotate"` or `"write"`). */
    setMark(id: string, mark: string): boolean;
    /** Sets the flow comment text (requires `flows: "annotate"` or `"write"`). */
    setComment(id: string, comment: string): boolean;
    /**
     * Replays a copy of a stored HTTP flow and returns the new flow id (requires
     * `flows: "write"`). Not allowed inside hot-path `flowHook` or read-only evaluation hooks.
     */
    replay(id: string): string;
  };
  clipboard: {
    write(text: string): void;
  };
  /**
   * Pure zero-I/O encoding and bounded compression helpers (4 MiB output limit).
   * Binary-returning functions (`gzipCompress`, `gzipDecompress`, `deflateCompress`,
   * `deflateDecompress`, `zlibDecompress`) return standard Base64 strings; `*Text` and
   * `base64Decode` require valid UTF-8 and throw on binary bytes.
   */
  encoding: {
    base64Encode(input: BytesInput): string;
    /** Decodes standard Base64 to a UTF-8 string (throws if bytes are not valid UTF-8). */
    base64Decode(base64: string): string;
    /** Compresses UTF-8 text or `{ base64 }` bytes with gzip and returns Base64. */
    gzipCompress(input: BytesInput): string;
    /** Decompresses gzip Base64 bytes and returns Base64. */
    gzipDecompress(base64: string): string;
    /** Decompresses gzip Base64 bytes as UTF-8 text. */
    gzipDecompressText(base64: string): string;
    /** Compresses UTF-8 text or `{ base64 }` bytes with raw deflate and returns Base64. */
    deflateCompress(input: BytesInput): string;
    /** Decompresses raw deflate Base64 bytes and returns Base64. */
    deflateDecompress(base64: string): string;
    /** Decompresses raw deflate Base64 bytes as UTF-8 text. */
    deflateDecompressText(base64: string): string;
    /** Decompresses zlib-wrapped deflate Base64 bytes and returns Base64. */
    zlibDecompress(base64: string): string;
    /** Decompresses zlib-wrapped deflate Base64 bytes as UTF-8 text. */
    zlibDecompressText(base64: string): string;
  };
  /** Pure zero-I/O SHA-256 and HMAC-SHA256 helpers. */
  crypto: {
    sha256Hex(input: BytesInput): string;
    sha256Base64(input: BytesInput): string;
    hmacSha256Hex(key: BytesInput, input: BytesInput): string;
    hmacSha256Base64(key: BytesInput, input: BytesInput): string;
  };
  /** Read-only access to files bundled inside this plugin's own directory (max 2 MiB). */
  assets: {
    readText(relativePath: string): string;
    readBase64(relativePath: string): string;
  };
  /** Read-only discovery of active extensions contributed by loaded plugins. */
  extensions: {
    list(point: string): { plugin: string; extension: Record<string, unknown> }[];
  };
  onFlowHook(
    id: string,
    handler: (flow: FlowHookPayload) => FlowHookPatch | TlsClientHelloPatch | null | void,
  ): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onRuleType(id: string, handler: (input: Record<string, unknown>) => unknown): void;
  /** Decodes custom encodings or content types transparently for inspection and `~b` filtering. */
  onBodyCodec(id: string, handler: (input: BodyCodecInput) => BodyCodecOutput): void;
  onContentView(
    id: string,
    handler: (input: ContentViewInput) => ContentViewOutput,
  ): void;
  /** Evaluates a custom `~ext name` or `~ext name:arg` filter predicate. */
  onFilterPredicate(id: string, handler: (input: FilterPredicateInput) => boolean): void;
  /** Exports flows as text or Base64 binary; shown in the desktop export dialog and MCP. */
  onExporter(id: string, handler: (input: { flowIds: string[] }) => ExporterOutput): void;
  /** Imports captured flows from a custom file format; shown in the More menu and file drops. */
  onImporter(
    id: string,
    handler: (input: ImporterInput) => ImportedFlowSpec[] | { flows: ImportedFlowSpec[] },
  ): void;
  /** Generates source code for an HTTP flow; shown in "Copy as…" and draft export menus. */
  onCodeGenerator(
    id: string,
    handler: (flow: FlowDetail) => string | { code: string },
  ): void;
  /**
   * An action from `plugin.json` (groups `FlowContextMenu`, `FlowDetailToolbar`, `MainToolbar`),
   * or an interaction in a plugin view. A manifest action can require a selection.
   */
  onAction(id: string, handler: (context: ActionContext) => ActionResult | void): void;
  /** Draws a detail tab, tool window or settings page. */
  onUiRender(id: string, handler: (context: UiRenderContext) => UiNode): void;
  /** Return one string or null per id, in the same order as the input batch. */
  onFlowColumn(
    id: string,
    handler: (input: { flowIds: string[]; locale: string }) => (string | null)[],
  ): void;
  /** A summary is kept in Background tasks, including after cancellation. */
  onJobStep(
    id: string,
    handler: (input: { context: ActionContext; item: unknown; index: number }) =>
      | { summary?: string; value?: unknown }
      | void,
  ): void;
  /** Receives ordered step values, with an aggregate serialized limit of 8 MiB. */
  onJobFinish(
    id: string,
    handler: (input: { context: ActionContext; results: unknown[] }) => ActionResult | void,
  ): void;
  onMcpTool(id: string, handler: (args: Record<string, unknown>) => unknown): void;
  /** A string is one user message; or return a description and messages. */
  onMcpPrompt(
    id: string,
    handler: (args: Record<string, unknown>) =>
      | string
      | { description?: string; messages: { role?: "user" | "assistant"; text: string }[] },
  ): void;
  /** The resource's text, or the text with its MIME type. */
  onMcpResource(
    id: string,
    handler: (args: { uri: string }) => string | { text: string; mimeType?: string },
  ): void;
  onCliCommand(id: string, handler: (args: Record<string, unknown>) => unknown): void;
  onEvent(topic: string, handler: (event: Record<string, unknown>) => void): void;
}

declare global {
  const mitmora: MitmoraApi;
}
