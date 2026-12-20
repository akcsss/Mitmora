/**
 * Mitmora Plugin API v1 — TypeScript type definitions (ADR-0010, FR-PLUG-015).
 *
 * Plugins run inside a sandboxed QuickJS runtime with no direct filesystem, process or raw socket
 * access. Every privileged capability must be declared under `permissions` in `plugin.json`.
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
  body?: string;
}

export interface PluginFetchResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export type TextTone =
  | "normal"
  | "muted"
  | "strong"
  | "accent"
  | "success"
  | "warning"
  | "error";

export type FormField = { id: string; label: string } & (
  | { type: "text"; value: string }
  | { type: "checkbox"; value: boolean }
  | { type: "select"; value: string; options: { value: string; label: string }[] }
);

export type UiNode =
  | { type: "text"; text: string; tone?: TextTone }
  | { type: "code"; language?: string; content: string }
  | { type: "keyValue"; rows: [string, string][] }
  | { type: "table"; columns: string[]; rows: string[][] }
  | { type: "actionTable"; columns: string[]; rows: { cells: string[]; value: string }[]; label: string; action: string }
  | { type: "badge"; label: string; tone?: TextTone }
  | { type: "button"; label: string; action: string }
  | { type: "form"; id: string; fields: FormField[]; label: string; action: string }
  | { type: "divider" }
  | { type: "column"; children: UiNode[] }
  | { type: "row"; children: UiNode[] };

/** Optional entry in the descriptor's `extensions["mitmora.toolWindow"]` array. */
export interface ToolWindowContribution {
  id: string;
  title?: string | { key: string; default: string };
  icon?: "chart" | "code" | "shield" | "stream" | "search";
}

/** Optional plugin settings page listed on the installed plugin's card. */
export type SettingsPageContribution = Omit<ToolWindowContribution, "icon">;
/** Optional filterable traffic column. */
export type FlowColumnContribution = Pick<ToolWindowContribution, "id" | "title">;
/** Optional detail tab; live tabs are refreshed as selected flow snapshots arrive. */
export interface FlowDetailTabContribution {
  id: string;
  title?: string;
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

/** One flow in full, from `mitmora.flows.get()`. */
export interface FlowDetail extends FlowSummary {
  request?: FlowMessage & { method: string; url: string };
  response?: (FlowMessage & { statusCode: number; reason: string }) | null;
}

export interface ActionContext {
  flowIds: string[];
  locale: string;
  toolWindowId?: string;
  settingsPageId?: string;
  detailTabId?: string;
  /** Form fields by id or a clicked action table row under `row`. */
  values?: Record<string, string | boolean>;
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
  /** Offered for saving through a file dialog. */
  saveFile?: { name: string; text: string };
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

export interface MitmoraApi {
  log(level: "info" | "warn" | "error", message: string): void;
  storage: {
    get<T = unknown>(key: string): T | null;
    set(key: string, value: unknown): void;
    delete(key: string): boolean;
    keys(): string[];
  };
  fetch(url: string, options?: PluginFetchOptions): PluginFetchResponse;
  notify(title: string, body: string): void;
  /** Captured flows; needs the `flows` permission (`read` or `write`). */
  flows: {
    /** The newest flows matching a mitmproxy filter (all if omitted), oldest first; at most 1000. */
    list(filter?: string | null, limit?: number): FlowSummary[];
    /** One flow with headers and decoded bodies, or `null`. */
    get(id: string, options?: { body?: "all" | "request" | "none" }): FlowDetail | null;
    /** The HTTP flows among `ids` as a HAR 1.2 JSON string. */
    har(ids: string[]): string;
  };
  clipboard: {
    write(text: string): void;
  };
  onFlowHook(
    id: string,
    handler: (flow: FlowHookPayload) => FlowHookPatch | TlsClientHelloPatch | null | void,
  ): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onRuleType(id: string, handler: (input: Record<string, unknown>) => unknown): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onBodyCodec(id: string, handler: (input: Record<string, unknown>) => unknown): void;
  onContentView(
    id: string,
    handler: (input: ContentViewInput) => ContentViewOutput,
  ): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onFilterPredicate(id: string, handler: (input: Record<string, unknown>) => boolean): void;
  /** Exports flows as text. Reached through the MCP tool `export_with_plugin`. */
  onExporter(id: string, handler: (input: { flowIds: string[] }) => string): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onImporter(id: string, handler: (input: Record<string, unknown>) => unknown): void;
  /** @experimental Accepted, but not called by Mitmora yet (shown as a plugin warning). */
  onCodeGenerator(id: string, handler: (input: Record<string, unknown>) => string): void;
  /**
   * An action from `plugin.json` (groups `FlowContextMenu`, `FlowDetailToolbar`, `MainToolbar`),
   * or an interaction in a plugin view. A manifest action can require a selection.
   */
  onAction(id: string, handler: (context: ActionContext) => ActionResult | void): void;
  /** Draws a detail tab, tool window or settings page. */
  onUiRender(id: string, handler: (context: UiRenderContext) => UiNode): void;
  /** Return one string or null per id, in the same order as the input batch. */
  onFlowColumn(id: string, handler: (input: { flowIds: string[]; locale: string }) => (string | null)[]): void;
  /** A summary is kept in Background tasks, including after cancellation. */
  onJobStep(id: string, handler: (input: { context: ActionContext; item: unknown; index: number }) =>
    { summary?: string; value?: unknown } | void): void;
  /** Receives ordered step values, with an aggregate serialized limit of 8 MiB. */
  onJobFinish(id: string, handler: (input: { context: ActionContext; results: unknown[] }) => ActionResult | void): void;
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
