// MCP & JSON-RPC Inspector: JSON-RPC methods in the traffic table, MCP calls explained, and
// model, token usage and reasoning of (non-streaming) LLM API calls.

const STRINGS = {
  en: {
    none: "Not a JSON-RPC or LLM API request.",
    request: "Request", response: "Response", pending: "Waiting for the response…",
    method: "Method", id: "ID", params: "Params", result: "Result", error: "Error",
    notification: "notification (no response expected)", batch: (n) => "Batch of " + n,
    session: "MCP session", protocol: "Protocol version", client: "Client", server: "Server",
    capabilities: "Capabilities", tool: "Tool", tools: (n) => "Tools · " + n, name: "Name",
    description: "Description", arguments: "Arguments", content: "Content", isError: "Tool reported an error",
    resources: (n) => "Resources · " + n, prompts: (n) => "Prompts · " + n, uri: "URI",
    model: "Model", provider: "API", usage: "Token usage", input: "Input", output: "Output",
    reasoning: "Reasoning", cached: "Cached input", cacheWrite: "Cache write", total: "Total",
    reply: "Reply", thinking: "Reasoning text", toolCalls: "Tool calls", finish: "Stop reason",
    messages: "Messages", maxTokens: "Max tokens", temperature: "Temperature", stream: "Streaming",
    streamNote: "Streaming response: open the Streams & LLM Viewer tab for the reply as it arrives.",
    yes: "yes", no: "no",
  },
  zh: {
    none: "不是 JSON-RPC 或大模型 API 请求。",
    request: "请求", response: "响应", pending: "等待响应…",
    method: "方法", id: "ID", params: "参数", result: "结果", error: "错误",
    notification: "通知（不需要响应）", batch: (n) => "批量请求 · " + n,
    session: "MCP 会话", protocol: "协议版本", client: "客户端", server: "服务端",
    capabilities: "能力", tool: "工具", tools: (n) => "工具 · " + n, name: "名称",
    description: "说明", arguments: "参数", content: "内容", isError: "工具返回了错误",
    resources: (n) => "资源 · " + n, prompts: (n) => "提示词 · " + n, uri: "URI",
    model: "模型", provider: "API", usage: "Token 用量", input: "输入", output: "输出",
    reasoning: "推理", cached: "缓存命中", cacheWrite: "缓存写入", total: "合计",
    reply: "回复", thinking: "推理内容", toolCalls: "工具调用", finish: "结束原因",
    messages: "消息数", maxTokens: "最大 token", temperature: "温度", stream: "流式",
    streamNote: "流式响应：可在「Streams & LLM Viewer」标签页查看实时回复。",
    yes: "是", no: "否",
  },
};

const MAX_COLUMN_BODY = 64 * 1024;
const MAX_TEXT = 4000;

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of headers || []) if (key.toLowerCase() === wanted) return value;
  return null;
}

function parseJson(text) {
  if (typeof text !== "string" || !/^\s*[[{]/.test(text)) return null;
  try {
    return JSON.parse(text);
  } catch (_) {
    return null;
  }
}

/** JSON-RPC messages in a body: a single message, a batch, or SSE `data:` events. */
function rpcMessages(message) {
  if (!message || typeof message.bodyText !== "string") return [];
  const type = String(header(message.headers, "content-type") || "");
  let values = [];
  if (/text\/event-stream/i.test(type)) {
    for (const line of message.bodyText.split(/\r?\n/)) {
      if (line.startsWith("data:")) {
        const value = parseJson(line.slice(5));
        if (value) values.push(value);
      }
    }
  } else {
    const value = parseJson(message.bodyText);
    if (value) values = Array.isArray(value) ? value : [value];
  }
  return values.filter((v) => v && typeof v === "object" && v.jsonrpc === "2.0");
}

function shorten(text, max) {
  const value = String(text);
  return value.length > max ? value.slice(0, max - 1) + "…" : value;
}

function pretty(value) {
  return shorten(JSON.stringify(value, null, 2), MAX_TEXT);
}

/** A one-line label for a JSON-RPC request, with the MCP target when there is one. */
function rpcLabel(message) {
  const params = message.params || {};
  if (message.method === "tools/call" && params.name) return "tools/call · " + params.name;
  if (message.method === "prompts/get" && params.name) return "prompts/get · " + params.name;
  if (message.method === "resources/read" && params.uri) return "resources/read · " + shorten(params.uri, 60);
  return String(message.method || "");
}

// ---------------------------------------------------------------------------------------------
// LLM APIs

function llmProvider(url, body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const path = String(url).split("?")[0];
  if (/\/v1\/messages$/.test(path) && body.model) return "Anthropic Messages";
  if (/\/responses$/.test(path) && body.model) return "OpenAI Responses";
  if (/\/chat\/completions$/.test(path) && body.model) return /deepseek/i.test(url) ? "DeepSeek" : "OpenAI Chat";
  if (/:(stream)?[gG]enerateContent$/.test(path)) return "Gemini";
  if (/\/api\/(chat|generate)$/.test(path) && body.model) return "Ollama";
  return null;
}

function geminiModel(url) {
  const match = /\/models\/([^/:?]+)/.exec(String(url));
  return match ? match[1] : "";
}

function textOf(value) {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(textOf).filter(Boolean).join("\n");
  if (value && typeof value === "object") return textOf(value.text || value.content || "");
  return "";
}

/** Model, usage, reply, reasoning and tool calls of an LLM response body. */
function llmResponse(provider, data) {
  const out = { usage: [], reply: "", thinking: "", toolCalls: [], finish: "" };
  if (!data || typeof data !== "object") return out;
  const usage = data.usage || {};
  const add = (key, value) => {
    if (Number.isFinite(value)) out.usage.push([key, value]);
  };
  if (provider === "Anthropic Messages") {
    add("input", usage.input_tokens);
    add("output", usage.output_tokens);
    add("cached", usage.cache_read_input_tokens);
    add("cacheWrite", usage.cache_creation_input_tokens);
    for (const block of data.content || []) {
      if (block.type === "text") out.reply += block.text;
      else if (block.type === "thinking") out.thinking += block.thinking || "";
      else if (block.type === "tool_use") out.toolCalls.push([block.name, JSON.stringify(block.input)]);
    }
    out.finish = data.stop_reason || "";
  } else if (provider === "OpenAI Responses") {
    add("input", usage.input_tokens);
    add("output", usage.output_tokens);
    add("reasoning", (usage.output_tokens_details || {}).reasoning_tokens);
    add("cached", (usage.input_tokens_details || {}).cached_tokens);
    for (const item of data.output || []) {
      if (item.type === "message") out.reply += textOf((item.content || []).map((c) => c.text || ""));
      else if (item.type === "reasoning") out.thinking += textOf((item.summary || []).map((s) => s.text || ""));
      else if (item.type === "function_call") out.toolCalls.push([item.name, item.arguments || ""]);
    }
    out.finish = data.status || "";
  } else if (provider === "OpenAI Chat" || provider === "DeepSeek") {
    add("input", usage.prompt_tokens);
    add("output", usage.completion_tokens);
    add("reasoning", (usage.completion_tokens_details || {}).reasoning_tokens);
    add("cached", (usage.prompt_tokens_details || {}).cached_tokens ?? usage.prompt_cache_hit_tokens);
    const choice = (data.choices || [])[0] || {};
    const message = choice.message || {};
    out.reply = textOf(message.content);
    out.thinking = message.reasoning_content || message.reasoning || "";
    for (const call of message.tool_calls || []) {
      if (call.function) out.toolCalls.push([call.function.name, call.function.arguments || ""]);
    }
    out.finish = choice.finish_reason || "";
  } else if (provider === "Gemini") {
    const meta = data.usageMetadata || {};
    add("input", meta.promptTokenCount);
    add("output", meta.candidatesTokenCount);
    add("reasoning", meta.thoughtsTokenCount);
    add("cached", meta.cachedContentTokenCount);
    const candidate = (data.candidates || [])[0] || {};
    for (const part of (candidate.content || {}).parts || []) {
      if (part.thought) out.thinking += part.text || "";
      else if (part.text) out.reply += part.text;
      else if (part.functionCall) out.toolCalls.push([part.functionCall.name, JSON.stringify(part.functionCall.args || {})]);
    }
    out.finish = candidate.finishReason || "";
  } else if (provider === "Ollama") {
    add("input", data.prompt_eval_count);
    add("output", data.eval_count);
    out.reply = textOf((data.message || {}).content || data.response || "");
    out.thinking = (data.message || {}).thinking || data.thinking || "";
    out.finish = data.done_reason || "";
  }
  if (out.usage.length > 1) out.usage.push(["total", out.usage.filter(([k]) => k === "input" || k === "output").reduce((s, [, v]) => s + v, 0)]);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Column, predicate and detail tab

mitmora.onFlowColumn("rpc", ({ flowIds }) => flowIds.map((id) => {
  const summary = mitmora.flows.get(id, { body: "none" });
  if (!summary || summary.type !== "http" || !summary.request) return null;
  const request = summary.request;
  if (!request.bodySize || request.bodySize > MAX_COLUMN_BODY) return null;
  const flow = mitmora.flows.get(id, { body: "request" });
  const body = flow && flow.request && flow.request.bodyText;
  if (!body || (!body.includes("jsonrpc") && !body.includes("model") && !/generateContent/.test(flow.url))) return null;
  const messages = rpcMessages(flow.request);
  if (messages.length > 1) return "batch ×" + messages.length;
  if (messages.length === 1) return rpcLabel(messages[0]) || null;
  const data = parseJson(body);
  const provider = llmProvider(flow.url, data);
  if (!provider) return null;
  return (data.model || geminiModel(flow.url)) + " · " + provider;
}));

mitmora.onFilterPredicate("mcp", ({ flow }) => {
  const headers = flow && flow.request && flow.request.headers;
  return Boolean(header(headers, "mcp-session-id") || header(headers, "mcp-protocol-version"));
});

function mcpDetails(request, responses, t) {
  const nodes = [];
  const method = request.method;
  const result = (responses.find((r) => r.id === request.id) || {}).result;
  if (method === "initialize") {
    const params = request.params || {};
    const rows = [[t.protocol, String(params.protocolVersion || "")]];
    if (params.clientInfo) rows.push([t.client, (params.clientInfo.name || "") + " " + (params.clientInfo.version || "")]);
    if (result && result.serverInfo) rows.push([t.server, (result.serverInfo.name || "") + " " + (result.serverInfo.version || "")]);
    if (result && result.capabilities) rows.push([t.capabilities, Object.keys(result.capabilities).join(", ")]);
    nodes.push({ type: "keyValue", rows });
  } else if (method === "tools/list" && result && Array.isArray(result.tools)) {
    nodes.push({ type: "collapsible", title: t.tools(result.tools.length), open: true, children: [{
      type: "table", columns: [t.name, t.description], weights: [1, 3],
      rows: result.tools.map((tool) => [String(tool.name), shorten(tool.description || "", 300)]),
    }] });
  } else if (method === "tools/call") {
    const params = request.params || {};
    nodes.push({ type: "keyValue", rows: [[t.tool, String(params.name || "")]] });
    nodes.push({ type: "code", language: "json", content: pretty(params.arguments || {}) });
    if (result) {
      if (result.isError) nodes.push({ type: "badge", label: t.isError, tone: "error" });
      const text = textOf((result.content || []).filter((c) => c.type === "text"));
      if (text) nodes.push({ type: "collapsible", title: t.content, open: true, children: [{ type: "code", content: shorten(text, MAX_TEXT) }] });
    }
  } else if (method === "resources/list" && result && Array.isArray(result.resources)) {
    nodes.push({ type: "collapsible", title: t.resources(result.resources.length), open: true, children: [{
      type: "table", columns: [t.uri, t.name], weights: [2, 1],
      rows: result.resources.map((r) => [String(r.uri), String(r.name || "")]),
    }] });
  } else if (method === "prompts/list" && result && Array.isArray(result.prompts)) {
    nodes.push({ type: "collapsible", title: t.prompts(result.prompts.length), open: true, children: [{
      type: "table", columns: [t.name, t.description], weights: [1, 3],
      rows: result.prompts.map((p) => [String(p.name), shorten(p.description || "", 300)]),
    }] });
  }
  return nodes;
}

function rpcView(flow, requests, t) {
  const responses = rpcMessages(flow.response);
  const children = [];
  const session = header(flow.request.headers, "mcp-session-id") || (flow.response && header(flow.response.headers, "mcp-session-id"));
  if (session) children.push({ type: "keyValue", rows: [[t.session, session]] });
  if (requests.length > 1) children.push({ type: "badge", label: t.batch(requests.length), tone: "accent" });
  for (const request of requests) {
    const notification = request.id === undefined;
    const rows = [[t.method, rpcLabel(request)], [t.id, notification ? t.notification : JSON.stringify(request.id)]];
    children.push({ type: "keyValue", rows });
    children.push(...mcpDetails(request, responses, t));
    if (request.params !== undefined && request.method !== "tools/call") {
      children.push({ type: "collapsible", title: t.params, children: [{ type: "code", language: "json", content: pretty(request.params) }] });
    }
    const response = responses.find((r) => r.id !== undefined && r.id === request.id);
    if (response && response.error) {
      children.push({ type: "badge", label: t.error + " " + response.error.code, tone: "error" },
        { type: "code", language: "json", content: pretty(response.error) });
    } else if (response) {
      children.push({ type: "collapsible", title: t.result, children: [{ type: "code", language: "json", content: pretty(response.result) }] });
    } else if (!notification && !flow.response) {
      children.push({ type: "text", tone: "muted", text: t.pending });
    }
    children.push({ type: "divider" });
  }
  return { type: "column", children };
}

function llmView(flow, provider, body, t) {
  const rows = [[t.provider, provider], [t.model, String(body.model || geminiModel(flow.url))]];
  const messages = body.messages || body.input || body.contents;
  if (Array.isArray(messages)) rows.push([t.messages, String(messages.length)]);
  if (Array.isArray(body.tools)) rows.push([t.tools(body.tools.length).split(" · ")[0], String(body.tools.length)]);
  const maxTokens = body.max_tokens ?? body.max_output_tokens ?? body.max_completion_tokens ?? (body.generationConfig || {}).maxOutputTokens;
  if (maxTokens !== undefined) rows.push([t.maxTokens, String(maxTokens)]);
  if (body.temperature !== undefined) rows.push([t.temperature, String(body.temperature)]);
  if (body.stream !== undefined) rows.push([t.stream, body.stream ? t.yes : t.no]);
  const children = [{ type: "keyValue", rows }];
  const response = flow.response;
  if (!response) return { type: "column", children: children.concat({ type: "text", tone: "muted", text: t.pending }) };
  if (/text\/event-stream|ndjson/i.test(String(header(response.headers, "content-type") || ""))) {
    return { type: "column", children: children.concat({ type: "text", tone: "muted", text: t.streamNote }) };
  }
  const data = parseJson(response.bodyText);
  const info = llmResponse(provider, data);
  if (info.usage.length) {
    children.push({ type: "collapsible", title: t.usage, open: true, children: [{
      type: "table", columns: [t.usage, ""], weights: [2, 1], rows: info.usage.map(([key, value]) => [t[key], String(value)]),
    }] });
  }
  if (info.finish) children.push({ type: "keyValue", rows: [[t.finish, String(info.finish)]] });
  if (info.thinking) children.push({ type: "collapsible", title: t.thinking, children: [{ type: "code", content: shorten(info.thinking, MAX_TEXT) }] });
  if (info.toolCalls.length) {
    children.push({ type: "collapsible", title: t.toolCalls, open: true, children: [{
      type: "table", columns: [t.name, t.arguments], weights: [1, 3], rows: info.toolCalls.map(([name, args]) => [String(name), shorten(args, 400)]),
    }] });
  }
  if (info.reply) children.push({ type: "collapsible", title: t.reply, open: true, children: [{ type: "code", content: shorten(info.reply, MAX_TEXT) }] });
  if (data && data.error) children.push({ type: "code", language: "json", content: pretty(data.error) });
  return { type: "column", children };
}

mitmora.onUiRender("rpc", (context) => {
  const t = strings(context.locale);
  const flow = mitmora.flows.get(context.flowId, { body: "all" });
  if (!flow || flow.type !== "http" || !flow.request) return { type: "text", tone: "muted", text: t.none };
  const requests = rpcMessages(flow.request);
  if (requests.length) return rpcView(flow, requests, t);
  const body = parseJson(flow.request.bodyText);
  const provider = llmProvider(flow.url, body);
  if (provider) return llmView(flow, provider, body, t);
  return { type: "text", tone: "muted", text: t.none };
});
