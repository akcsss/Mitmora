// Streams & LLM Viewer: Server-Sent Events and NDJSON event by event, and LLM API responses
// (OpenAI Chat Completions and Responses, Anthropic Messages; streamed or not) rebuilt into
// the reply text, tool calls and token usage.

const TEXT = {
  en: {
    none: "Not recognized as an LLM API response.",
    events: "events",
    provider: "Provider",
    model: "Model",
    stop: "Stop reason",
    input: "Input tokens",
    output: "Output tokens",
    messages: "Request messages",
    prompt: "Last user message",
    reply: "Reply",
    thinking: "Thinking",
    tools: "Tool calls",
    noReply: "(no text)",
  },
  zh: {
    none: "未识别为大模型接口的响应。",
    events: "个事件",
    provider: "接口",
    model: "模型",
    stop: "结束原因",
    input: "输入 token",
    output: "输出 token",
    messages: "请求消息数",
    prompt: "最后一条用户消息",
    reply: "回复",
    thinking: "思考过程",
    tools: "工具调用",
    noReply: "（没有文本）",
  },
};

const MAX_TEXT = 20000;

function text(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? TEXT.zh : TEXT.en;
}

function parseJson(value) {
  try {
    return JSON.parse(value);
  } catch (_) {
    return undefined;
  }
}

/**
 * Splits a Server-Sent Events stream into `{event, id, data}`; a body without `data:` lines
 * is read as NDJSON, one event per line.
 */
function parseEvents(body) {
  const lines = String(body || "").split(/\r?\n/);
  if (!lines.some((line) => line.startsWith("data:"))) {
    return lines
      .filter((line) => line.trim())
      .map((line) => ({ event: null, id: null, data: line }));
  }
  const events = [];
  let current = { event: null, id: null, data: [] };
  const flush = () => {
    if (current.data.length || current.event) {
      events.push({ event: current.event, id: current.id, data: current.data.join("\n") });
    }
    current = { event: null, id: null, data: [] };
  };
  for (const line of lines) {
    if (line === "") {
      flush();
      continue;
    }
    if (line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "data") current.data.push(value);
    else if (field === "event") current.event = value;
    else if (field === "id") current.id = value;
  }
  flush();
  return events;
}

/** Pretty JSON split into spans: property names as keys, values by type. */
function jsonLines(value) {
  return JSON.stringify(value, null, 2)
    .split("\n")
    .map((line) => {
      const match = /^(\s*)("(?:\\.|[^"\\])*")(:\s?)(.*)$/.exec(line);
      if (!match) return { spans: [valueSpan(line)] };
      return {
        spans: [
          { kind: "plain", text: match[1] },
          { kind: "key", text: match[2] },
          { kind: "punctuation", text: match[3] },
          valueSpan(match[4]),
        ],
      };
    });
}

function valueSpan(raw) {
  const trimmed = raw.trim().replace(/,$/, "");
  let kind = "punctuation";
  if (trimmed.startsWith('"')) kind = "string";
  else if (/^-?\d/.test(trimmed)) kind = "number";
  else if (trimmed === "true" || trimmed === "false") kind = "bool";
  else if (trimmed === "null") kind = "null";
  return { kind, text: raw };
}

mitmora.onContentView("events", (input) => {
  const events = parseEvents(input.bodyText);
  const lines = [];
  events.forEach((event, index) => {
    const label = ["#" + (index + 1), event.event, event.id && "id " + event.id]
      .filter(Boolean)
      .join(" · ");
    lines.push({ spans: [{ kind: "header", text: "── " + label }] });
    const parsed = event.data.trim().startsWith("{") || event.data.trim().startsWith("[")
      ? parseJson(event.data)
      : undefined;
    if (parsed !== undefined) lines.push(...jsonLines(parsed));
    else for (const line of event.data.split("\n")) lines.push({ spans: [{ kind: "string", text: line }] });
  });
  return { description: events.length + " events", lines };
});

/** A blank result to fill from a response. */
function reply() {
  return { provider: null, model: null, stop: null, input: null, output: null, text: "", thinking: "", tools: [] };
}

// More tool calls than this in one reply are not real; a larger index is ignored.
const MAX_TOOLS = 128;

function tool(result, index, name) {
  if (!Number.isInteger(index) || index < 0 || index >= MAX_TOOLS) return { name: "", args: "" };
  while (result.tools.length <= index) result.tools.push({ name: "", args: "" });
  if (name) result.tools[index].name = name;
  return result.tools[index];
}

/** OpenAI Chat Completions, streamed (`chat.completion.chunk`) or whole. */
function readOpenAiChat(objects, result) {
  for (const object of objects) {
    if (!object || !Array.isArray(object.choices)) continue;
    result.provider = "OpenAI Chat Completions";
    result.model = object.model || result.model;
    for (const choice of object.choices) {
      const part = choice.delta || choice.message || {};
      if (typeof part.content === "string") result.text += part.content;
      if (typeof part.reasoning_content === "string") result.thinking += part.reasoning_content;
      (part.tool_calls || []).forEach((call, position) => {
        const index = typeof call.index === "number" ? call.index : position;
        const fn = call.function || {};
        const entry = tool(result, index, fn.name);
        if (typeof fn.arguments === "string") entry.args += fn.arguments;
      });
      if (choice.finish_reason) result.stop = choice.finish_reason;
    }
    if (object.usage) {
      result.input = object.usage.prompt_tokens ?? result.input;
      result.output = object.usage.completion_tokens ?? result.output;
    }
  }
}

/** OpenAI Responses API events (`response.*`) or a whole response object. */
function readOpenAiResponses(objects, result) {
  for (const object of objects) {
    if (!object) continue;
    const response = object.type === "response.completed" ? object.response : object.object === "response" ? object : null;
    if (typeof object.type === "string" && object.type.startsWith("response.")) result.provider = "OpenAI Responses";
    if (object.type === "response.output_text.delta") result.text += object.delta || "";
    if (object.type === "response.function_call_arguments.delta") {
      tool(result, object.output_index || 0).args += object.delta || "";
    }
    if (object.type === "response.output_item.added" && object.item && object.item.type === "function_call") {
      tool(result, object.output_index || 0, object.item.name);
    }
    if (!response) continue;
    result.provider = "OpenAI Responses";
    result.model = response.model || result.model;
    result.stop = response.status || result.stop;
    if (response.usage) {
      result.input = response.usage.input_tokens ?? result.input;
      result.output = response.usage.output_tokens ?? result.output;
    }
    if (Array.isArray(response.output) && response.output.length) {
      // The complete reply takes the place of what the deltas added up to.
      result.text = "";
      result.tools = [];
      for (const item of response.output) {
        for (const part of item.content || []) if (part.type === "output_text") result.text += part.text || "";
        if (item.type === "function_call") result.tools.push({ name: item.name || "", args: item.arguments || "" });
      }
    }
  }
}

/** Anthropic Messages, streamed (`message_start` ... `message_stop`) or whole. */
function readAnthropic(objects, result) {
  for (const object of objects) {
    if (!object || typeof object.type !== "string") continue;
    const message = object.type === "message_start" ? object.message : object.type === "message" ? object : null;
    if (message) {
      result.provider = "Anthropic Messages";
      result.model = message.model || result.model;
      if (message.usage) {
        result.input = message.usage.input_tokens ?? result.input;
        result.output = message.usage.output_tokens ?? result.output;
      }
      if (message.stop_reason) result.stop = message.stop_reason;
      for (const block of message.content || []) {
        if (block.type === "text") result.text += block.text || "";
        if (block.type === "thinking") result.thinking += block.thinking || "";
        if (block.type === "tool_use") result.tools.push({ name: block.name || "", args: JSON.stringify(block.input || {}) });
      }
    }
    if (object.type === "content_block_start" && object.content_block && object.content_block.type === "tool_use") {
      tool(result, object.index || 0, object.content_block.name);
    }
    if (object.type === "content_block_delta" && object.delta) {
      const delta = object.delta;
      if (delta.type === "text_delta") result.text += delta.text || "";
      if (delta.type === "thinking_delta") result.thinking += delta.thinking || "";
      if (delta.type === "input_json_delta") tool(result, object.index || 0).args += delta.partial_json || "";
    }
    if (object.type === "message_delta") {
      if (object.delta && object.delta.stop_reason) result.stop = object.delta.stop_reason;
      if (object.usage) result.output = object.usage.output_tokens ?? result.output;
    }
  }
}

/** Rebuilds the LLM reply in a response body, or `null` when it is not one. */
function readReply(body) {
  const events = parseEvents(body);
  const whole = parseJson(String(body || "").trim());
  const objects = whole !== undefined && !Array.isArray(whole)
    ? [whole]
    : events.map((event) => parseJson(event.data)).filter((object) => object && typeof object === "object");
  const result = reply();
  readOpenAiChat(objects, result);
  if (!result.provider) readOpenAiResponses(objects, result);
  if (!result.provider) readAnthropic(objects, result);
  // Anthropic tool call indexes count every content block; keep only the calls.
  result.tools = result.tools.filter((call) => call.name || call.args);
  return result.provider ? { result, events: events.length } : null;
}

/** Message count and the last user message of the request. */
function readRequest(body) {
  const request = parseJson(String(body || ""));
  if (!request || typeof request !== "object") return null;
  const messages = Array.isArray(request.messages) ? request.messages : Array.isArray(request.input) ? request.input : null;
  if (!messages) return null;
  const last = [...messages].reverse().find((message) => message && message.role === "user");
  let prompt = last ? last.content : "";
  if (Array.isArray(prompt)) {
    prompt = prompt.map((part) => (typeof part === "string" ? part : part.text || part.input_text || "")).join("\n");
  }
  return { count: messages.length, prompt: String(prompt || "") };
}

function limit(value) {
  return value.length > MAX_TEXT ? value.slice(0, MAX_TEXT) + " …" : value;
}

mitmora.onUiRender("llm", (context) => {
  const t = text(context.locale);
  const flow = mitmora.flows.get(context.flowId);
  const read = flow && flow.response ? readReply(flow.response.bodyText) : null;
  if (!read) return { type: "text", text: t.none, tone: "muted" };
  const { result, events } = read;
  const rows = [[t.provider, result.provider + (events > 1 ? " · " + events + " " + t.events : "")]];
  if (result.model) rows.push([t.model, result.model]);
  if (result.stop) rows.push([t.stop, String(result.stop)]);
  if (result.input !== null) rows.push([t.input, String(result.input)]);
  if (result.output !== null) rows.push([t.output, String(result.output)]);
  const request = flow.request ? readRequest(flow.request.bodyText) : null;
  if (request) rows.push([t.messages, String(request.count)]);
  const children = [{ type: "keyValue", rows }];
  if (request && request.prompt) {
    children.push({ type: "text", text: t.prompt, tone: "muted" }, { type: "code", content: limit(request.prompt) });
  }
  if (result.thinking) {
    children.push({ type: "text", text: t.thinking, tone: "muted" }, { type: "code", content: limit(result.thinking) });
  }
  children.push({ type: "text", text: t.reply, tone: "strong" }, { type: "code", content: limit(result.text || t.noReply) });
  if (result.tools.length) {
    children.push(
      { type: "text", text: t.tools, tone: "strong" },
      { type: "table", columns: ["name", "arguments"], rows: result.tools.map((call) => [call.name, limit(call.args)]) },
    );
  }
  return { type: "column", children };
});
