// GraphQL: reads the operations of a GraphQL request (POST JSON, batched arrays, GET query
// parameters or application/graphql bodies) and the data and errors of its response.

const TEXT = {
  en: {
    none: "This flow is not a GraphQL request.",
    anonymous: "(anonymous)",
    variables: "Variables",
    response: "Response",
    errors: "Errors",
    data: "Data",
    truncated: "… truncated",
    operations: "operations in one batch",
  },
  zh: {
    none: "这条流量不是 GraphQL 请求。",
    anonymous: "（匿名）",
    variables: "变量",
    response: "响应",
    errors: "错误",
    data: "数据",
    truncated: "……已截断",
    operations: "个操作（批量请求）",
  },
};

const MAX_CODE = 20000;
// Larger bodies are not parsed: a GraphQL document is small, and parsing big JSON payloads
// would use up the column budget and get the plugin disabled.
const MAX_PARSE = 1 << 20;

function text(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? TEXT.zh : TEXT.en;
}

function header(message, name) {
  const pair = (message.headers || []).find(([key]) => key.toLowerCase() === name);
  return pair ? pair[1] : "";
}

function decodeQueryValue(value) {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch (_) {
    return value;
  }
}

/** The operations sent by `flow`: `[{query, variables, operationName}]`, or `[]`. */
function operations(flow) {
  const request = flow.request;
  if (!request) return [];
  const body = request.bodyText || "";
  if (header(request, "content-type").toLowerCase().startsWith("application/graphql")) {
    return body.trim() ? [{ query: body }] : [];
  }
  if (body.trim()) {
    // Cheap checks first: ordinary JSON without a `query` member is not GraphQL.
    if (body.length > MAX_PARSE || body.indexOf('"query"') < 0) return [];
    try {
      const parsed = JSON.parse(body);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      return list.filter((op) => op && typeof op.query === "string");
    } catch (_) {
      return [];
    }
  }
  const search = (flow.url || "").split("?")[1];
  if (!search) return [];
  const params = {};
  for (const part of search.split("&")) {
    const [key, value = ""] = part.split("=");
    params[decodeQueryValue(key)] = decodeQueryValue(value);
  }
  if (typeof params.query !== "string") return [];
  let variables;
  try {
    variables = params.variables ? JSON.parse(params.variables) : undefined;
  } catch (_) {
    variables = params.variables;
  }
  return [{ query: params.query, variables, operationName: params.operationName }];
}

/** `query`, `mutation` or `subscription`, and the operation name from the document. */
function describe(op) {
  const match = /^\s*(query|mutation|subscription)\b\s*([_A-Za-z][_0-9A-Za-z]*)?/m.exec(
    op.query.replace(/#[^\n]*/g, ""),
  );
  return {
    type: match ? match[1] : "query",
    name: op.operationName || (match && match[2]) || null,
  };
}

mitmora.onFlowColumn("operation", ({ flowIds, locale }) => flowIds.map((id) => {
  const flow = mitmora.flows.get(id, { body: "request" });
  if (!flow) return null;
  const list = operations(flow);
  return list.length
    ? list.map((op) => describe(op).name || text(locale).anonymous).join(", ")
    : null;
}));

function limit(value, t) {
  return value.length > MAX_CODE ? value.slice(0, MAX_CODE) + "\n" + t.truncated : value;
}

function responseNodes(flow, t) {
  const body = flow.response && flow.response.bodyText;
  if (!body) return [];
  let parsed;
  try {
    parsed = JSON.parse(body);
  } catch (_) {
    return [];
  }
  const results = Array.isArray(parsed) ? parsed : [parsed];
  const nodes = [{ type: "divider" }, { type: "text", text: t.response, tone: "strong" }];
  for (const result of results) {
    if (!result || typeof result !== "object") continue;
    const errors = Array.isArray(result.errors) ? result.errors : [];
    if (errors.length) {
      nodes.push({ type: "badge", label: t.errors + " · " + errors.length, tone: "error" });
      nodes.push({
        type: "table",
        columns: ["message", "path"],
        rows: errors.map((error) => [
          String((error && error.message) || JSON.stringify(error)),
          error && Array.isArray(error.path) ? error.path.join(".") : "",
        ]),
      });
    }
    if (result.data !== undefined) {
      nodes.push({ type: "text", text: t.data, tone: "muted" });
      nodes.push({ type: "code", language: "json", content: limit(JSON.stringify(result.data, null, 2), t) });
    }
  }
  return nodes;
}

mitmora.onUiRender("graphql", (context) => {
  const t = text(context.locale);
  const flow = mitmora.flows.get(context.flowId);
  const ops = flow ? operations(flow) : [];
  if (ops.length === 0) return { type: "text", text: t.none, tone: "muted" };
  const children = [];
  if (ops.length > 1) children.push({ type: "text", text: ops.length + " " + t.operations, tone: "muted" });
  ops.forEach((op, index) => {
    if (index > 0) children.push({ type: "divider" });
    const { type, name } = describe(op);
    children.push({ type: "row", children: [
      { type: "badge", label: type, tone: type === "mutation" ? "warning" : "accent" },
      { type: "text", text: name || t.anonymous, tone: "strong" },
    ] });
    children.push({ type: "code", language: "graphql", content: limit(op.query.trim(), t) });
    if (op.variables !== undefined && op.variables !== null) {
      children.push({ type: "text", text: t.variables, tone: "muted" });
      const variables = typeof op.variables === "string" ? op.variables : JSON.stringify(op.variables, null, 2);
      children.push({ type: "code", language: "json", content: limit(variables, t) });
    }
  });
  children.push(...responseNodes(flow, t));
  return { type: "column", children };
});

const KEYWORDS = new Set([
  "query", "mutation", "subscription", "fragment", "on", "schema", "type", "input", "enum",
  "interface", "union", "scalar", "directive", "extend", "implements", "true", "false", "null",
]);
const TOKEN = /("(?:\\.|[^"\\])*")|(#.*$)|(\$[_A-Za-z][_0-9A-Za-z]*)|(@[_A-Za-z][_0-9A-Za-z]*)|(-?\d+(?:\.\d+)?)|([_A-Za-z][_0-9A-Za-z]*)|([{}()[\]:!=,|&]|\.\.\.)|(\s+)|(.)/g;

/** Splits one line of a GraphQL document into highlighted spans. */
function spans(line) {
  const out = [];
  let match;
  TOKEN.lastIndex = 0;
  while ((match = TOKEN.exec(line)) !== null) {
    const [token, string, comment, variable, directive, number, name, punctuation] = match;
    let kind = "plain";
    if (string) kind = "string";
    else if (comment) kind = "comment";
    else if (variable) kind = "key";
    else if (directive) kind = "attr";
    else if (number) kind = "number";
    else if (name) kind = KEYWORDS.has(name) ? "keyword" : "plain";
    else if (punctuation) kind = "punctuation";
    out.push({ kind, text: token });
    if (token === "") TOKEN.lastIndex++;
  }
  return out;
}

mitmora.onContentView("document", (input) => {
  const body = input.bodyText || "";
  return {
    description: "GraphQL",
    lines: body.split(/\r?\n/).map((line) => ({ spans: spans(line) })),
  };
});
