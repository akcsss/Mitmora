// Mock & Fault Lab: stateful mock responses answered before the request reaches the server.
//
// Rules are JSON (see EXAMPLE). Each rule counts its matching requests since the plugin
// loaded; `after` and `times` pick which of them are answered, and `sequence` changes the
// response from call to call. Unanswered requests go to the server unchanged.

const STRINGS = {
  en: {
    intro: "Requests matching an enabled rule are answered by Mitmora and never reach the server. Counts restart when the plugin reloads.",
    enabled: "Enabled",
    rules: "Rules (JSON array)",
    save: "Save rules",
    saved: (n) => "Saved " + n + " mock rule" + (n === 1 ? "" : "s"),
    invalid: "Rules not saved: ",
    off: "Mocking is off; all requests reach the server.",
    none: "No rules yet. Paste the example below into Settings → Mock rules to start.",
    name: "Rule", match: "Match", hits: "Answered / matched", reset: "Reset count",
    resetAll: "Reset all counts", resetDone: "Counts reset",
    example: "Example rules",
    fields: "Fields: match (host/path with * wildcards; add ? to match the query), method, after (let the first N matches through), times (answer at most N), status, headers, body or json, sequence (one response per call, the last one repeats), enabled. Templates in body: {{n}}, {{method}}, {{host}}, {{path}}, {{query.NAME}}, {{header.NAME}}, {{now}}, {{timestamp}}.",
  },
  zh: {
    intro: "匹配已启用规则的请求由 Mitmora 直接应答，不会发到服务器。插件重新加载后计数从零开始。",
    enabled: "启用",
    rules: "规则（JSON 数组）",
    save: "保存规则",
    saved: (n) => "已保存 " + n + " 条 Mock 规则",
    invalid: "规则未保存：",
    off: "Mock 已关闭，所有请求都会发到服务器。",
    none: "还没有规则。把下面的示例粘贴到「设置 → Mock 规则」即可开始。",
    name: "规则", match: "匹配", hits: "已应答 / 已匹配", reset: "重置计数",
    resetAll: "重置全部计数", resetDone: "已重置计数",
    example: "规则示例",
    fields: "字段：match（域名/路径，* 为通配符；包含 ? 时匹配查询参数）、method、after（前 N 次匹配放行）、times（最多应答 N 次）、status、headers、body 或 json、sequence（每次调用依次使用一个响应，最后一个重复使用）、enabled。body 中可用模板：{{n}}、{{method}}、{{host}}、{{path}}、{{query.名称}}、{{header.名称}}、{{now}}、{{timestamp}}。",
  },
};

const EXAMPLE = [
  {
    name: "Retry: first 2 calls fail",
    match: "api.example.com/v1/orders",
    method: "POST",
    times: 2,
    status: 503,
    headers: { "Retry-After": "1" },
    json: { error: "temporarily unavailable", attempt: "{{n}}" },
  },
  {
    name: "Paging",
    match: "api.example.com/v1/items?*",
    sequence: [
      { json: { items: [1, 2], next: "?page=2" } },
      { json: { items: [3], next: null } },
    ],
  },
  {
    name: "Rate limit every call",
    match: "*.example.com/search*",
    status: 429,
    body: "Too many requests for {{query.q}}",
    enabled: false,
  },
];

const MAX_RULES = 100;
const MAX_BODY = 512 * 1024;
const METHODS = /^[A-Z][A-Z0-9_-]{0,19}$/;

let cache = null;
// Per rule id: { matched, answered }.
const counters = new Map();

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function escapeRegex(text) {
  return text.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}

/** Validates one rule; returns an error message or the normalized rule. */
function normalize(raw, index) {
  const where = "#" + (index + 1) + ": ";
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: where + "not an object" };
  const match = typeof raw.match === "string" ? raw.match.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "") : "";
  if (!match) return { error: where + "`match` is required" };
  let methods = raw.method === undefined ? [] : Array.isArray(raw.method) ? raw.method : [raw.method];
  methods = methods.map((m) => String(m).toUpperCase());
  if (methods.some((m) => !METHODS.test(m))) return { error: where + "invalid `method`" };
  const responses = Array.isArray(raw.sequence) ? raw.sequence : [raw];
  if (!responses.length) return { error: where + "`sequence` is empty" };
  const normalized = [];
  for (const response of responses) {
    const status = response.status === undefined ? 200 : Number(response.status);
    if (!Number.isInteger(status) || status < 100 || status > 999) return { error: where + "invalid `status`" };
    const headers = [];
    if (response.headers !== undefined) {
      if (typeof response.headers !== "object" || Array.isArray(response.headers)) {
        return { error: where + "`headers` must be an object" };
      }
      for (const [name, value] of Object.entries(response.headers)) {
        if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) return { error: where + "invalid header " + name };
        headers.push([name, String(value)]);
      }
    }
    let body = "";
    let json = false;
    if (response.json !== undefined) {
      body = JSON.stringify(response.json, null, 2);
      json = true;
    } else if (response.body !== undefined) {
      body = String(response.body);
    }
    if (body.length > MAX_BODY) return { error: where + "body is larger than 512 KiB" };
    if (json && !headers.some(([name]) => name.toLowerCase() === "content-type")) {
      headers.push(["Content-Type", "application/json"]);
    }
    normalized.push({ status, headers, body, json });
  }
  const count = (value, name) => {
    if (value === undefined) return { value: null };
    const n = Number(value);
    return Number.isInteger(n) && n >= 0 ? { value: n } : { error: where + "`" + name + "` must be a whole number" };
  };
  const after = count(raw.after, "after");
  const times = count(raw.times, "times");
  if (after.error || times.error) return { error: after.error || times.error };
  return {
    rule: {
      id: String(index) + ":" + match,
      name: typeof raw.name === "string" && raw.name.trim() ? raw.name.trim() : match,
      match,
      methods,
      after: after.value || 0,
      times: times.value,
      enabled: raw.enabled !== false,
      responses: normalized,
      // Without `?` the query is ignored; `*` matches anything, including `/`.
      regex: new RegExp("^" + match.split("*").map(escapeRegex).join(".*") + "$", "i"),
      withQuery: match.includes("?"),
    },
  };
}

/** Parses the rules text; returns `{ rules }` or `{ error }`. */
function parse(text) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    return { error: String(error.message || error) };
  }
  if (!Array.isArray(raw)) return { error: "the rules must be a JSON array" };
  if (raw.length > MAX_RULES) return { error: "at most " + MAX_RULES + " rules" };
  const rules = [];
  for (let i = 0; i < raw.length; i++) {
    const result = normalize(raw[i], i);
    if (result.error) return { error: result.error };
    rules.push(result.rule);
  }
  return { rules };
}

function state() {
  if (cache) return cache;
  const saved = mitmora.storage.get("rules");
  const text = typeof saved === "string" ? saved : "[]";
  const parsed = parse(text);
  cache = {
    enabled: mitmora.storage.get("enabled") !== false,
    text,
    rules: parsed.rules || [],
  };
  return cache;
}

function counter(rule) {
  let entry = counters.get(rule.id);
  if (!entry) {
    entry = { matched: 0, answered: 0 };
    counters.set(rule.id, entry);
  }
  return entry;
}

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of headers) if (key.toLowerCase() === wanted) return value;
  return "";
}

function queryValue(path, name) {
  const query = path.split("?")[1] || "";
  for (const part of query.split("&")) {
    const eq = part.indexOf("=");
    const key = eq < 0 ? part : part.slice(0, eq);
    if (safeDecode(key) === name) return eq < 0 ? "" : safeDecode(part.slice(eq + 1).replace(/\+/g, " "));
  }
  return "";
}

function safeDecode(text) {
  try {
    return decodeURIComponent(text);
  } catch (_) {
    return text;
  }
}

function render(template, request, n, json) {
  if (!template.includes("{{")) return template;
  return template.replace(/\{\{\s*([a-zA-Z]+)(?:\.([^}\s]+))?\s*\}\}/g, (whole, key, arg) => {
    let value;
    if (key === "n") value = String(n);
    else if (key === "method") value = request.method;
    else if (key === "host") value = request.host;
    else if (key === "path") value = request.path.split("?")[0];
    else if (key === "query" && arg) value = queryValue(request.path, arg);
    else if (key === "header" && arg) value = header(request.headers, arg);
    else if (key === "now") value = new Date().toISOString();
    else if (key === "timestamp") value = String(Date.now());
    else return whole;
    // Inside JSON the value lands in a string literal, so it is escaped like one.
    return json ? JSON.stringify(value).slice(1, -1) : value;
  });
}

mitmora.onFlowHook("mock", (flow) => {
  const { enabled, rules } = state();
  if (!enabled || !rules.length) return null;
  const request = flow.request;
  const path = String(request.path || "/");
  const target = String(request.host || "").toLowerCase() + path;
  const withoutQuery = target.split("?")[0];
  const method = String(request.method || "").toUpperCase();
  for (const rule of rules) {
    if (!rule.enabled) continue;
    if (rule.methods.length && !rule.methods.includes(method)) continue;
    if (!rule.regex.test(rule.withQuery ? target : withoutQuery)) continue;
    const count = counter(rule);
    count.matched += 1;
    const index = count.matched - 1 - rule.after;
    if (index < 0 || (rule.times !== null && index >= rule.times)) return null;
    count.answered += 1;
    const response = rule.responses[Math.min(index, rule.responses.length - 1)];
    return {
      respond: {
        statusCode: response.status,
        headers: response.headers,
        bodyText: render(response.body, request, count.answered, response.json),
      },
      comment: "Mock Lab: " + rule.name + " (#" + count.answered + ")",
    };
  }
  return null;
});

mitmora.onAction("open", () => ({ navigate: { type: "tool", id: "lab" } }));

mitmora.onAction("saveRules", (context) => {
  const t = strings(context.locale);
  const values = context.values || {};
  const text = String(values.rules || "").trim() || "[]";
  const parsed = parse(text);
  if (parsed.error) return { notify: t.invalid + parsed.error };
  mitmora.storage.set("rules", text);
  mitmora.storage.set("enabled", values.enabled === true);
  cache = null;
  counters.clear();
  return { notify: t.saved(parsed.rules.length) };
});

mitmora.onAction("resetRule", (context) => {
  counters.delete(String((context.values || {}).row || ""));
  return { notify: strings(context.locale).resetDone };
});

mitmora.onAction("resetAll", (context) => {
  counters.clear();
  return { notify: strings(context.locale).resetDone };
});

mitmora.onUiRender("rules", (context) => {
  const t = strings(context.locale);
  const { enabled, text } = state();
  return {
    type: "column",
    children: [
      { type: "text", tone: "muted", text: t.intro },
      { type: "text", tone: "muted", text: t.fields },
      {
        type: "form", id: "mock", action: "saveRules", label: t.save,
        fields: [
          { id: "enabled", type: "checkbox", label: t.enabled, value: enabled },
          { id: "rules", type: "textarea", label: t.rules, value: text, rows: 16 },
        ],
      },
      { type: "collapsible", title: t.example, children: [
        { type: "code", language: "json", content: JSON.stringify(EXAMPLE, null, 2) },
      ] },
    ],
  };
});

mitmora.onUiRender("lab", (context) => {
  const t = strings(context.locale);
  const { enabled, rules } = state();
  const children = [{ type: "text", tone: "muted", text: t.intro }];
  if (!enabled) children.push({ type: "text", tone: "warning", text: t.off });
  if (!rules.length) {
    children.push(
      { type: "text", text: t.none },
      { type: "code", language: "json", content: JSON.stringify(EXAMPLE, null, 2) },
    );
    return { type: "column", children };
  }
  children.push({
    type: "actionTable",
    columns: [t.name, t.match, t.hits, ""],
    weights: [2, 3, 1.4, 1],
    rows: rules.map((rule) => {
      const count = counters.get(rule.id) || { matched: 0, answered: 0 };
      const method = rule.methods.length ? rule.methods.join("|") + " " : "";
      return {
        value: rule.id,
        cells: [(rule.enabled ? "" : "⏸ ") + rule.name, method + rule.match, count.answered + " / " + count.matched],
      };
    }),
    action: "resetRule",
    label: t.reset,
  }, { type: "button", label: t.resetAll, action: "resetAll" });
  return { type: "column", children };
});
