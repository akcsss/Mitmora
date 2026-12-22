// CORS Unblocker: answers preflights locally and adds the response headers browsers require,
// for requests from the page origins (and to the API hosts) the user allows.

const STRINGS = {
  en: {
    intro: "Applies to requests that carry an Origin header from an allowed page. Preflights are answered by Mitmora without contacting the server; other responses get the allow headers added.",
    enabled: "Enabled",
    origins: "Allowed page origins (one per line, * is a wildcard, * alone allows any)",
    hosts: "Only for these API hosts (one per line, *.example.com for subdomains; empty means any)",
    credentials: "Allow cookies and credentials (reflects the page origin)",
    isolation: "Also remove CSP, X-Frame-Options and Cross-Origin-*-Policy headers",
    noStore: "Disable caching of these responses",
    save: "Save",
    saved: "CORS settings saved",
    on: "CORS unblocking is on",
    off: "CORS unblocking is off",
    stats: (preflights, responses) =>
      "Since start: " + preflights + " preflights answered, " + responses + " responses relaxed.",
    noOrigins: "No page origin is allowed, so nothing is changed.",
    disabled: "Unblocking is off; traffic passes through unchanged.",
  },
  zh: {
    intro: "只处理来自允许页面、带 Origin 头的请求。预检请求由 Mitmora 直接应答，不会发往服务器；其他响应会补上跨域允许头。",
    enabled: "启用",
    origins: "允许的页面来源（每行一个，* 为通配符，单独一个 * 表示全部）",
    hosts: "只对这些接口域名生效（每行一个，*.example.com 表示子域名；留空表示全部）",
    credentials: "允许携带 Cookie 和凭据（回显页面来源）",
    isolation: "同时移除 CSP、X-Frame-Options 和 Cross-Origin-*-Policy 头",
    noStore: "禁止缓存这些响应",
    save: "保存",
    saved: "已保存 CORS 设置",
    on: "已开启 CORS 放行",
    off: "已关闭 CORS 放行",
    stats: (preflights, responses) =>
      "本次运行已应答 " + preflights + " 个预检，放行 " + responses + " 个响应。",
    noOrigins: "没有允许任何页面来源，不会修改流量。",
    disabled: "放行已关闭，流量原样通过。",
  },
};

const DEFAULTS = {
  enabled: true,
  origins: ["http://localhost:*", "http://127.0.0.1:*", "https://localhost:*"],
  hosts: [],
  credentials: true,
  isolation: false,
  noStore: false,
};
const MAX_PATTERNS = 64;
const ALLOWED_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
// Response headers a page can always read, so they need no Access-Control-Expose-Headers.
const SAFELISTED = new Set([
  "cache-control", "content-language", "content-length", "content-type", "expires",
  "last-modified", "pragma",
]);
const ISOLATION_HEADERS = [
  "content-security-policy", "content-security-policy-report-only", "x-frame-options",
  "cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
];

const stats = { preflights: 0, responses: 0 };
// Hooks run on the proxy hot path, so the parsed settings are kept until they are saved again.
let cached = null;

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function escapeRegex(text) {
  return text.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}

function originMatcher(pattern) {
  if (pattern === "*") return () => true;
  // Browsers leave out the default port, so `:*` is any port or none.
  const [, base, anyPort] = /^(.*?)(:\*)?$/.exec(pattern);
  const regex = new RegExp("^" + base.split("*").map(escapeRegex).join(".*") + (anyPort ? "(:\\d+)?" : "") + "$", "i");
  return (origin) => regex.test(origin);
}

function hostMatcher(pattern) {
  const host = pattern.toLowerCase();
  if (host === "*") return () => true;
  if (host.startsWith("*.")) {
    const suffix = host.slice(1);
    return (name) => name.endsWith(suffix) && name.length > suffix.length;
  }
  return (name) => name === host;
}

function compile(config) {
  return {
    config,
    origins: config.origins.map(originMatcher),
    hosts: config.hosts.map(hostMatcher),
  };
}

function settings() {
  if (cached) return cached;
  const saved = mitmora.storage.get("config");
  const config = Object.assign({}, DEFAULTS, saved && typeof saved === "object" ? saved : {});
  config.origins = patterns(config.origins);
  config.hosts = patterns(config.hosts);
  cached = compile(config);
  return cached;
}

function save(config) {
  mitmora.storage.set("config", config);
  cached = compile(config);
}

function patterns(value) {
  const items = Array.isArray(value) ? value : String(value || "").split(/[\n,]/);
  const seen = new Set();
  const result = [];
  for (const item of items) {
    const pattern = String(item).trim();
    if (pattern && !/\s/.test(pattern) && !seen.has(pattern.toLowerCase())) {
      seen.add(pattern.toLowerCase());
      result.push(pattern);
    }
    if (result.length === MAX_PATTERNS) break;
  }
  return result;
}

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of headers) {
    if (key.toLowerCase() === wanted) return value;
  }
  return null;
}

/** The request's origin when it is allowed by the current settings, otherwise null. */
function allowedOrigin(request) {
  const { config, origins, hosts } = settings();
  if (!config.enabled) return null;
  const origin = header(request.headers, "origin");
  if (!origin || !origins.some((matches) => matches(origin))) return null;
  const host = String(request.host || "").toLowerCase();
  if (hosts.length && !hosts.some((matches) => matches(host))) return null;
  return origin;
}

function mergeList(existing, additions) {
  const items = existing ? existing.split(",").map((item) => item.trim()).filter(Boolean) : [];
  const lower = new Set(items.map((item) => item.toLowerCase()));
  for (const item of additions) {
    if (!lower.has(item.toLowerCase())) {
      items.push(item);
      lower.add(item.toLowerCase());
    }
  }
  return items.join(", ");
}

function originHeaders(origin, credentials) {
  const headers = [["Access-Control-Allow-Origin", origin]];
  if (credentials) headers.push(["Access-Control-Allow-Credentials", "true"]);
  return headers;
}

mitmora.onFlowHook("preflight", (flow) => {
  const request = flow.request;
  const origin = allowedOrigin(request);
  if (!origin) return null;
  const { config } = settings();
  const method = String(header(request.headers, "access-control-request-method") || "").toUpperCase();
  const headers = originHeaders(origin, config.credentials);
  headers.push(
    ["Access-Control-Allow-Methods", mergeList(ALLOWED_METHODS.join(", "), method ? [method] : [])],
    ["Access-Control-Max-Age", "600"],
    ["Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"],
  );
  const requested = header(request.headers, "access-control-request-headers");
  if (requested) headers.push(["Access-Control-Allow-Headers", requested]);
  if (String(header(request.headers, "access-control-request-private-network")).toLowerCase() === "true") {
    headers.push(["Access-Control-Allow-Private-Network", "true"]);
  }
  stats.preflights += 1;
  return { respond: { statusCode: 204, reason: "No Content", headers } };
});

mitmora.onFlowHook("relax", (flow) => {
  const response = flow.response;
  if (!response) return null;
  const origin = allowedOrigin(flow.request);
  if (!origin) return null;
  const { config } = settings();
  const setHeaders = originHeaders(origin, config.credentials);
  setHeaders.push(["Vary", mergeList(header(response.headers, "vary"), ["Origin"])]);
  const exposed = [];
  for (const [name] of response.headers) {
    const lower = name.toLowerCase();
    if (!SAFELISTED.has(lower) && !lower.startsWith("access-control-") && lower !== "set-cookie") {
      exposed.push(name);
    }
  }
  if (exposed.length) {
    setHeaders.push([
      "Access-Control-Expose-Headers",
      mergeList(header(response.headers, "access-control-expose-headers"), exposed),
    ]);
  }
  const removeHeaders = [];
  if (config.isolation) removeHeaders.push(...ISOLATION_HEADERS);
  if (config.noStore) {
    setHeaders.push(["Cache-Control", "no-store"], ["Pragma", "no-cache"]);
    removeHeaders.push("expires", "etag", "last-modified");
  }
  stats.responses += 1;
  return { response: { setHeaders, removeHeaders } };
});

mitmora.onAction("toggle", (context) => {
  const config = Object.assign({}, settings().config, { enabled: !settings().config.enabled });
  save(config);
  const t = strings(context.locale);
  return { notify: config.enabled ? t.on : t.off };
});

mitmora.onAction("saveSettings", (context) => {
  const values = context.values || {};
  const config = {
    enabled: values.enabled === true,
    origins: patterns(values.origins),
    hosts: patterns(values.hosts),
    credentials: values.credentials === true,
    isolation: values.isolation === true,
    noStore: values.noStore === true,
  };
  save(config);
  return { notify: strings(context.locale).saved };
});

mitmora.onUiRender("settings", (context) => {
  const t = strings(context.locale);
  const { config } = settings();
  const children = [{ type: "text", tone: "muted", text: t.intro }];
  if (!config.enabled) children.push({ type: "text", tone: "warning", text: t.disabled });
  else if (!config.origins.length) children.push({ type: "text", tone: "warning", text: t.noOrigins });
  children.push(
    { type: "text", text: t.stats(stats.preflights, stats.responses) },
    {
      type: "form", id: "cors", action: "saveSettings", label: t.save,
      fields: [
        { id: "enabled", type: "checkbox", label: t.enabled, value: config.enabled },
        { id: "origins", type: "textarea", label: t.origins, value: config.origins.join("\n"), rows: 4 },
        { id: "hosts", type: "textarea", label: t.hosts, value: config.hosts.join("\n"), rows: 3 },
        { id: "credentials", type: "checkbox", label: t.credentials, value: config.credentials },
        { id: "isolation", type: "checkbox", label: t.isolation, value: config.isolation },
        { id: "noStore", type: "checkbox", label: t.noStore, value: config.noStore },
      ],
    },
  );
  return { type: "column", children };
});
