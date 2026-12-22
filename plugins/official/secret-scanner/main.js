// Secret & Security Scanner: finds leaked credentials and personal data, and weak security
// headers. Every value is masked before it is shown, copied or returned over MCP.

const STRINGS = {
  en: {
    high: "High", medium: "Medium", low: "Low",
    severity: "Severity", rule: "Finding", where: "Where", value: "Value", flow: "Request", open: "Open",
    none: "No secrets or security issues found in this request.",
    notHttp: "Only HTTP requests are scanned.",
    scanning: "Scanning flows for secrets",
    scanned: (flows, findings) => "Scanned " + flows + " requests: " + findings + " findings.",
    idle: "Scan the selected requests (right-click → Scan for secrets) or recent traffic below.",
    filter: "Traffic filter (empty for all)", limit: "Newest requests to scan", scan: "Scan recent traffic",
    byRule: "By finding", count: "Count",
    capped: (n) => "Showing the first " + n + " findings.",
    pii: "Detect phone numbers and ID card numbers (mainland China)",
    email: "Detect email addresses",
    headers: "Check cookies, CORS, HSTS and plain-HTTP credentials",
    save: "Save", saved: "Scanner settings saved",
    filterHint: "Filter tip: ~ext secret matches requests whose URL or headers contain a finding; ~ext secret:high only high severity.",
    url: "URL", requestHeader: "Request header", responseHeader: "Response header",
    requestBody: "Request body", responseBody: "Response body",
  },
  zh: {
    high: "高", medium: "中", low: "低",
    severity: "风险", rule: "问题", where: "位置", value: "值", flow: "请求", open: "打开",
    none: "这个请求里没有发现敏感信息或安全问题。",
    notHttp: "只扫描 HTTP 请求。",
    scanning: "正在扫描敏感信息",
    scanned: (flows, findings) => "已扫描 " + flows + " 个请求，发现 " + findings + " 处问题。",
    idle: "可扫描所选请求（右键 → 扫描敏感信息），或在下方扫描最近的流量。",
    filter: "流量筛选（留空为全部）", limit: "扫描最近的请求数", scan: "扫描最近的流量",
    byRule: "按问题汇总", count: "次数",
    capped: (n) => "只显示前 " + n + " 处问题。",
    pii: "检测手机号和身份证号（中国大陆）",
    email: "检测邮箱地址",
    headers: "检查 Cookie、CORS、HSTS 和明文 HTTP 凭据",
    save: "保存", saved: "已保存扫描设置",
    filterHint: "筛选提示：~ext secret 匹配 URL 或请求头/响应头中有问题的请求；~ext secret:high 只匹配高风险。",
    url: "URL", requestHeader: "请求头", responseHeader: "响应头",
    requestBody: "请求体", responseBody: "响应体",
  },
};

const RULES = [
  { id: "aws-key", severity: "high", en: "AWS access key", zh: "AWS 访问密钥", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "aws-secret", severity: "high", en: "AWS secret key", zh: "AWS 私密密钥", re: /aws.{0,20}(?:secret|private).{0,20}?['"=:\s]+([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi, group: 1 },
  { id: "aliyun-key", severity: "high", en: "Alibaba Cloud AccessKey", zh: "阿里云 AccessKey", re: /\bLTAI[0-9A-Za-z]{12,20}\b/g },
  { id: "tencent-key", severity: "high", en: "Tencent Cloud SecretId", zh: "腾讯云 SecretId", re: /\bAKID[0-9A-Za-z]{32}\b/g },
  { id: "github-token", severity: "high", en: "GitHub token", zh: "GitHub 令牌", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,})\b/g },
  { id: "gitlab-token", severity: "high", en: "GitLab token", zh: "GitLab 令牌", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { id: "slack-token", severity: "high", en: "Slack token", zh: "Slack 令牌", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { id: "slack-webhook", severity: "high", en: "Slack webhook URL", zh: "Slack Webhook 地址", re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  { id: "stripe-key", severity: "high", en: "Stripe live key", zh: "Stripe 正式密钥", re: /\b[sr]k_live_[0-9A-Za-z]{20,}\b/g },
  { id: "anthropic-key", severity: "high", en: "Anthropic API key", zh: "Anthropic API 密钥", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: "openai-key", severity: "high", en: "OpenAI API key", zh: "OpenAI API 密钥", re: /\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g },
  { id: "google-key", severity: "medium", en: "Google API key", zh: "Google API 密钥", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "private-key", severity: "high", en: "Private key", zh: "私钥", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: "url-credentials", severity: "high", en: "Password in URL", zh: "URL 中含密码", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@"'<>]+:([^\s/@"'<>]+)@/gi, group: 1 },
  { id: "secret-param", severity: "medium", en: "Secret in query string", zh: "查询参数中含密钥", re: /[?&](?:password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|api_key|apikey|sign_key)=([^&#\s]{4,})/gi, group: 1, urlOnly: true },
  { id: "jwt-in-url", severity: "medium", en: "JWT in URL", zh: "URL 中含 JWT", re: /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, urlOnly: true },
  { id: "cn-id", severity: "medium", en: "ID card number", zh: "身份证号", re: /(?<![0-9A-Za-z])[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![0-9A-Za-z])/g, pii: "pii", check: idChecksum },
  { id: "cn-mobile", severity: "low", en: "Phone number", zh: "手机号", re: /(?<![0-9A-Za-z])1[3-9]\d{9}(?![0-9A-Za-z])/g, pii: "pii" },
  { id: "email", severity: "low", en: "Email address", zh: "邮箱地址", re: /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g, pii: "email" },
];

const HEADER_RULES = {
  "cookie-insecure": { severity: "medium", en: "Cookie without Secure over HTTPS", zh: "HTTPS 下的 Cookie 缺少 Secure" },
  "cookie-httponly": { severity: "medium", en: "Session cookie without HttpOnly", zh: "会话 Cookie 缺少 HttpOnly" },
  "cookie-samesite": { severity: "medium", en: "SameSite=None without Secure", zh: "SameSite=None 但缺少 Secure" },
  "cors-wildcard": { severity: "high", en: "CORS allows any origin with credentials", zh: "CORS 允许任意来源并携带凭据" },
  "cors-reflect": { severity: "low", en: "CORS reflects a foreign origin with credentials", zh: "CORS 回显外部来源并允许凭据" },
  "plain-http": { severity: "high", en: "Credentials sent over plain HTTP", zh: "凭据通过明文 HTTP 发送" },
  "no-hsts": { severity: "low", en: "HTTPS page without HSTS", zh: "HTTPS 页面缺少 HSTS" },
};

// Request headers whose job is to carry a credential: a key there is expected, not leaked.
const CREDENTIAL_HEADERS = new Set(["authorization", "proxy-authorization", "x-api-key", "api-key", "cookie", "x-goog-api-key"]);
const MAX_SCANNED_TEXT = 512 * 1024;
// The host stops a tool call after 10 s. What was found until then is worth more than nothing.
const MAX_TOOL_MS = 7000;
const MAX_FINDINGS = 50;
const MAX_LISTED = 300;
const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };

let lastScan = null;
let cachedSettings = null;

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function isZh(locale) {
  return String(locale || "").toLowerCase().startsWith("zh");
}

function settings() {
  if (cachedSettings) return cachedSettings;
  let saved = {};
  try {
    saved = mitmora.storage.get("settings") || {};
  } catch (_) {
    // Filter predicates run read-only, without storage: use the defaults until a scan loads them.
    return { pii: true, email: false, headers: true };
  }
  cachedSettings = {
    pii: saved.pii !== false,
    email: saved.email === true,
    headers: saved.headers !== false,
  };
  return cachedSettings;
}

function idChecksum(value) {
  const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
  let sum = 0;
  for (let i = 0; i < 17; i++) sum += Number(value[i]) * weights[i];
  return "10X98765432"[sum % 11] === value[17].toUpperCase();
}

function mask(value) {
  const text = String(value);
  if (text.length <= 8) return text.slice(0, 1) + "…";
  return text.slice(0, 4) + "…" + text.slice(-2) + " (" + text.length + ")";
}

/** The URL with every secret found in it masked. */
function maskUrl(url) {
  const config = settings();
  return RULES.filter((rule) => !rule.pii || config[rule.pii]).reduce((text, rule) =>
    text.replace(rule.re, (match, ...groups) => {
      const value = rule.group ? groups[rule.group - 1] : match;
      if (rule.check && !rule.check(value)) return match;
      const start = match.lastIndexOf(value);
      return match.slice(0, start) + mask(value) + match.slice(start + value.length);
    }), String(url));
}

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of headers || []) if (key.toLowerCase() === wanted) return value;
  return null;
}

function allHeaders(headers, name) {
  const wanted = name.toLowerCase();
  return (headers || []).filter(([key]) => key.toLowerCase() === wanted).map(([, value]) => value);
}

/** Collects findings for one flow; `bodies: false` scans only the URL and headers. */
function scanFlow(flow, options) {
  const config = settings();
  const findings = [];
  const seen = new Set();
  // `plain` values (cookie names, origins) are not secret and are shown as they are.
  const push = (rule, where, value, plain) => {
    const key = rule + "|" + where + "|" + value;
    if (seen.has(key) || findings.length >= MAX_FINDINGS) return;
    seen.add(key);
    findings.push({ rule, where, value: plain ? String(value) : mask(value) });
  };
  const scanText = (text, where, isUrl) => {
    if (!text) return;
    const input = text.length > MAX_SCANNED_TEXT ? text.slice(0, MAX_SCANNED_TEXT) : text;
    for (const rule of RULES) {
      if (rule.urlOnly && !isUrl) continue;
      if (rule.pii && !config[rule.pii]) continue;
      rule.re.lastIndex = 0;
      let match;
      let guard = 0;
      while ((match = rule.re.exec(input)) && guard++ < 20) {
        const value = rule.group ? match[rule.group] : match[0];
        if (rule.check && !rule.check(value)) continue;
        push(rule.id, where, value);
      }
    }
  };
  const request = flow.request || {};
  const response = flow.response || null;
  const url = String(request.url || flow.url || "");
  scanText(url, "url", true);
  for (const [name, value] of request.headers || []) {
    if (!CREDENTIAL_HEADERS.has(name.toLowerCase())) scanText(value, "requestHeader:" + name, false);
  }
  if (response) {
    for (const [name, value] of response.headers || []) {
      if (name.toLowerCase() !== "set-cookie") scanText(value, "responseHeader:" + name, false);
    }
  }
  if (options.bodies) {
    scanText(request.bodyText, "requestBody", false);
    if (response) scanText(response.bodyText, "responseBody", false);
  }
  if (config.headers) headerChecks(url, request, response, push);
  findings.sort((a, b) => SEVERITY_ORDER[severityOf(a.rule)] - SEVERITY_ORDER[severityOf(b.rule)]);
  return findings;
}

function headerChecks(url, request, response, push) {
  const https = /^https:/i.test(url);
  const host = (/^[a-z]+:\/\/([^/:?#]+)/i.exec(url) || [])[1] || "";
  const local = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?)$/i.test(host);
  if (!https && !local && /^http:/i.test(url)) {
    if (header(request.headers, "authorization")) push("plain-http", "requestHeader:Authorization", header(request.headers, "authorization"));
    else if (header(request.headers, "cookie")) push("plain-http", "requestHeader:Cookie", header(request.headers, "cookie"));
  }
  if (!response) return;
  for (const cookie of allHeaders(response.headers, "set-cookie")) {
    const parts = cookie.split(";").map((part) => part.trim());
    const name = parts[0].split("=")[0];
    const attrs = new Set(parts.slice(1).map((part) => part.split("=")[0].toLowerCase()));
    const sameSite = (parts.find((part) => /^samesite=/i.test(part)) || "").split("=")[1] || "";
    const secure = attrs.has("secure");
    if (https && !secure) push("cookie-insecure", "responseHeader:Set-Cookie", name, true);
    if (/sess|sid|token|auth|jwt|login/i.test(name) && !attrs.has("httponly")) push("cookie-httponly", "responseHeader:Set-Cookie", name, true);
    if (sameSite.toLowerCase() === "none" && !secure) push("cookie-samesite", "responseHeader:Set-Cookie", name, true);
  }
  const allowOrigin = header(response.headers, "access-control-allow-origin");
  const credentials = String(header(response.headers, "access-control-allow-credentials") || "").toLowerCase() === "true";
  if (allowOrigin && credentials) {
    const origin = header(request.headers, "origin");
    if (allowOrigin.trim() === "*") push("cors-wildcard", "responseHeader:Access-Control-Allow-Origin", "*", true);
    else if (origin && allowOrigin === origin && !origin.toLowerCase().includes(host.toLowerCase())) {
      push("cors-reflect", "responseHeader:Access-Control-Allow-Origin", origin, true);
    }
  }
  const type = String(header(response.headers, "content-type") || "");
  if (https && response.statusCode >= 200 && response.statusCode < 300 && /text\/html/i.test(type)
    && !header(response.headers, "strict-transport-security") && !local) {
    push("no-hsts", "responseHeader:Strict-Transport-Security", "—", true);
  }
}

function severityOf(rule) {
  const found = RULES.find((r) => r.id === rule);
  return found ? found.severity : HEADER_RULES[rule].severity;
}

function ruleName(rule, locale) {
  const found = RULES.find((r) => r.id === rule) || HEADER_RULES[rule];
  return isZh(locale) ? found.zh : found.en;
}

function whereLabel(where, t) {
  const [kind, name] = where.split(":");
  return name ? t[kind] + " " + name : t[kind];
}

function tone(severity) {
  return severity === "high" ? "error" : severity === "medium" ? "warning" : "muted";
}

// ---------------------------------------------------------------------------------------------
// Extensions

mitmora.onFilterPredicate("secret", ({ arg, flow }) => {
  if (!flow || flow.type !== "http") return false;
  const findings = scanFlow(flow, { bodies: false });
  if (!arg) return findings.length > 0;
  const wanted = String(arg).toLowerCase();
  return findings.some((f) => f.rule === wanted || severityOf(f.rule) === wanted);
});

mitmora.onUiRender("findings", (context) => {
  const t = strings(context.locale);
  const flow = mitmora.flows.get(context.flowId, { body: "all" });
  if (!flow || flow.type !== "http") return { type: "text", tone: "muted", text: t.notHttp };
  const findings = scanFlow(flow, { bodies: true });
  if (!findings.length) return { type: "text", tone: "success", text: t.none };
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[severityOf(f.rule)] += 1;
  const badges = ["high", "medium", "low"].filter((s) => counts[s])
    .map((s) => ({ type: "badge", label: t[s] + " · " + counts[s], tone: tone(s) }));
  return {
    type: "column",
    children: [
      { type: "row", children: badges },
      {
        type: "table",
        columns: [t.severity, t.rule, t.where, t.value],
        weights: [0.7, 2, 2, 2],
        rows: findings.map((f) => [t[severityOf(f.rule)], ruleName(f.rule, context.locale), whereLabel(f.where, t), f.value]),
      },
    ],
  };
});

function scanJob(context, ids) {
  return {
    job: { label: strings(context.locale).scanning, step: "scanOne", items: ids.slice(0, 500), finish: "scanDone" },
  };
}

mitmora.onAction("scanSelected", (context) => {
  const ids = context.flowIds && context.flowIds.length
    ? context.flowIds
    : mitmora.flows.list(null, 200).filter((f) => f.type === "http").map((f) => f.id);
  return scanJob(context, ids);
});

mitmora.onAction("scanRecent", (context) => {
  const values = context.values || {};
  const filter = String(values.filter || "").trim() || null;
  const limit = Math.max(1, Math.min(500, Number(values.limit) || 200));
  const ids = mitmora.flows.list(filter, limit).filter((f) => f.type === "http").map((f) => f.id);
  return scanJob(context, ids);
});

mitmora.onJobStep("scanOne", ({ item }) => {
  const flow = mitmora.flows.get(String(item), { body: "all" });
  if (!flow || flow.type !== "http") return { value: null };
  const findings = scanFlow(flow, { bodies: true });
  return { value: { id: flow.id, url: maskUrl(flow.url), findings } };
});

mitmora.onJobFinish("scanDone", ({ context, results }) => {
  const scanned = results.filter(Boolean);
  lastScan = { scanned: scanned.length, flows: scanned.filter((r) => r.findings.length) };
  const total = lastScan.flows.reduce((sum, r) => sum + r.findings.length, 0);
  return { notify: strings(context.locale).scanned(scanned.length, total), navigate: { type: "tool", id: "scanner" } };
});

mitmora.onAction("openFinding", (context) => {
  const id = String((context.values || {}).row || "").split("#")[0];
  return id ? { navigate: { type: "flow", id } } : undefined;
});

mitmora.onUiRender("scanner", (context) => {
  const t = strings(context.locale);
  const children = [];
  const form = {
    type: "form", id: "scanRecent", action: "scanRecent", label: t.scan,
    fields: [
      { id: "filter", type: "text", label: t.filter, value: "" },
      { id: "limit", type: "number", label: t.limit, value: 200, min: 1, max: 500, step: 50 },
    ],
  };
  if (!lastScan) {
    children.push({ type: "text", tone: "muted", text: t.idle }, form, { type: "text", tone: "muted", text: t.filterHint });
    return { type: "column", children };
  }
  const rows = [];
  const byRule = new Map();
  for (const result of lastScan.flows) {
    result.findings.forEach((f, index) => {
      byRule.set(f.rule, (byRule.get(f.rule) || 0) + 1);
      if (rows.length < MAX_LISTED) {
        rows.push({
          value: result.id + "#" + index,
          cells: [t[severityOf(f.rule)], ruleName(f.rule, context.locale), result.url, whereLabel(f.where, t), f.value],
        });
      }
    });
  }
  const total = [...byRule.values()].reduce((a, b) => a + b, 0);
  children.push({ type: "text", text: t.scanned(lastScan.scanned, total) });
  if (byRule.size) {
    const summary = [...byRule].sort((a, b) => SEVERITY_ORDER[severityOf(a[0])] - SEVERITY_ORDER[severityOf(b[0])] || b[1] - a[1]);
    children.push(
      { type: "collapsible", title: t.byRule, open: true, children: [{
        type: "table", columns: [t.severity, t.rule, t.count], weights: [0.7, 3, 0.7],
        rows: summary.map(([rule, count]) => [t[severityOf(rule)], ruleName(rule, context.locale), String(count)]),
      }] },
      { type: "actionTable", columns: [t.severity, t.rule, t.flow, t.where, t.value], weights: [0.7, 1.6, 3, 1.6, 1.6], rows, action: "openFinding", label: t.open },
    );
    if (total > rows.length) children.push({ type: "text", tone: "muted", text: t.capped(rows.length) });
  }
  children.push({ type: "divider" }, form, { type: "text", tone: "muted", text: t.filterHint });
  return { type: "column", children };
});

mitmora.onUiRender("settings", (context) => {
  const t = strings(context.locale);
  const config = settings();
  return {
    type: "form", id: "settings", action: "saveSettings", label: t.save,
    fields: [
      { id: "pii", type: "checkbox", label: t.pii, value: config.pii },
      { id: "email", type: "checkbox", label: t.email, value: config.email },
      { id: "headers", type: "checkbox", label: t.headers, value: config.headers },
    ],
  };
});

mitmora.onAction("saveSettings", (context) => {
  const values = context.values || {};
  mitmora.storage.set("settings", { pii: values.pii === true, email: values.email === true, headers: values.headers === true });
  cachedSettings = null;
  return { notify: strings(context.locale).saved };
});

mitmora.onMcpTool("scanSecrets", (args) => {
  const limit = Math.max(1, Math.min(500, Number(args.limit) || 200));
  const filter = typeof args.filter === "string" && args.filter.trim() ? args.filter.trim() : null;
  const results = [];
  let scanned = 0;
  // The newest flows first, as the time may not be enough for all.
  const pending = mitmora.flows.list(filter, limit).filter((summary) => summary.type === "http");
  const deadline = Date.now() + MAX_TOOL_MS;
  while (pending.length && Date.now() < deadline) {
    const summary = pending.pop();
    const flow = mitmora.flows.get(summary.id, { body: "all" });
    if (!flow) continue;
    scanned += 1;
    const findings = scanFlow(flow, { bodies: true });
    if (findings.length) {
      results.push({
        flowId: flow.id,
        url: maskUrl(flow.url),
        findings: findings.map((f) => ({ rule: f.rule, name: ruleName(f.rule, "en"), severity: severityOf(f.rule), where: f.where, value: f.value })),
      });
    }
  }
  const report = { scanned, flowsWithFindings: results.length, results };
  if (pending.length) {
    report.notScanned = pending.length;
    report.note = "Ran out of time before the oldest flows. Scan them with a narrower filter.";
  }
  return report;
});
