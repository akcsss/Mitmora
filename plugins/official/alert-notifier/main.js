// Traffic Alerts: watches finished requests and alerts on errors, failures, slowness or
// keywords. Listeners must finish within the hot-path budget, so they only notify and mark;
// webhook digests are sent from an action, where network calls have time to complete.

const STRINGS = {
  en: {
    intro: "Each finished request is checked once against these rules. Desktop notifications are limited to one per host every 30 seconds.",
    enabled: "Enabled",
    hosts: "Only these hosts (one per line, *.example.com for subdomains; empty means all)",
    serverErrors: "Server errors (5xx)", clientErrors: "Client errors (4xx)", failures: "Failed requests (no response)",
    slowMs: "Slower than (ms, 0 to turn off)", keyword: "Keyword in URL or response body (empty to turn off)",
    notify: "Show desktop notifications", mark: "Mark matching requests with 🔔",
    webhook: "Webhook URL (Feishu, DingTalk, WeCom, Slack or any JSON endpoint)",
    secret: "Signing secret (Feishu or DingTalk, optional; stored unencrypted on this computer)",
    save: "Save", saved: "Alert rules saved",
    webhookHint: "Before sending, add the webhook host under this plugin's Authorized outbound hosts. Time, method, address without parameters and reason of each alert are sent.",
    none: "No alerts yet.", off: "Alerts are off.",
    time: "Time", request: "Request", reason: "Reason", open: "Open", clear: "Clear list",
    send: (n) => "Send " + n + " new alert" + (n === 1 ? "" : "s") + " to webhook",
    sent: (n) => "Sent " + n + " alert" + (n === 1 ? "" : "s"), nothingToSend: "No new alerts to send",
    noWebhook: "Set a webhook URL in Settings → Alert rules first.",
    sendFailed: (why) => "Webhook not delivered: " + why,
    notAllowed: "the host is not authorized; add it under this plugin's Authorized outbound hosts",
    title: "Mitmora alert", more: (n) => " (+" + n + " more)",
    status: (code) => "HTTP " + code, failed: "failed", slow: (ms) => "slow " + ms + " ms", keywordHit: (k) => "contains \"" + k + "\"",
    count: (n) => n + " alerts",
  },
  zh: {
    intro: "每个完成的请求都会按这些规则检查一次。同一域名 30 秒内最多弹出一次桌面通知。",
    enabled: "启用",
    hosts: "只监控这些域名（每行一个，*.example.com 表示子域名；留空为全部）",
    serverErrors: "服务端错误（5xx）", clientErrors: "客户端错误（4xx）", failures: "失败的请求（无响应）",
    slowMs: "慢于（毫秒，0 为关闭）", keyword: "URL 或响应体包含关键词（留空为关闭）",
    notify: "弹出桌面通知", mark: "用 🔔 标记命中的请求",
    webhook: "Webhook 地址（飞书、钉钉、企业微信、Slack 或任意 JSON 接口）",
    secret: "签名密钥（飞书或钉钉，可选；以明文保存在本机）",
    save: "保存", saved: "已保存告警规则",
    webhookHint: "发送前，请在本插件的「已授权的外部主机」中添加 Webhook 的域名。会发送每条告警的时间、方法、不含参数的地址和原因。",
    none: "还没有告警。", off: "告警已关闭。",
    time: "时间", request: "请求", reason: "原因", open: "打开", clear: "清空列表",
    send: (n) => "把 " + n + " 条新告警发送到 Webhook",
    sent: (n) => "已发送 " + n + " 条告警", nothingToSend: "没有新的告警需要发送",
    noWebhook: "请先在「设置 → 告警规则」中填写 Webhook 地址。",
    sendFailed: (why) => "Webhook 发送失败：" + why,
    notAllowed: "该域名未授权，请在本插件的「已授权的外部主机」中添加",
    title: "Mitmora 告警", more: (n) => "（另有 " + n + " 条）",
    status: (code) => "HTTP " + code, failed: "请求失败", slow: (ms) => "耗时 " + ms + " ms", keywordHit: (k) => "包含「" + k + "」",
    count: (n) => "共 " + n + " 条告警",
  },
};

const DEFAULTS = {
  enabled: true, hosts: [], serverErrors: true, clientErrors: false, failures: true,
  slowMs: 3000, keyword: "", notify: true, mark: true, webhook: "", secret: "",
};
const MAX_ALERTS = 500;
const MAX_PROCESSED = 20000;
const MAX_KEYWORD_BODY = 256 * 1024;
const THROTTLE_S = 30;

let config = null;
const alerts = [];
const processed = new Set();
// Per host: { last: seconds, suppressed: count }.
const throttle = new Map();
let locale = "en";

function strings(code) {
  return String(code || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function settings() {
  if (config) return config;
  const saved = mitmora.storage.get("config");
  config = Object.assign({}, DEFAULTS, saved && typeof saved === "object" ? saved : {});
  locale = mitmora.storage.get("locale") || locale;
  return config;
}

function hostMatches(patterns, host) {
  if (!patterns.length) return true;
  return patterns.some((pattern) => {
    const p = pattern.toLowerCase();
    return p.startsWith("*.") ? host.endsWith(p.slice(1)) && host.length > p.length - 1 : host === p;
  });
}

function hostOf(url) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/:?#]*)/i.exec(String(url));
  return match ? match[1].toLowerCase() : "";
}

/** Why a finished request is alert-worthy, or null. */
function reasons(summary, rules, t) {
  const found = [];
  const status = Number(summary.statusCode);
  if (rules.serverErrors && status >= 500) found.push(t.status(status));
  else if (rules.clientErrors && status >= 400 && status < 500) found.push(t.status(status));
  if (rules.failures && summary.error && !status) found.push(t.failed + ": " + summary.error);
  if (rules.slowMs > 0 && Number(summary.durationMs) > rules.slowMs) found.push(t.slow(Math.round(summary.durationMs)));
  if (rules.keyword) {
    const keyword = rules.keyword.toLowerCase();
    let hit = String(summary.url || "").toLowerCase().includes(keyword);
    if (!hit && summary.size && summary.size <= MAX_KEYWORD_BODY) {
      const detail = mitmora.flows.get(summary.id, { body: "all" });
      const body = detail && detail.response && detail.response.bodyText;
      hit = typeof body === "string" && body.toLowerCase().includes(keyword);
    }
    if (hit) found.push(t.keywordHit(rules.keyword));
  }
  return found;
}

/** Local time of day, as in the flow list. */
function clock(seconds) {
  const date = new Date(seconds * 1000);
  return [date.getHours(), date.getMinutes(), date.getSeconds()]
    .map((part) => String(part).padStart(2, "0")).join(":");
}

function remember(id) {
  processed.add(id);
  if (processed.size > MAX_PROCESSED) processed.delete(processed.values().next().value);
}

mitmora.onEvent("flow.updated", (event) => {
  const rules = settings();
  const id = String(event.flowId || "");
  if (!rules.enabled || !id || processed.has(id)) return;
  const summary = mitmora.flows.get(id, { body: "none" });
  if (!summary || summary.type !== "http") return;
  const finished = summary.error || (summary.statusCode && summary.durationMs !== null && summary.durationMs !== undefined);
  if (!finished) return;
  remember(id);
  const host = hostOf(summary.url);
  if (!hostMatches(rules.hosts, host)) return;
  const t = strings(locale);
  const why = reasons(summary, rules, t);
  if (!why.length) return;
  const alert = {
    id, host, time: Number(summary.timestamp) || Date.now() / 1000,
    request: String(summary.method || "") + " " + summary.url, reason: why.join(" · "), sent: false,
  };
  alerts.push(alert);
  if (alerts.length > MAX_ALERTS) alerts.shift();
  if (rules.mark) mitmora.flows.setMark(id, "🔔");
  if (rules.notify) {
    const now = Date.now() / 1000;
    const state = throttle.get(host) || { last: 0, suppressed: 0 };
    if (now - state.last >= THROTTLE_S) {
      mitmora.notify(t.title + " · " + host, alert.reason + " — " + alert.request.slice(0, 160) + (state.suppressed ? t.more(state.suppressed) : ""));
      throttle.set(host, { last: now, suppressed: 0 });
    } else {
      throttle.set(host, { last: state.last, suppressed: state.suppressed + 1 });
    }
  }
});

mitmora.onEvent("flow.cleared", () => {
  processed.clear();
});

// ---------------------------------------------------------------------------------------------
// Webhook digest

/** The request without the parts of its URL that often carry credentials. */
function shareable(request) {
  return request.replace(/:\/\/[^/?#]*@/, "://").replace(/[?#].*$/, "?…");
}

function digestText(items, t) {
  const lines = [t.title + " · " + t.count(items.length)];
  for (const alert of items.slice(0, 30)) {
    lines.push("• " + clock(alert.time) + " " + alert.reason + " — " + shareable(alert.request).slice(0, 200));
  }
  if (items.length > 30) lines.push(t.more(items.length - 30));
  return lines.join("\n");
}

/** The request for a webhook: body shape and signature by provider. */
function webhookRequest(url, secret, text, items) {
  const host = hostOf(url);
  if (/(^|\.)(feishu\.cn|larksuite\.com)$/.test(host)) {
    const body = { msg_type: "text", content: { text } };
    if (secret) {
      const timestamp = String(Math.floor(Date.now() / 1000));
      body.timestamp = timestamp;
      body.sign = mitmora.crypto.hmacSha256Base64(timestamp + "\n" + secret, "");
    }
    return { url, body };
  }
  if (host === "oapi.dingtalk.com") {
    let target = url;
    if (secret) {
      const timestamp = String(Date.now());
      const sign = mitmora.crypto.hmacSha256Base64(secret, timestamp + "\n" + secret);
      target += (url.includes("?") ? "&" : "?") + "timestamp=" + timestamp + "&sign=" + encodeURIComponent(sign);
    }
    return { url: target, body: { msgtype: "text", text: { content: text } } };
  }
  if (host === "qyapi.weixin.qq.com") return { url, body: { msgtype: "text", text: { content: text } } };
  if (host === "hooks.slack.com") return { url, body: { text } };
  return {
    url,
    body: { text, alerts: items.map((a) => ({ time: new Date(a.time * 1000).toISOString(), host: a.host, request: shareable(a.request), reason: a.reason })) },
  };
}

mitmora.onAction("sendDigest", (context) => {
  const t = strings(context.locale);
  const rules = settings();
  const pending = alerts.filter((a) => !a.sent);
  if (!pending.length) return { notify: t.nothingToSend };
  if (!/^https:\/\//i.test(rules.webhook)) return { notify: t.noWebhook };
  const request = webhookRequest(rules.webhook, rules.secret, digestText(pending, t), pending);
  let response;
  try {
    response = mitmora.fetch(request.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request.body),
    });
  } catch (error) {
    const message = String(error && error.message ? error.message : error);
    return { notify: t.sendFailed(/not (allowed|permitted|authori[sz]ed)|permission/i.test(message) ? t.notAllowed : message) };
  }
  if (response.status < 200 || response.status >= 300) return { notify: t.sendFailed("HTTP " + response.status) };
  // Feishu and DingTalk answer 200 with an error code in the body.
  try {
    const result = JSON.parse(response.body);
    const code = result.code ?? result.errcode ?? result.StatusCode;
    if (code !== undefined && code !== 0) return { notify: t.sendFailed((result.msg || result.errmsg || "code " + code)) };
  } catch (_) {
    // Slack answers plain "ok".
  }
  for (const alert of pending) alert.sent = true;
  return { notify: t.sent(pending.length) };
});

// ---------------------------------------------------------------------------------------------
// Pages

mitmora.onAction("open", () => ({ navigate: { type: "tool", id: "alerts" } }));

mitmora.onAction("openAlert", (context) => {
  const id = String((context.values || {}).row || "").split("#")[0];
  return id ? { navigate: { type: "flow", id } } : undefined;
});

mitmora.onAction("clearAlerts", () => {
  alerts.length = 0;
});

mitmora.onAction("saveRules", (context) => {
  const values = context.values || {};
  const hosts = String(values.hosts || "").split(/[\n,]/).map((h) => h.trim()).filter((h) => h && !/\s/.test(h)).slice(0, 64);
  const slowMs = Math.max(0, Math.min(600000, Math.round(Number(values.slowMs) || 0)));
  config = {
    enabled: values.enabled === true, hosts,
    serverErrors: values.serverErrors === true, clientErrors: values.clientErrors === true, failures: values.failures === true,
    slowMs, keyword: String(values.keyword || "").trim().slice(0, 200),
    notify: values.notify === true, mark: values.mark === true,
    webhook: String(values.webhook || "").trim(), secret: String(values.secret || "").trim(),
  };
  mitmora.storage.set("config", config);
  // Listeners have no locale of their own; notifications use the language of the last save.
  locale = context.locale || locale;
  mitmora.storage.set("locale", locale);
  return { notify: strings(context.locale).saved };
});

mitmora.onUiRender("rules", (context) => {
  const t = strings(context.locale);
  const rules = settings();
  return {
    type: "column",
    children: [
      { type: "text", tone: "muted", text: t.intro },
      {
        type: "form", id: "rules", action: "saveRules", label: t.save,
        fields: [
          { id: "enabled", type: "checkbox", label: t.enabled, value: rules.enabled },
          { id: "hosts", type: "textarea", label: t.hosts, value: rules.hosts.join("\n"), rows: 3 },
          { id: "serverErrors", type: "checkbox", label: t.serverErrors, value: rules.serverErrors },
          { id: "clientErrors", type: "checkbox", label: t.clientErrors, value: rules.clientErrors },
          { id: "failures", type: "checkbox", label: t.failures, value: rules.failures },
          { id: "slowMs", type: "number", label: t.slowMs, value: rules.slowMs, min: 0, max: 600000, step: 500 },
          { id: "keyword", type: "text", label: t.keyword, value: rules.keyword },
          { id: "notify", type: "checkbox", label: t.notify, value: rules.notify },
          { id: "mark", type: "checkbox", label: t.mark, value: rules.mark },
          { id: "webhook", type: "text", label: t.webhook, value: rules.webhook },
          { id: "secret", type: "secret", label: t.secret, value: rules.secret },
        ],
      },
      { type: "text", tone: "muted", text: t.webhookHint },
    ],
  };
});

mitmora.onUiRender("alerts", (context) => {
  const t = strings(context.locale);
  const rules = settings();
  const children = [];
  if (!rules.enabled) children.push({ type: "text", tone: "warning", text: t.off });
  if (!alerts.length) {
    children.push({ type: "text", tone: "muted", text: t.none });
    return { type: "column", children };
  }
  const pending = alerts.filter((a) => !a.sent).length;
  children.push({ type: "row", children: [
    { type: "text", text: t.count(alerts.length) },
    ...(pending ? [{ type: "button", label: t.send(pending), action: "sendDigest" }] : []),
    { type: "button", label: t.clear, action: "clearAlerts" },
  ] });
  children.push({
    type: "actionTable",
    columns: [t.time, t.reason, t.request, ""],
    weights: [0.9, 1.8, 4, 0.7],
    rows: alerts.slice().reverse().slice(0, 300).map((a, i) => ({
      value: a.id + "#" + i,
      cells: [clock(a.time) + (a.sent ? " ✓" : ""), a.reason, a.request],
    })),
    action: "openAlert", label: t.open,
  });
  return { type: "column", children };
});
