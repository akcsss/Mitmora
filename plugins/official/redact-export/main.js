// Redacted HAR Export masks common sensitive fields and omits binary bodies.

const REDACTED = "[REDACTED]";
const SECRET_HEADERS = new Set([
  "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key",
  "x-auth-token", "x-access-token", "x-refresh-token", "x-csrf-token", "x-xsrf-token",
  "x-amz-security-token", "x-goog-api-key",
]);
// Field and parameter names that hold secrets (`access_token`, `clientSecret`, `pwd`, ...).
const SECRET_NAME = /(pass(word|wd)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|session|sid|signature|sig|auth|otp|cookie|credential)/i;
const JWT = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g;
// URL parameters that carry one-time credentials even though their names look harmless
// (OAuth authorization codes and implicit-flow fragments).
const SECRET_URL_PARAM = /^(code|id_token|refresh_token|state|nonce)$/i;
// Headers whose value is a URL, redacted parameter by parameter.
const URL_HEADERS = new Set(["location", "content-location", "referer", "origin", "refresh"]);
const BINARY_REMOVED = "[REDACTED: binary content removed]";

const TEXT = {
  en: { none: "No HTTP flows to export", done: (n) => "Redacted " + n + " value" + (n === 1 ? "" : "s") },
  zh: { none: "没有可导出的 HTTP 流量", done: (n) => "已脱敏 " + n + " 处" },
};

function text(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? TEXT.zh : TEXT.en;
}

/** Counts replacements while redacting. */
function counter() {
  let count = 0;
  return {
    hit(value) {
      count += 1;
      return value;
    },
    get count() {
      return count;
    },
  };
}

function redactJwts(value, hits) {
  return value.replace(JWT, () => hits.hit(REDACTED));
}

/** Redacts secret-named fields of parsed JSON, and JWTs in any string. */
function redactJson(value, hits) {
  if (Array.isArray(value)) return value.map((item) => redactJson(item, hits));
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value)) {
      const field = value[key];
      // A secret-named field is replaced whole, also when it holds an object or array
      // (`session: {...}`, `tokens: [...]`).
      out[key] = SECRET_NAME.test(key) && field !== null
        ? hits.hit(REDACTED)
        : redactJson(field, hits);
    }
    return out;
  }
  return typeof value === "string" ? redactJwts(value, hits) : value;
}

function redactRequestCookieHeader(value, hits) {
  return value
    .split(";")
    .map((part) => {
      const eq = part.indexOf("=");
      if (eq < 0) return part;
      return part.slice(0, eq + 1) + hits.hit(REDACTED);
    })
    .join(";");
}

function redactSetCookieHeader(value, hits) {
  return value
    .split(";")
    .map((part, index) => {
      const eq = part.indexOf("=");
      if (eq < 0) return part;
      const name = part.slice(0, eq).trim();
      // Only attributes after the leading `name=value` cookie pair are non-secret.
      if (index > 0 && /^(path|domain|expires|max-age|samesite)$/i.test(name)) return part;
      return part.slice(0, eq + 1) + hits.hit(REDACTED);
    })
    .join(";");
}

function redactHeaders(headers, hits) {
  for (const header of headers || []) {
    const name = String(header.name).toLowerCase();
    if (name === "cookie") header.value = redactRequestCookieHeader(String(header.value), hits);
    else if (name === "set-cookie") header.value = redactSetCookieHeader(String(header.value), hits);
    else if (SECRET_HEADERS.has(name) || SECRET_NAME.test(name)) header.value = hits.hit(REDACTED);
    else if (URL_HEADERS.has(name)) header.value = redactUrl(String(header.value), hits);
    else header.value = redactJwts(String(header.value), hits);
  }
}

/** Cookies are credentials whatever their name: every value goes, like in the Cookie header. */
function redactCookies(cookies, hits) {
  for (const cookie of cookies || []) {
    if (cookie.value !== undefined && cookie.value !== "") cookie.value = hits.hit(REDACTED);
  }
}

function redactPairs(pairs, hits) {
  for (const pair of pairs || []) {
    if (SECRET_NAME.test(pair.name) || SECRET_URL_PARAM.test(pair.name)) pair.value = hits.hit(REDACTED);
    else if (typeof pair.value === "string") pair.value = redactJwts(pair.value, hits);
  }
}

function redactUrl(url, hits) {
  const raw = String(url);
  const hashAt = raw.indexOf("#");
  const beforeHash = hashAt < 0 ? raw : raw.slice(0, hashAt);
  // Implicit OAuth flows put tokens in the fragment as `#access_token=...&...`.
  const fragment = hashAt < 0 ? undefined : redactParams(raw.slice(hashAt + 1), hits);
  const queryAt = beforeHash.indexOf("?");
  const base = queryAt < 0 ? beforeHash : beforeHash.slice(0, queryAt);
  const query = queryAt < 0 ? undefined : redactParams(beforeHash.slice(queryAt + 1), hits);
  return (query === undefined ? redactJwts(base, hits) : base + "?" + query)
    + (fragment === undefined ? "" : "#" + fragment);
}

function redactParams(query, hits) {
  const params = query.split("&").map((part) => {
    const eq = part.indexOf("=");
    if (eq < 0) return part;
    let name = part.slice(0, eq);
    try {
      name = decodeURIComponent(name);
    } catch (_) {
      // Keep the raw name.
    }
    return SECRET_NAME.test(name) || SECRET_URL_PARAM.test(name)
      ? part.slice(0, eq + 1) + hits.hit(REDACTED)
      : redactJwts(part, hits);
  });
  return params.join("&");
}

/** A body text: JSON is redacted field by field, form bodies by parameter, others for JWTs. */
function redactBody(body, mimeType, hits) {
  if (typeof body !== "string" || body === "") return body;
  try {
    return JSON.stringify(redactJson(JSON.parse(body), hits));
  } catch (_) {
    // Not JSON.
  }
  if (/x-www-form-urlencoded/i.test(mimeType || "")) return redactParams(body, hits);
  return redactJwts(body, hits);
}

function redactEntry(entry, hits) {
  const request = entry.request || {};
  request.url = redactUrl(request.url || "", hits);
  redactHeaders(request.headers, hits);
  redactPairs(request.queryString, hits);
  redactCookies(request.cookies, hits);
  if (request.postData) {
    redactPairs(request.postData.params, hits);
    if (request.postData.encoding === "base64") {
      if (request.postData.text) {
        request.postData.text = "";
        delete request.postData.encoding;
        request.postData.comment = hits.hit(BINARY_REMOVED);
      }
    } else {
      request.postData.text = redactBody(request.postData.text, request.postData.mimeType, hits);
    }
  }
  const response = entry.response || {};
  redactHeaders(response.headers, hits);
  redactCookies(response.cookies, hits);
  const content = response.content;
  if (content && content.encoding === "base64") {
    // Binary content cannot be reviewed for secrets, so it is not shared.
    if (content.text) {
      content.text = "";
      delete content.encoding;
      content.comment = hits.hit(BINARY_REMOVED);
    }
  } else if (content) {
    content.text = redactBody(content.text, content.mimeType, hits);
  }
  if (response.redirectURL) response.redirectURL = redactUrl(response.redirectURL, hits);
  // WebSocket payloads and free-form flow comments cannot be safely parsed for secrets.
  if (Array.isArray(entry._webSocketMessages) && entry._webSocketMessages.length > 0) {
    for (const msg of entry._webSocketMessages) {
      if (msg && msg.data) msg.data = hits.hit(REDACTED);
    }
  }
  if (typeof entry.comment === "string" && entry.comment !== "") {
    entry.comment = hits.hit(REDACTED);
  }
}

/** Redacts a HAR document in place; returns the number of values replaced. */
function redactHar(har) {
  const hits = counter();
  for (const entry of (har.log && har.log.entries) || []) redactEntry(entry, hits);
  return hits.count;
}

function saveResult(har, count, locale) {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
  return {
    saveFile: { name: "mitmora-redacted-" + stamp + ".har", text: JSON.stringify(har, null, 2) },
    notify: text(locale).done(count),
  };
}

const RECENT_LIMIT = 50;
let preview;
let pendingPreview = 0;
let nextPreview = 0;

mitmora.onAction("exportRedacted", () => ({ navigate: { type: "tool", id: "redactedHar" } }));

mitmora.onAction("previewRedacted", (context) => {
  const settings = context.values || {};
  const ids = settings.scope === "selected"
    ? context.flowIds.slice(0, 500)
    : mitmora.flows.list("~http", Number(settings.scope) || RECENT_LIMIT).map((flow) => flow.id);
  if (!ids.length) return { notify: text(context.locale).none };
  preview = undefined;
  pendingPreview = ++nextPreview;
  return {
    job: {
      label: isChinese(context) ? "预览脱敏 HAR" : "Preview redacted HAR",
      step: "redactEntry",
      items: ids.map((id) => ({ id, preview: pendingPreview })),
      finish: "preparePreview",
    },
  };
});

mitmora.onJobStep("redactEntry", ({ item, context }) => {
  const har = JSON.parse(mitmora.flows.har([item.id]));
  const entry = (har.log && har.log.entries || [])[0];
  if (!entry) return {};
  const hits = counter();
  redactEntry(entry, hits);
  return {
    summary: entry.request.method + " " + entry.request.url + " · " + text(context.locale).done(hits.count),
    value: { entry, hits: hits.count, preview: item.preview },
  };
});

mitmora.onJobFinish("preparePreview", ({ context, results }) => {
  const rows = results.filter(Boolean);
  if (!rows.length) return { notify: text(context.locale).none };
  if (rows[0].preview !== pendingPreview) return {};
  preview = {
    ids: JSON.stringify(context.flowIds),
    scope: context.values.scope,
    rows,
    count: rows.reduce((sum, row) => sum + row.hits, 0),
  };
  return {};
});

mitmora.onAction("savePreview", (context) => {
  if (!preview || preview.ids !== JSON.stringify(context.flowIds)) return {};
  const sample = JSON.parse(mitmora.flows.har([]));
  sample.log.entries = preview.rows.map((row) => row.entry);
  return saveResult(sample, preview.count, context.locale);
});

function isChinese(context) {
  return text(context.locale) === TEXT.zh;
}

mitmora.onUiRender("redactedHar", (context) => {
  const zh = isChinese(context);
  const count = context.flowIds.length;
  const options = [];
  if (count) {
    options.push({
      value: "selected",
      label: zh ? "所选流量（" + Math.min(count, 500) + "）" : "Selected flows (" + Math.min(count, 500) + ")",
    });
  }
  for (const limit of [10, RECENT_LIMIT, 200]) options.push({
    value: String(limit),
    label: zh ? "最近 " + limit + " 条 HTTP 流量" : "Latest " + limit + " HTTP flows",
  });
  const current = preview && preview.ids === JSON.stringify(context.flowIds) ? preview : undefined;
  const children = [{
    type: "form", id: "scope", label: zh ? "预览脱敏结果" : "Preview redaction",
    action: "previewRedacted", fields: [{
      id: "scope", label: zh ? "导出范围" : "Export scope", type: "select",
      value: current ? current.scope : options[0].value, options,
    }],
  }];
  if (current) {
    children.push({ type: "divider" });
    const scope = options.find((option) => option.value === current.scope);
    const summary = [scope && scope.label, text(context.locale).done(current.count)].filter(Boolean);
    children.push({ type: "text", text: summary.join(" · ") });
    children.push({
      type: "table", columns: ["HTTP", "URL", zh ? "已脱敏字段" : "Redacted values"],
      rows: current.rows.map(({ entry, hits }) => [
        entry.request.method, entry.request.url, String(hits),
      ]),
    });
    children.push({ type: "button", label: zh ? "保存 HAR…" : "Save HAR…", action: "savePreview" });
  }
  return { type: "column", children };
});

// MCP tool `redact_har`: lets agents redact a HAR before sharing it.
mitmora.onMcpTool("redactHar", (input) => {
  const har = JSON.parse(String(input.har || "{}"));
  const count = redactHar(har);
  return { count, har };
});
