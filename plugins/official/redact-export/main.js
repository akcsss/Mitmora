// Redacted HAR Export masks common sensitive fields and omits binary bodies.

// --- Redaction -------------------------------------------------------------------------------
// The same in redact-export and ai-prompts, checked by crates/mitmora-runtime/tests.
//
// Running out of memory ends a script for good. Parsed JSON takes many times the memory of its
// text, and a regular expression takes some for every character of a long match. So values are
// located in the text: a bounded pattern finds where one starts and a function where it ends.

const REDACTED = "[REDACTED]";
// Field, header and parameter names that hold secrets (`access_token`, `clientSecret`, `pwd`, ...).
const SECRET_NAME = /pass(word|wd)?|pwd|secret|token|(api|access|private)[-_]?key|session|sid|sig(nature)?|auth|otp|cookie|credential/i;
// Parameters that carry credentials even though their names look harmless (OAuth authorization
// codes, Google API keys).
const SECRET_PARAM = /^(code|state|nonce|key)$/i;
// Tokens recognizable by their form: JWTs and keys of well-known services.
const SECRET_VALUE = /(?<![\w-])(?:eyJ[\w-]{8,16384}\.[\w-]{3,16384}\.[\w-]{0,16384}|sk-[\w-]{16,256}|gh[pousr]_[A-Za-z0-9]{30,256}|glpat-[\w-]{20,256}|A[KS]IA[0-9A-Z]{16}|AIza[\w-]{35}|xox[abposr]-[A-Za-z0-9-]{10,256})/g;
// `user:password@` of a URL. JSON can have a backslash in front of every slash.
const URL_USER = /(:\\?\/\\?\/)[^\/?#\s"'<>\\]{1,1024}@/g;

// Fields by the way they are written, up to the value.
const URL_PARAMS = {
  // JSON can have `\u0026` for `&`.
  pattern: /(?:[?&#]|\\u0026)(?<name>[^=?&#\s"'<>\\]{1,200})=/g,
  isSecret: isSecretParam,
  endOf: (text, start) => find(text, /[&#\s"'<>]|\\["u]/g, start),
};
const FORM_PARAMS = {
  pattern: /(?:^|&)(?<name>[^=&]{1,200})=/g,
  isSecret: isSecretParam,
  endOf: (text, start) => find(text, /&/g, start),
};
const JSON_FIELDS = {
  // JSON in a string of other JSON has backslashes in front of its quotes.
  pattern: /(?<slashes>\\{0,15})"(?<name>(?:[^"\\]|\\[^"]){1,100})\k<slashes>"\s{0,20}:\s{0,100}/g,
  isSecret: (name) => SECRET_NAME.test(name),
  endOf: endOfJsonValue,
  quote: ({ slashes }) => slashes + "\"",
};
// A body like `name=value&...`, whatever its type.
const FORM = /^[^\s=&{}\[\]<>":]{1,200}=[^\s{}<>"]{0,1000}(?:&|$)/;

/** Counts what is replaced. */
function counter() {
  return {
    count: 0,
    hit(value) {
      this.count += 1;
      return value;
    },
  };
}

function isSecretParam(name) {
  let decoded = name;
  try {
    decoded = decodeURIComponent(name);
  } catch (_) {
    // Not encoded properly: the name as it is has to do.
  }
  return SECRET_NAME.test(decoded) || SECRET_PARAM.test(decoded);
}

/** The position of the next match of `pattern` (a global one) or the end of the text. */
function find(text, pattern, from) {
  pattern.lastIndex = from;
  const match = pattern.exec(text);
  return match ? match.index : text.length;
}

/**
 * Where the JSON value at `start` ends: an object or array with everything in it, or the end of
 * the text if it was cut off. There is nothing to hide in `null`.
 */
function endOfJsonValue(text, start, { slashes }) {
  if (text.startsWith("null", start)) return start;
  const level = slashes.length;
  let depth = 0;
  let inString = false;
  for (let at = start; at < text.length; at += 1) {
    at = inString ? text.indexOf("\"", at) : find(text, /["{}\[\],\s]/g, at);
    if (at < 0) break;
    const mark = text[at];
    if (mark === "\"") {
      let before = 0;
      while (text[at - 1 - before] === "\\") before += 1;
      // Fewer backslashes: the string that holds this JSON ends here. More: a quote in a string.
      if (before < level) return at;
      if ((before - level) % (2 * level + 2) !== 0) continue;
      inString = !inString;
      if (!inString && depth === 0) return at + 1;
    } else if (mark === "{" || mark === "[") {
      depth += 1;
    } else if (mark === "}" || mark === "]") {
      depth -= 1;
      if (depth <= 0) return depth < 0 ? at : at + 1;
    } else if (depth === 0) {
      return at;
    }
  }
  return text.length;
}

/** Replaces the values of `fields` with secret names. */
function redactFields(text, { pattern, isSecret, endOf, quote }, hits) {
  let out = "";
  let done = 0;
  pattern.lastIndex = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    if (!isSecret(match.groups.name)) continue;
    const start = pattern.lastIndex;
    const end = endOf(text, start, match.groups);
    pattern.lastIndex = end;
    if (end === start || text.startsWith(REDACTED, start)) continue;
    const mark = quote ? quote(match.groups) : "";
    out += text.slice(done, start) + mark + hits.hit(REDACTED) + mark;
    done = end;
  }
  return done ? out + text.slice(done) : text;
}

/** What gives itself away wherever it is. */
function redactKnown(text, hits) {
  return text
    .replace(SECRET_VALUE, () => hits.hit(REDACTED))
    .replace(URL_USER, (_, scheme) => scheme + hits.hit(REDACTED) + "@");
}

/** Any text: fields of JSON, also of several documents or one that was cut off, and URLs. */
function redactText(text, hits) {
  return redactFields(redactKnown(redactFields(text, JSON_FIELDS, hits), hits), URL_PARAMS, hits);
}

/** Every part by its field name, or else by its own content. */
function redactMultipart(body, hits) {
  const boundary = /^--[^\r\n]{1,100}/m.exec(body)?.[0];
  if (!boundary) return redactText(body, hits);
  return body.split(boundary).map((part) => {
    const headEnd = /\r?\n\r?\n/.exec(part);
    if (!headEnd) return part;
    const start = headEnd.index + headEnd[0].length;
    const head = part.slice(0, start);
    const name = /;\s*name="?([^";\r\n]{0,200})/i.exec(head)?.[1] ?? "";
    const type = /^content-type:\s*([^\r\n]{0,200})/im.exec(head)?.[1];
    const end = part.endsWith("\r\n") ? part.length - 2 : part.length;
    const content = part.slice(start, Math.max(start, end));
    const secret = content && SECRET_NAME.test(name);
    return head + (secret ? hits.hit(REDACTED) : redactBody(content, type, hits))
      + part.slice(start + content.length);
  }).join(boundary);
}

/** A message body, by field names as far as its format has them. */
function redactBody(body, contentType, hits) {
  const type = String(contentType || "").toLowerCase();
  if (type.includes("x-www-form-urlencoded") || FORM.test(body)) {
    return redactFields(redactKnown(body, hits), FORM_PARAMS, hits);
  }
  return type.includes("multipart/") ? redactMultipart(body, hits) : redactText(body, hits);
}

/** `Cookie` and `Set-Cookie` keep their names and attributes; every value goes. */
function redactCookies(value, attributes, hits) {
  return value.split(";").map((part, index) => {
    const eq = part.indexOf("=");
    const attribute = attributes && index > 0
      && /^\s*(path|domain|expires|max-age|samesite)\s*$/i.test(part.slice(0, eq));
    return eq < 0 || attribute ? part : part.slice(0, eq + 1) + hits.hit(REDACTED);
  }).join(";");
}

function redactHeader(name, value, hits) {
  if (/^cookie$/i.test(name)) return redactCookies(value, false, hits);
  if (/^set-cookie$/i.test(name)) return redactCookies(value, true, hits);
  return SECRET_NAME.test(name) ? hits.hit(REDACTED) : redactText(value, hits);
}

// --- End of redaction ------------------------------------------------------------------------

const BINARY_REMOVED = "[REDACTED: binary content removed]";
const LARGE_REMOVED = "[REDACTED: body too large to check]";
// Checking takes several times the memory of the text, of which a plugin has 16 MiB.
const MAX_CHECKED = 2000000;

const TEXT = {
  en: { none: "No HTTP flows to export", done: (n) => "Redacted " + n + " value" + (n === 1 ? "" : "s") },
  zh: { none: "没有可导出的 HTTP 流量", done: (n) => "已脱敏 " + n + " 处" },
};

function text(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? TEXT.zh : TEXT.en;
}

function redactHeaders(headers, hits) {
  for (const header of headers || []) {
    header.value = redactHeader(String(header.name), String(header.value), hits);
  }
}

/** Cookies are credentials whatever their name: every value goes, like in the Cookie header. */
function redactCookieList(cookies, hits) {
  for (const cookie of cookies || []) {
    if (cookie.value !== undefined && cookie.value !== "") cookie.value = hits.hit(REDACTED);
  }
}

function redactPairs(pairs, hits) {
  for (const pair of pairs || []) {
    if (typeof pair.value !== "string") continue;
    pair.value = isSecretParam(String(pair.name)) ? hits.hit(REDACTED) : redactText(pair.value, hits);
  }
}

/** The body in `message` (`postData` or `content`). What cannot be checked is not shared. */
function redactMessage(message, hits) {
  if (!message || typeof message.text !== "string" || message.text === "") return;
  const binary = message.encoding === "base64";
  if (binary || message.text.length > MAX_CHECKED) {
    message.text = "";
    delete message.encoding;
    message.comment = hits.hit(binary ? BINARY_REMOVED : LARGE_REMOVED);
  } else {
    message.text = redactBody(message.text, message.mimeType, hits);
  }
}

function redactEntry(entry, hits) {
  const request = entry.request || {};
  request.url = redactText(String(request.url || ""), hits);
  redactHeaders(request.headers, hits);
  redactPairs(request.queryString, hits);
  redactCookieList(request.cookies, hits);
  redactPairs(request.postData && request.postData.params, hits);
  redactMessage(request.postData, hits);
  const response = entry.response || {};
  redactHeaders(response.headers, hits);
  redactCookieList(response.cookies, hits);
  redactMessage(response.content, hits);
  if (response.redirectURL) response.redirectURL = redactText(String(response.redirectURL), hits);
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
