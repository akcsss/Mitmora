// Token Decoder: finds JWTs and HTTP Basic credentials in the selected flow and shows what
// they contain. Decoding only; signatures are not checked.

const TEXT = {
  en: {
    none: "No JWT or Basic credentials in this flow.",
    jwt: "JWT",
    basic: "Basic credentials",
    header: "Header",
    claims: "Claims",
    user: "User",
    password: "Password",
    chars: "characters",
    expired: "expired",
    invalidTime: "not a valid time",
    expires: "expires",
    ago: "ago",
    in: "in",
    copy: "Copy claims as JSON",
    unsigned: "Unsigned (alg: none)",
  },
  zh: {
    none: "这条流量里没有 JWT 或 Basic 凭据。",
    jwt: "JWT",
    basic: "Basic 凭据",
    header: "头部",
    claims: "声明",
    user: "用户名",
    password: "密码",
    chars: "个字符",
    expired: "已过期",
    invalidTime: "不是有效时间",
    expires: "过期于",
    ago: "前",
    in: "后",
    copy: "复制声明 JSON",
    unsigned: "未签名（alg: none）",
  },
};

function text(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? TEXT.zh : TEXT.en;
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Decodes base64 or base64url to bytes; `null` when it is not valid. */
function base64Bytes(input) {
  const clean = input.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    const value = B64.indexOf(char);
    if (value < 0) return null;
    buffer = ((buffer << 6) | value) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return bytes;
}

/** Decodes UTF-8 bytes; invalid sequences become U+FFFD. */
function utf8(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i++];
    const next = () => (i < bytes.length ? bytes[i++] & 0x3f : 0);
    if (b < 0x80) out += String.fromCharCode(b);
    else if (b >= 0xc0 && b < 0xe0) out += String.fromCharCode(((b & 0x1f) << 6) | next());
    else if (b >= 0xe0 && b < 0xf0) {
      out += String.fromCharCode(((b & 0x0f) << 12) | (next() << 6) | next());
    } else if (b >= 0xf0 && b < 0xf8) {
      const cp = ((b & 0x07) << 18) | (next() << 12) | (next() << 6) | next();
      out += cp <= 0x10ffff ? String.fromCodePoint(cp) : "�";
    } else out += "�";
  }
  return out;
}

function decodeJson(segment) {
  const bytes = base64Bytes(segment);
  if (!bytes) return null;
  try {
    const value = JSON.parse(utf8(bytes));
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch (_) {
    return null;
  }
}

const JWT = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g;
const BASIC = /^\s*Basic\s+([A-Za-z0-9+/=]+)\s*$/i;

/** Every distinct token in `flow`, with where it was found. */
function findTokens(flow) {
  const sources = [];
  const add = (where, value) => value && sources.push({ where, value: String(value) });
  add("URL", flow.url);
  for (const side of ["request", "response"]) {
    const message = flow[side];
    if (!message) continue;
    for (const [name, value] of message.headers || []) add(side + " · " + name, value);
    add(side + " · body", message.bodyText);
  }
  const tokens = [];
  const seen = new Set();
  for (const { where, value } of sources) {
    for (const match of value.match(JWT) || []) {
      if (seen.has(match)) continue;
      const [head, body] = match.split(".");
      const header = decodeJson(head);
      const claims = decodeJson(body);
      if (!header || !claims) continue;
      seen.add(match);
      tokens.push({ kind: "jwt", where, header, claims, signed: match.split(".")[2] !== "" });
    }
    const basic = BASIC.exec(value);
    if (basic && !seen.has(basic[1])) {
      const bytes = base64Bytes(basic[1]);
      const decoded = bytes ? utf8(bytes) : "";
      const colon = decoded.indexOf(":");
      if (colon > 0) {
        seen.add(basic[1]);
        tokens.push({ kind: "basic", where, user: decoded.slice(0, colon), password: decoded.slice(colon + 1) });
      }
    }
  }
  return tokens;
}

/** "2 h", "3 d", "45 s". */
function span(seconds) {
  const s = Math.abs(seconds);
  if (s < 90) return Math.round(s) + " s";
  if (s < 5400) return Math.round(s / 60) + " min";
  if (s < 172800) return Math.round(s / 3600) + " h";
  return Math.round(s / 86400) + " d";
}

function claimValue(name, value, t, now) {
  if (["exp", "iat", "nbf", "auth_time"].includes(name) && typeof value === "number") {
    const date = new Date(value * 1000);
    // Out-of-range timestamps (`exp: 1e20`) have no date: show the raw value.
    if (!Number.isFinite(date.getTime())) return value + "  (" + t.invalidTime + ")";
    const when = date.toISOString().replace("T", " ").replace(".000Z", " UTC");
    if (name !== "exp") return value + "  (" + when + ")";
    const left = value - now;
    const relative = left < 0
      ? t.expired + " " + span(left) + " " + t.ago
      : t.expires + " " + span(left) + " " + t.in;
    return value + "  (" + when + ", " + relative + ")";
  }
  return typeof value === "string" ? value : JSON.stringify(value);
}

function jwtNodes(token, t, now) {
  const rows = (object, describe) =>
    Object.keys(object).map((name) => [name, describe(name, object[name])]);
  const nodes = [
    { type: "row", children: [
      { type: "badge", label: t.jwt, tone: "accent" },
      { type: "text", text: token.where, tone: "muted" },
    ] },
  ];
  if (!token.signed || token.header.alg === "none") {
    nodes.push({ type: "badge", label: t.unsigned, tone: "warning" });
  }
  const expired = typeof token.claims.exp === "number" && token.claims.exp < now;
  nodes.push(
    { type: "text", text: t.header, tone: "strong" },
    { type: "keyValue", rows: rows(token.header, (_, v) => (typeof v === "string" ? v : JSON.stringify(v))) },
    { type: "text", text: t.claims, tone: expired ? "warning" : "strong" },
    { type: "keyValue", rows: rows(token.claims, (name, v) => claimValue(name, v, t, now)) },
  );
  return nodes;
}

function basicNodes(token, t) {
  return [
    { type: "row", children: [
      { type: "badge", label: t.basic, tone: "accent" },
      { type: "text", text: token.where, tone: "muted" },
    ] },
    { type: "keyValue", rows: [
      [t.user, token.user],
      [t.password, "•".repeat(Math.min(token.password.length, 12)) + "  (" + token.password.length + " " + t.chars + ")"],
    ] },
  ];
}

mitmora.onUiRender("tokens", (context) => {
  const t = text(context.locale);
  const flow = mitmora.flows.get(context.flowId);
  const tokens = flow ? findTokens(flow) : [];
  if (tokens.length === 0) return { type: "text", text: t.none, tone: "muted" };
  const now = Date.now() / 1000;
  const children = [];
  tokens.forEach((token, index) => {
    if (index > 0) children.push({ type: "divider" });
    children.push(...(token.kind === "jwt" ? jwtNodes(token, t, now) : basicNodes(token, t)));
  });
  if (tokens.some((token) => token.kind === "jwt")) {
    children.push({ type: "divider" }, { type: "button", label: t.copy, action: "copyClaims" });
  }
  return { type: "column", children };
});

mitmora.onAction("copyClaims", (context) => {
  const flow = mitmora.flows.get(context.flowIds[0]);
  const claims = (flow ? findTokens(flow) : [])
    .filter((token) => token.kind === "jwt")
    .map((token) => ({ header: token.header, claims: token.claims }));
  return { copy: JSON.stringify(claims.length === 1 ? claims[0] : claims, null, 2) };
});
