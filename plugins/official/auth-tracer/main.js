// Auth Flow Tracer: OAuth 2.0 / OIDC, SAML, session cookies and auth challenges on one
// timeline. Tokens and codes are shown masked.

const STRINGS = {
  en: {
    filter: "Traffic filter (empty for all)", trace: "Trace",
    empty: "No sign-in traffic found. Sign in through the proxy, then open this page again.",
    time: "Time", host: "Host", step: "Step", details: "Details", open: "Open",
    warnings: (n) => "Warnings · " + n, summary: (n) => n + " auth steps",
    authorize: "Authorize", callback: "Callback", token: "Token", refresh: "Refresh token",
    tokenError: "Token error", samlRequest: "SAML request", samlResponse: "SAML response",
    cookieSet: "Session cookie set", cookieCleared: "Session cookie cleared", challenge: "Challenge",
    bearer: "New bearer token", logout: "Logout",
    implicit: "Implicit flow returns tokens in the URL; use the authorization code flow with PKCE.",
    noPkce: "Authorization code request without PKCE (code_challenge).",
    noState: "Authorize request without state; the callback cannot be checked against CSRF.",
    stateMismatch: "Callback state does not match any authorize request.",
    weakPkce: "PKCE uses the plain method; prefer S256.",
    cookieFlags: (name) => "Session cookie " + name + " is missing Secure or HttpOnly.",
    tokenInUrl: "Access token appears in a URL.",
    expired: "Token was already expired when used.",
  },
  zh: {
    filter: "流量筛选（留空为全部）", trace: "追踪",
    empty: "没有找到登录相关的流量。请通过代理完成一次登录，再打开此页。",
    time: "时间", host: "域名", step: "步骤", details: "详情", open: "打开",
    warnings: (n) => "风险提示 · " + n, summary: (n) => "共 " + n + " 个鉴权步骤",
    authorize: "发起授权", callback: "授权回调", token: "换取令牌", refresh: "刷新令牌",
    tokenError: "令牌错误", samlRequest: "SAML 请求", samlResponse: "SAML 响应",
    cookieSet: "设置会话 Cookie", cookieCleared: "清除会话 Cookie", challenge: "鉴权质询",
    bearer: "启用新的 Bearer 令牌", logout: "退出登录",
    implicit: "隐式授权把令牌放在 URL 中，建议改用带 PKCE 的授权码模式。",
    noPkce: "授权码请求没有使用 PKCE（code_challenge）。",
    noState: "授权请求缺少 state，回调无法防御 CSRF。",
    stateMismatch: "回调的 state 与任何授权请求都不匹配。",
    weakPkce: "PKCE 使用 plain 方式，建议改用 S256。",
    cookieFlags: (name) => "会话 Cookie " + name + " 缺少 Secure 或 HttpOnly。",
    tokenInUrl: "URL 中出现了访问令牌。",
    expired: "使用时令牌已过期。",
  },
};

const MAX_FLOWS = 1000;
const MAX_CANDIDATES = 300;
const AUTH_PATH = /(oauth|oauth2|authori[sz]e|\/token|login|logout|signin|sign-in|signout|callback|saml|sso|openid|connect\/|userinfo|session)/i;
const SESSION_COOKIE = /sess|sid|token|auth|jwt|login|remember/i;

const options = { filter: "" };

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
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

function decode(text) {
  try {
    return decodeURIComponent(String(text).replace(/\+/g, " "));
  } catch (_) {
    return String(text);
  }
}

function params(text) {
  const out = {};
  for (const part of String(text || "").split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    out[decode(eq < 0 ? part : part.slice(0, eq))] = eq < 0 ? "" : decode(part.slice(eq + 1));
  }
  return out;
}

function queryOf(url) {
  const match = /\?([^#]*)/.exec(String(url));
  return params(match ? match[1] : "");
}

function fragmentOf(url) {
  const match = /#(.*)$/.exec(String(url));
  return params(match ? match[1] : "");
}

function hostOf(url) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(String(url));
  return match ? match[1].replace(/^.*@/, "") : "";
}

function bodyParams(message) {
  if (!message || typeof message.bodyText !== "string") return {};
  const type = String(header(message.headers, "content-type") || "");
  if (/json/i.test(type)) {
    try {
      const value = JSON.parse(message.bodyText);
      return value && typeof value === "object" ? value : {};
    } catch (_) {
      return {};
    }
  }
  return params(message.bodyText);
}

function mask(value) {
  const text = String(value || "");
  if (!text) return "";
  return text.length <= 10 ? text.slice(0, 2) + "…" : text.slice(0, 6) + "…" + text.slice(-4);
}

function jwtClaims(token) {
  const parts = String(token || "").split(".");
  if (parts.length < 2) return null;
  try {
    let payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    while (payload.length % 4) payload += "=";
    const claims = JSON.parse(mitmora.encoding.base64Decode(payload));
    return claims && typeof claims === "object" ? claims : null;
  } catch (_) {
    return null;
  }
}

function claimSummary(claims) {
  if (!claims) return "";
  const parts = [];
  if (claims.sub) parts.push("sub=" + claims.sub);
  if (claims.iss) parts.push("iss=" + claims.iss);
  if (claims.exp) {
    const date = new Date(claims.exp * 1000);
    // Out-of-range timestamps (`exp: 1e20`) have no date: show the raw value.
    parts.push("exp=" + (Number.isFinite(date.getTime()) ? date.toISOString().replace(".000Z", "Z") : claims.exp));
  }
  return parts.join(" ");
}

/** Decodes a SAML message (POST: base64; redirect: base64 of raw deflate). */
function samlXml(value) {
  let base64 = String(value).replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4) base64 += "=";
  try {
    const text = mitmora.encoding.base64Decode(base64);
    if (text.includes("<")) return text;
  } catch (_) {
    // Not UTF-8: the redirect binding deflates the XML first.
  }
  try {
    return mitmora.encoding.deflateDecompressText(base64);
  } catch (_) {
    return "";
  }
}

function xmlValue(xml, tag) {
  const match = new RegExp("<(?:\\w+:)?" + tag + "\\b[^>]*>([^<]*)<").exec(xml);
  return match ? match[1].trim() : "";
}

function xmlAttr(xml, tag, attr) {
  const match = new RegExp("<(?:\\w+:)?" + tag + "\\b[^>]*\\b" + attr + "=\"([^\"]*)\"").exec(xml);
  return match ? match[1] : "";
}

function isCandidate(summary) {
  return AUTH_PATH.test(String(summary.url || "")) || summary.statusCode === 401 || summary.statusCode === 403
    || (summary.statusCode >= 300 && summary.statusCode < 400);
}

/** Auth steps and warnings of the flows matching the filter, oldest first. */
function trace(filter, t) {
  const summaries = mitmora.flows.list(filter || null, MAX_FLOWS).filter((f) => f.type === "http");
  const steps = [];
  const warnings = [];
  const states = new Set();
  const tokens = new Set();
  const step = (flow, kind, details, warning) => {
    steps.push({ id: flow.id, time: Number(flow.timestamp) || 0, host: hostOf(flow.url), kind, details });
    if (warning) warnings.push({ id: flow.id, text: warning });
  };
  let candidates = 0;
  for (const summary of summaries) {
    const candidate = isCandidate(summary) && candidates < MAX_CANDIDATES;
    if (candidate) candidates += 1;
    const flow = mitmora.flows.get(summary.id, { body: candidate ? "all" : "none" });
    if (!flow || !flow.request) continue;
    flow.timestamp = summary.timestamp;
    const request = flow.request;
    const response = flow.response;
    const query = queryOf(request.url);

    // A bearer token seen for the first time.
    const authorization = header(request.headers, "authorization") || "";
    const bearer = /^Bearer\s+(\S+)/i.exec(authorization);
    if (bearer && !tokens.has(bearer[1])) {
      tokens.add(bearer[1]);
      const claims = jwtClaims(bearer[1]);
      const expired = claims && claims.exp && claims.exp < (Number(summary.timestamp) || 0);
      step(flow, "bearer", mask(bearer[1]) + (claims ? " · " + claimSummary(claims) : ""), expired ? t.expired : null);
    }
    if (!candidate) continue;

    if (query.response_type) {
      const details = ["response_type=" + query.response_type];
      if (query.client_id) details.push("client_id=" + query.client_id);
      if (query.scope) details.push("scope=" + query.scope);
      if (query.redirect_uri) details.push("redirect_uri=" + query.redirect_uri);
      if (query.code_challenge) details.push("PKCE " + (query.code_challenge_method || "plain"));
      if (query.state) states.add(query.state);
      let warning = null;
      if (/token/.test(query.response_type)) warning = t.implicit;
      else if (/code/.test(query.response_type) && !query.code_challenge) warning = t.noPkce;
      else if (query.code_challenge && (query.code_challenge_method || "plain") === "plain") warning = t.weakPkce;
      if (!warning && !query.state) warning = t.noState;
      step(flow, "authorize", details.join(" · "), warning);
    }
    const location = response ? header(response.headers, "location") || "" : "";
    for (const [target, values] of [[request.url, query], [location, Object.assign(queryOf(location), fragmentOf(location))]]) {
      if (!target || (!values.code && !values.access_token && !values.error)) continue;
      if (values.response_type) continue;
      const details = [];
      if (values.code) details.push("code=" + mask(values.code));
      if (values.state) details.push("state=" + values.state);
      if (values.error) details.push("error=" + values.error + (values.error_description ? " (" + values.error_description + ")" : ""));
      let warning = null;
      if (values.access_token) { details.push("access_token=" + mask(values.access_token)); warning = t.tokenInUrl; }
      else if (values.state && states.size && !states.has(values.state)) warning = t.stateMismatch;
      step(flow, "callback", details.join(" · "), warning);
      break;
    }
    const form = String(request.method).toUpperCase() === "POST" ? bodyParams(request) : {};
    if (form.grant_type) {
      const details = ["grant_type=" + form.grant_type];
      if (form.client_id) details.push("client_id=" + form.client_id);
      if (form.code_verifier) details.push("code_verifier ✓");
      const result = response ? bodyParams(response) : {};
      if (result.access_token) {
        details.push("access_token=" + mask(result.access_token));
        if (result.expires_in) details.push("expires_in=" + result.expires_in + "s");
        if (result.refresh_token) details.push("refresh_token ✓");
        if (result.id_token) details.push("id_token: " + claimSummary(jwtClaims(result.id_token)));
        if (result.scope) details.push("scope=" + result.scope);
      }
      const failed = result.error || (response && response.statusCode >= 400);
      if (failed) details.push("error=" + (result.error || response.statusCode) + (result.error_description ? " (" + result.error_description + ")" : ""));
      step(flow, failed ? "tokenError" : form.grant_type === "refresh_token" ? "refresh" : "token", details.join(" · "));
    }
    const samlRequest = query.SAMLRequest || form.SAMLRequest;
    if (samlRequest) {
      const xml = samlXml(samlRequest);
      const details = [xmlValue(xml, "Issuer") && "Issuer=" + xmlValue(xml, "Issuer"), xmlAttr(xml, "AuthnRequest", "ID") && "ID=" + xmlAttr(xml, "AuthnRequest", "ID"),
        xmlAttr(xml, "AuthnRequest", "AssertionConsumerServiceURL") && "ACS=" + xmlAttr(xml, "AuthnRequest", "AssertionConsumerServiceURL")].filter(Boolean);
      step(flow, "samlRequest", details.join(" · "));
    }
    const samlResponse = form.SAMLResponse || query.SAMLResponse;
    if (samlResponse) {
      const xml = samlXml(samlResponse);
      const status = xmlAttr(xml, "StatusCode", "Value").split(":").pop();
      const details = [status && "Status=" + status, xmlValue(xml, "Issuer") && "Issuer=" + xmlValue(xml, "Issuer"),
        xmlValue(xml, "NameID") && "NameID=" + xmlValue(xml, "NameID"), xmlValue(xml, "Audience") && "Audience=" + xmlValue(xml, "Audience"),
        xmlAttr(xml, "Conditions", "NotOnOrAfter") && "NotOnOrAfter=" + xmlAttr(xml, "Conditions", "NotOnOrAfter")].filter(Boolean);
      step(flow, "samlResponse", details.join(" · "));
    }
    if (/logout|signout|sign-out/i.test(request.url)) step(flow, "logout", String(request.method) + " " + request.url.split("?")[0]);
    if (response) {
      if (response.statusCode === 401 || response.statusCode === 403) {
        const challenge = header(response.headers, "www-authenticate");
        step(flow, "challenge", response.statusCode + (challenge ? " · " + challenge : ""));
      }
      for (const cookie of allHeaders(response.headers, "set-cookie")) {
        const parts = cookie.split(";").map((p) => p.trim());
        const [name, value] = [parts[0].split("=")[0], parts[0].slice(parts[0].indexOf("=") + 1)];
        if (!SESSION_COOKIE.test(name)) continue;
        const attrs = parts.slice(1).map((p) => p.split("=")[0].toLowerCase());
        const maxAge = (parts.find((p) => /^max-age=/i.test(p)) || "").split("=")[1];
        const expires = Date.parse((parts.find((p) => /^expires=/i.test(p)) || "").slice(8));
        const cleared = value === "" || maxAge === "0" || (Number.isFinite(expires) && expires < (Number(summary.timestamp) || 0) * 1000);
        const flags = ["Secure", "HttpOnly", "SameSite"].filter((f) => attrs.includes(f.toLowerCase()));
        const details = name + (cleared ? "" : " · " + (flags.length ? flags.join(", ") : "—") + (maxAge ? " · Max-Age=" + maxAge : ""));
        const weak = !cleared && (!attrs.includes("secure") || !attrs.includes("httponly")) && /^https:/i.test(request.url);
        step(flow, cleared ? "cookieCleared" : "cookieSet", details, weak ? t.cookieFlags(name) : null);
      }
    }
  }
  steps.sort((a, b) => a.time - b.time);
  return { steps, warnings };
}

/** Local time of day, as in the flow list. */
function clock(seconds) {
  if (!seconds) return "—";
  const date = new Date(seconds * 1000);
  const parts = [date.getHours(), date.getMinutes(), date.getSeconds()];
  return parts.map((part) => String(part).padStart(2, "0")).join(":")
    + "." + String(date.getMilliseconds()).padStart(3, "0");
}

mitmora.onAction("open", () => ({ navigate: { type: "tool", id: "auth" } }));

mitmora.onAction("trace", (context) => {
  options.filter = String((context.values || {}).filter || "").trim();
});

mitmora.onAction("openFlow", (context) => {
  const id = String((context.values || {}).row || "").split("#")[0];
  return id ? { navigate: { type: "flow", id } } : undefined;
});

mitmora.onUiRender("auth", (context) => {
  const t = strings(context.locale);
  const form = {
    type: "form", id: "trace", action: "trace", label: t.trace,
    fields: [{ id: "filter", type: "text", label: t.filter, value: options.filter }],
  };
  const { steps, warnings } = trace(options.filter, t);
  if (!steps.length) return { type: "column", children: [form, { type: "text", tone: "muted", text: t.empty }] };
  const children = [form, { type: "text", text: t.summary(steps.length) }];
  if (warnings.length) {
    children.push({ type: "collapsible", title: t.warnings(warnings.length), open: true, children: [{
      type: "actionTable", columns: [t.details, ""], weights: [6, 1],
      rows: warnings.slice(0, 50).map((w, i) => ({ value: w.id + "#w" + i, cells: [w.text] })),
      action: "openFlow", label: t.open,
    }] });
  }
  children.push({
    type: "actionTable",
    columns: [t.time, t.host, t.step, t.details, ""],
    weights: [1.1, 1.6, 1.3, 5, 0.7],
    rows: steps.slice(0, 500).map((s, i) => ({ value: s.id + "#" + i, cells: [clock(s.time), s.host, t[s.kind], s.details] })),
    action: "openFlow", label: t.open,
  });
  return { type: "column", children };
});
