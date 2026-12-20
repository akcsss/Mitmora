// AI Triage Prompts: MCP prompts and resources built from the captured traffic.
//
// Everything sent to the assistant is trimmed and has credentials masked: authorization and
// cookie headers, token-like query parameters and long secrets in bodies.

const MAX_FLOWS = 1000;
const MAX_BODY = 1500;
const SECRET_HEADERS = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-csrf-token|x-xsrf-token)$/i;
const SECRET_PARAMS = /([?&](?:access_token|refresh_token|id_token|token|api_key|apikey|key|secret|password|passwd|signature|sig|code)=)[^&#\s]+/gi;
const SECRET_VALUES = /\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,})/g;

function maskValue(value) {
  const text = String(value);
  return text.length <= 8 ? "***" : text.slice(0, 4) + "***(" + text.length + " chars)";
}

function clean(text) {
  return String(text).replace(SECRET_PARAMS, (_, prefix) => prefix + "***").replace(SECRET_VALUES, (m) => maskValue(m));
}

function headersText(headers) {
  return (headers || []).map(([name, value]) => name + ": " + (SECRET_HEADERS.test(name) ? maskValue(value) : clean(value))).join("\n");
}

function bodyText(message) {
  if (!message) return "";
  if (typeof message.bodyText === "string" && message.bodyText) {
    const text = clean(message.bodyText);
    return text.length > MAX_BODY ? text.slice(0, MAX_BODY) + "\n… (" + message.bodyText.length + " chars in total)" : text;
  }
  return message.bodySize ? "(" + message.bodySize + " bytes, binary)" : "";
}

function isIdentifier(segment) {
  return /^\d+$/.test(segment) || /^[0-9a-f-]{16,}$/i.test(segment)
    || (/^[A-Za-z0-9_-]{16,}$/.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment));
}

function endpointKey(method, url) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)([^?#]*)/i.exec(String(url));
  if (!match) return String(method) + " " + url;
  const path = match[2].split("/").filter(Boolean).map((s) => (isIdentifier(s) ? "{id}" : s)).join("/");
  return String(method).toUpperCase() + " " + match[1].toLowerCase() + "/" + path;
}

function failed(summary) {
  return Boolean(summary.error) || Number(summary.statusCode) >= 400;
}

function recent() {
  return mitmora.flows.list(null, MAX_FLOWS).filter((flow) => flow.type === "http" && flow.url);
}

/** A request/response exchange as text for the assistant. */
function exchange(id, title) {
  const flow = mitmora.flows.get(id, { body: "all" });
  if (!flow || !flow.request) return "";
  const lines = ["### " + title, "", "```http", flow.request.method + " " + clean(flow.request.url)];
  const requestHeaders = headersText(flow.request.headers);
  if (requestHeaders) lines.push(requestHeaders);
  const requestBody = bodyText(flow.request);
  if (requestBody) lines.push("", requestBody);
  lines.push("```", "");
  if (flow.response) {
    lines.push("```http", "HTTP " + flow.response.statusCode + " " + (flow.response.reason || ""), headersText(flow.response.headers));
    const responseBody = bodyText(flow.response);
    if (responseBody) lines.push("", responseBody);
    lines.push("```");
  } else {
    lines.push("No response" + (flow.error ? ": " + flow.error : "") + ".");
  }
  if (Number.isFinite(flow.durationMs)) lines.push("", "Duration: " + Math.round(flow.durationMs) + " ms");
  return lines.join("\n");
}

function percentile(sorted, p) {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
}

function endpointStats(flows) {
  const groups = new Map();
  for (const flow of flows) {
    const key = endpointKey(flow.method || "GET", flow.url);
    if (!groups.has(key)) groups.set(key, { key, count: 0, errors: 0, durations: [] });
    const group = groups.get(key);
    group.count += 1;
    if (failed(flow)) group.errors += 1;
    if (Number.isFinite(flow.durationMs)) group.durations.push(flow.durationMs);
  }
  return [...groups.values()].map((g) => {
    const sorted = g.durations.sort((a, b) => a - b);
    return { key: g.key, count: g.count, errors: g.errors, p50: percentile(sorted, 50), p95: percentile(sorted, 95), max: sorted[sorted.length - 1] ?? null };
  });
}

function prompt(description, text) {
  return { description, messages: [{ role: "user", text }] };
}

const NO_TRAFFIC = "Mitmora has not captured any HTTP traffic yet. Ask me to start the proxy or capture the app first.";

// ---------------------------------------------------------------------------------------------
// Prompts

mitmora.onMcpPrompt("triageErrors", () => {
  const failures = recent().filter(failed).slice(-8).reverse();
  if (!failures.length) return prompt("No failing requests", "Mitmora shows no failing requests (4xx, 5xx or connection errors) in the captured traffic. Tell me so, and suggest what to capture next.");
  const sections = failures.map((f, i) => exchange(f.id, (i + 1) + ". " + (f.statusCode || "error") + " " + f.method + " " + clean(f.url) + " (flow " + f.id + ")"));
  return prompt("Triage " + failures.length + " failing requests", [
    "You are debugging an application with the Mitmora HTTP proxy. Below are the most recent failing requests, newest first. Credentials are masked.",
    "",
    "1. Group the failures by likely cause.",
    "2. For each group, explain the root cause using concrete evidence from the headers and bodies (status, error messages, missing or wrong parameters, auth problems, upstream failures).",
    "3. Suggest the fix, and say whether it belongs to the client or the server.",
    "4. If you need more detail, use the Mitmora MCP tools (for example get_flow with the flow id) instead of guessing.",
    "",
    sections.join("\n\n"),
  ].join("\n"));
});

mitmora.onMcpPrompt("compareFailure", () => {
  const flows = recent();
  const failure = flows.slice().reverse().find(failed);
  if (!failure) return prompt("No failing request", "Mitmora shows no failing request to compare. Tell me so.");
  const key = endpointKey(failure.method || "GET", failure.url);
  const success = flows.slice().reverse().find((f) => !failed(f) && f.statusCode && endpointKey(f.method || "GET", f.url) === key);
  if (!success) {
    return prompt("Explain one failing request", [
      "Mitmora has no successful call to " + key + " to compare with. Explain why this request most likely failed, using the evidence below, and say what a working request would need.",
      "",
      exchange(failure.id, "Failing request (flow " + failure.id + ")"),
    ].join("\n"));
  }
  return prompt("Compare failure with success on " + key, [
    "Two calls to the same endpoint (" + key + ") captured by Mitmora: one failed, one succeeded. Credentials are masked.",
    "",
    "List every meaningful difference (URL and query, headers, body, timing, response) and explain which difference most likely causes the failure. Ignore differences that cannot matter, such as request IDs or timestamps, unless they do.",
    "",
    exchange(success.id, "Successful request (flow " + success.id + ")"),
    "",
    exchange(failure.id, "Failing request (flow " + failure.id + ")"),
  ].join("\n"));
});

mitmora.onMcpPrompt("securityReview", () => {
  const flows = recent();
  if (!flows.length) return prompt("No traffic", NO_TRAFFIC);
  const counts = new Map();
  for (const flow of flows) {
    const host = (/^[a-z]+:\/\/([^/:?#]+)/i.exec(flow.url) || [])[1] || "";
    counts.set(host, (counts.get(host) || 0) + 1);
  }
  const host = [...counts].sort((a, b) => b[1] - a[1])[0][0];
  const seen = new Set();
  const samples = [];
  for (const flow of flows.slice().reverse()) {
    if (!flow.url.includes("://" + host)) continue;
    const key = endpointKey(flow.method || "GET", flow.url);
    if (seen.has(key)) continue;
    seen.add(key);
    samples.push(exchange(flow.id, key + " (flow " + flow.id + ")"));
    if (samples.length >= 12) break;
  }
  return prompt("Security review of " + host, [
    "Review the API of " + host + " as captured by Mitmora, one sample per endpoint. Credentials are masked, but note where they are sent.",
    "",
    "Check against the OWASP API Security Top 10: broken object or function level authorization (guessable IDs), weak authentication or session handling, missing Secure/HttpOnly/SameSite on cookies, permissive CORS, sensitive data in URLs or responses (excessive data exposure), missing rate limiting hints, verbose errors, and missing security headers.",
    "Report each finding with severity, the evidence and a concrete fix. Do not report issues you cannot support with the samples.",
    "",
    samples.join("\n\n"),
  ].join("\n"));
});

mitmora.onMcpPrompt("slowEndpoints", () => {
  const stats = endpointStats(recent()).filter((s) => s.p95 !== null).sort((a, b) => b.p95 - a.p95).slice(0, 10);
  if (!stats.length) return prompt("No timed traffic", NO_TRAFFIC);
  const table = ["| Endpoint | Calls | Errors | P50 ms | P95 ms | Max ms |", "| --- | ---: | ---: | ---: | ---: | ---: |"]
    .concat(stats.map((s) => "| " + s.key + " | " + s.count + " | " + s.errors + " | " + Math.round(s.p50) + " | " + Math.round(s.p95) + " | " + Math.round(s.max) + " |"));
  const slowest = recent().filter((f) => endpointKey(f.method || "GET", f.url) === stats[0].key && Number.isFinite(f.durationMs))
    .sort((a, b) => b.durationMs - a.durationMs)[0];
  return prompt("Analyze slow endpoints", [
    "These are the slowest endpoints in the traffic captured by Mitmora, by P95 latency:",
    "",
    table.join("\n"),
    "",
    "Explain what likely makes each slow (payload size, chatty or repeated calls, server time, caching headers), which ones matter most for users, and what to try first. The slowest single call is below for reference.",
    "",
    slowest ? exchange(slowest.id, "Slowest call to " + stats[0].key + " (flow " + slowest.id + ")") : "",
  ].join("\n"));
});

function summaryMarkdown(flows) {
  const hosts = new Map();
  const statuses = new Map();
  for (const flow of flows) {
    const host = (/^[a-z]+:\/\/([^/:?#]+)/i.exec(flow.url) || [])[1] || "?";
    hosts.set(host, (hosts.get(host) || 0) + 1);
    const status = flow.error && !flow.statusCode ? "error" : String(flow.statusCode || "pending").charAt(0) + "xx";
    statuses.set(status, (statuses.get(status) || 0) + 1);
  }
  const stats = endpointStats(flows).sort((a, b) => b.count - a.count).slice(0, 20);
  return [
    "# Captured traffic",
    "",
    flows.length + " HTTP requests to " + hosts.size + " hosts.",
    "",
    "## Hosts",
    ...[...hosts].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([h, n]) => "- " + h + ": " + n),
    "",
    "## Status codes",
    ...[...statuses].sort().map(([s, n]) => "- " + s + ": " + n),
    "",
    "## Busiest endpoints",
    ...stats.map((s) => "- " + s.key + ": " + s.count + " calls, " + s.errors + " errors" + (s.p95 !== null ? ", P95 " + Math.round(s.p95) + " ms" : "")),
  ].join("\n");
}

mitmora.onMcpPrompt("summarizeSession", () => {
  const flows = recent();
  if (!flows.length) return prompt("No traffic", NO_TRAFFIC);
  return prompt("Summarize the capture", [
    "Summarize what this traffic captured by Mitmora shows: which services the app talks to, what the main user flows appear to be, and anything unusual (failures, slow calls, unexpected hosts such as trackers). Keep it short and concrete.",
    "",
    summaryMarkdown(flows),
  ].join("\n"));
});

// ---------------------------------------------------------------------------------------------
// Resources

mitmora.onMcpResource("summary", () => ({ text: summaryMarkdown(recent()), mimeType: "text/markdown" }));

mitmora.onMcpResource("errors", () => {
  const failures = recent().filter(failed).slice(-50).reverse().map((f) => ({
    flowId: f.id, method: f.method, url: clean(f.url), status: f.statusCode ?? null,
    error: f.error ?? null, durationMs: f.durationMs ?? null, timestamp: f.timestamp,
  }));
  return { text: JSON.stringify({ count: failures.length, failures }, null, 2), mimeType: "application/json" };
});
