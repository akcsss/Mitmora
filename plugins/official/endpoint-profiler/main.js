// Endpoint Profiler: per-endpoint latency, error and size statistics, and N+1 bursts.

const STRINGS = {
  en: {
    filter: "Traffic filter (empty for all)", sort: "Sort by", analyze: "Analyze",
    sortTotal: "Total time", sortCount: "Calls", sortP95: "P95 latency", sortErrors: "Error rate",
    empty: "No HTTP traffic to analyze yet.",
    summary: (requests, endpoints, errors, p95) =>
      requests + " requests · " + endpoints + " endpoints · " + errors + " errors · P95 " + p95,
    endpoint: "Endpoint", calls: "Calls", errors: "Errors", size: "Size", show: "Show",
    slowest: "Slowest endpoints (P95)",
    bursts: "Repeated requests (possible N+1)", url: "URL", repeats: "Repeats", within: "Within",
    noBursts: "No request was repeated 3 or more times within a second.",
    capped: (n) => "Showing the top " + n + " endpoints.",
  },
  zh: {
    filter: "流量筛选（留空为全部）", sort: "排序", analyze: "分析",
    sortTotal: "总耗时", sortCount: "调用次数", sortP95: "P95 耗时", sortErrors: "错误率",
    empty: "还没有可分析的 HTTP 流量。",
    summary: (requests, endpoints, errors, p95) =>
      requests + " 个请求 · " + endpoints + " 个接口 · " + errors + " 个错误 · P95 " + p95,
    endpoint: "接口", calls: "调用", errors: "错误", size: "大小", show: "查看",
    slowest: "最慢的接口（P95）",
    bursts: "重复请求（可能是 N+1）", url: "URL", repeats: "次数", within: "时间跨度",
    noBursts: "没有在 1 秒内重复 3 次以上的请求。",
    capped: (n) => "只显示前 " + n + " 个接口。",
  },
};

const MAX_FLOWS = 1000;
const MAX_ROWS = 100;
const BURST_WINDOW_S = 1;
const BURST_MIN = 3;

const options = { filter: "", sort: "total" };

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function isIdentifier(segment) {
  return /^\d+$/.test(segment)
    || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)
    || /^[0-9a-f]{16,}$/i.test(segment)
    || (/^[A-Za-z0-9_-]{16,}$/.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment));
}

/** `{ host, template }` of a URL, with identifier segments replaced by `{id}`. */
function endpointOf(url) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)([^?#]*)/i.exec(String(url));
  if (!match) return null;
  const segments = match[2].split("/").filter(Boolean).map((s) => (isIdentifier(s) ? "{id}" : s));
  return { host: match[1].replace(/^.*@/, "").toLowerCase(), template: "/" + segments.join("/") };
}

function percentile(sorted, p) {
  if (!sorted.length) return null;
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index];
}

function ms(value) {
  if (value === null || value === undefined) return "—";
  return value >= 1000 ? (value / 1000).toFixed(2) + " s" : Math.round(value) + " ms";
}

function bytes(value) {
  if (value < 1024) return value + " B";
  if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " KB";
  return (value / 1024 / 1024).toFixed(1) + " MB";
}

function escapeRegex(text) {
  return text.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
}

/** A traffic filter for a method and a pattern of the whole URL. */
function requestFilter(method, urlPattern) {
  // Filters drop a backslash inside quotes, unless there are two.
  const quoted = (pattern) => '"^' + pattern.replace(/["\\]/g, "\\$&") + '$"';
  return "~m " + quoted(escapeRegex(method)) + " & ~u " + quoted(urlPattern);
}

/** A traffic filter matching the requests of one endpoint. */
function endpointFilter(method, host, template) {
  const path = template.split("/").map((part) => (part === "{id}" ? "[^/?]+" : escapeRegex(part))).join("/");
  return requestFilter(method, "https?://" + escapeRegex(host) + path + "/?(\\?.*)?");
}

function analyze(summaries) {
  const groups = new Map();
  const byUrl = new Map();
  let requests = 0, errors = 0;
  const durations = [];
  for (const flow of summaries) {
    if (flow.type !== "http" || !flow.url) continue;
    const endpoint = endpointOf(flow.url);
    if (!endpoint) continue;
    requests += 1;
    const method = String(flow.method || "GET").toUpperCase();
    const key = method + " " + endpoint.host + endpoint.template;
    if (!groups.has(key)) groups.set(key, { method, host: endpoint.host, template: endpoint.template, count: 0, errors: 0, durations: [], size: 0 });
    const group = groups.get(key);
    group.count += 1;
    const failed = Boolean(flow.error) || (Number(flow.statusCode) >= 400);
    if (failed) { group.errors += 1; errors += 1; }
    if (Number.isFinite(flow.durationMs)) { group.durations.push(flow.durationMs); durations.push(flow.durationMs); }
    group.size += Number(flow.size) || 0;
    const exact = method + " " + flow.url;
    if (!byUrl.has(exact)) byUrl.set(exact, []);
    byUrl.get(exact).push(Number(flow.timestamp) || 0);
  }
  const endpoints = [...groups.values()].map((g) => {
    const sorted = g.durations.slice().sort((a, b) => a - b);
    return Object.assign(g, {
      p50: percentile(sorted, 50), p95: percentile(sorted, 95), p99: percentile(sorted, 99),
      max: sorted.length ? sorted[sorted.length - 1] : null,
      total: sorted.reduce((a, b) => a + b, 0),
      errorRate: g.count ? g.errors / g.count : 0,
    });
  });
  const bursts = [];
  for (const [key, times] of byUrl) {
    times.sort((a, b) => a - b);
    let best = { count: 0, span: 0 };
    for (let i = 0, j = 0; j < times.length; j++) {
      while (times[j] - times[i] > BURST_WINDOW_S) i++;
      if (j - i + 1 > best.count) best = { count: j - i + 1, span: times[j] - times[i] };
    }
    if (best.count >= BURST_MIN) {
      const space = key.indexOf(" ");
      bursts.push({ method: key.slice(0, space), url: key.slice(space + 1), count: best.count, spanMs: Math.round(best.span * 1000) });
    }
  }
  bursts.sort((a, b) => b.count - a.count);
  const sorted = durations.sort((a, b) => a - b);
  return { requests, errors, endpoints, bursts, p95: percentile(sorted, 95) };
}

function sortEndpoints(endpoints, sort) {
  const by = {
    total: (e) => e.total,
    count: (e) => e.count,
    p95: (e) => e.p95 || 0,
    errors: (e) => e.errorRate * 1e6 + e.errors,
  }[sort] || ((e) => e.total);
  return endpoints.slice().sort((a, b) => by(b) - by(a));
}

function load(filter) {
  return mitmora.flows.list(filter ? filter : null, MAX_FLOWS);
}

mitmora.onAction("open", () => ({ navigate: { type: "tool", id: "profiler" } }));

mitmora.onAction("analyze", (context) => {
  const values = context.values || {};
  options.filter = String(values.filter || "").trim();
  options.sort = ["total", "count", "p95", "errors"].includes(values.sort) ? values.sort : "total";
});

mitmora.onAction("showEndpoint", (context) => {
  const query = String((context.values || {}).row || "");
  return query ? { navigate: { type: "filter", query } } : undefined;
});

mitmora.onUiRender("profiler", (context) => {
  const t = strings(context.locale);
  const form = {
    type: "form", id: "profile", action: "analyze", label: t.analyze,
    fields: [
      { id: "filter", type: "text", label: t.filter, value: options.filter },
      {
        id: "sort", type: "select", label: t.sort, value: options.sort,
        options: [
          { value: "total", label: t.sortTotal }, { value: "count", label: t.sortCount },
          { value: "p95", label: t.sortP95 }, { value: "errors", label: t.sortErrors },
        ],
      },
    ],
  };
  const result = analyze(load(options.filter));
  if (!result.requests) return { type: "column", children: [form, { type: "text", tone: "muted", text: t.empty }] };
  const endpoints = sortEndpoints(result.endpoints, options.sort);
  const children = [form, { type: "text", text: t.summary(result.requests, endpoints.length, result.errors, ms(result.p95)) }];
  const slowest = result.endpoints.filter((e) => e.p95 !== null).sort((a, b) => b.p95 - a.p95).slice(0, 8);
  if (slowest.length) {
    const top = slowest[0].p95 || 1;
    children.push({ type: "collapsible", title: t.slowest, open: true, children: slowest.map((e) => ({
      type: "bar", label: e.method + " " + e.host + e.template, value: Math.max(1, Math.round((e.p95 / top) * 100)),
      detail: ms(e.p95), tone: e.errorRate > 0.2 ? "error" : "accent",
    })) });
  }
  children.push({
    type: "actionTable",
    columns: [t.endpoint, t.calls, t.errors, "P50", "P95", "P99", "Max", t.size, ""],
    weights: [4, 0.7, 0.9, 0.8, 0.8, 0.8, 0.8, 0.9, 0.8],
    rows: endpoints.slice(0, MAX_ROWS).map((e) => ({
      value: endpointFilter(e.method, e.host, e.template),
      cells: [
        e.method + " " + e.host + e.template, String(e.count),
        e.errors ? e.errors + " (" + Math.round(e.errorRate * 100) + "%)" : "0",
        ms(e.p50), ms(e.p95), ms(e.p99), ms(e.max), bytes(e.size),
      ],
    })),
    action: "showEndpoint", label: t.show,
  });
  if (endpoints.length > MAX_ROWS) children.push({ type: "text", tone: "muted", text: t.capped(MAX_ROWS) });
  const burstRows = result.bursts.slice(0, 30).map((b) => ({
    value: requestFilter(b.method, escapeRegex(b.url)),
    cells: [b.method + " " + b.url, String(b.count), b.spanMs + " ms"],
  }));
  children.push({ type: "collapsible", title: t.bursts + " · " + result.bursts.length, open: result.bursts.length > 0, children: [
    burstRows.length
      ? { type: "actionTable", columns: [t.url, t.repeats, t.within, ""], weights: [5, 0.8, 0.8, 0.8], rows: burstRows, action: "showEndpoint", label: t.show }
      : { type: "text", tone: "muted", text: t.noBursts },
  ] });
  return { type: "column", children };
});

mitmora.onMcpTool("endpointStats", (args) => {
  const limit = Math.max(1, Math.min(MAX_FLOWS, Number(args.limit) || MAX_FLOWS));
  const filter = typeof args.filter === "string" && args.filter.trim() ? args.filter.trim() : null;
  const result = analyze(mitmora.flows.list(filter, limit));
  return {
    requests: result.requests,
    errors: result.errors,
    p95Ms: result.p95,
    endpoints: sortEndpoints(result.endpoints, "total").slice(0, 200).map((e) => ({
      method: e.method, host: e.host, path: e.template, count: e.count, errors: e.errors,
      p50Ms: e.p50, p95Ms: e.p95, p99Ms: e.p99, maxMs: e.max, totalMs: Math.round(e.total), responseBytes: e.size,
    })),
    repeatedRequests: result.bursts.slice(0, 50),
  };
});
