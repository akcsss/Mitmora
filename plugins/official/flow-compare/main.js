const STRINGS = {
  en: {
    empty: "Select HTTP flows in Traffic, then choose Compare flows.",
    time: "Time (ms)", delta: "Δ time (ms)", size: "Response (B)", status: "Status",
    open: "Open", url: "URL", query: "Traffic filter", apply: "Apply filter",
    showDelta: "Show time difference from first flow", save: "Save", saved: "Settings saved",
    capped: (n) => "Showing the first " + n + " selected flows.",
  },
  zh: {
    empty: "在抓包流量中选择 HTTP 请求，然后选择「流量对比」。",
    time: "耗时 (ms)", delta: "耗时差 (ms)", size: "响应大小 (B)", status: "状态",
    open: "打开", url: "URL", query: "流量筛选", apply: "应用筛选",
    showDelta: "显示与首条流量的耗时差", save: "保存", saved: "已保存设置",
    capped: (n) => "显示所选流量中的前 " + n + " 条。",
  },
};

const MAX_COMPARED = 24;

function strings(context) {
  return context.locale.toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

function showDelta() {
  return mitmora.storage.get("showTimeDifference") !== false;
}

mitmora.onAction("compare", () => ({ navigate: { type: "tool", id: "compare" } }));

mitmora.onAction("openFlow", ({ flowIds, values }) => {
  if (flowIds.includes(values.row)) return { navigate: { type: "flow", id: values.row } };
});

mitmora.onAction("filterTraffic", ({ values }) => ({
  navigate: { type: "filter", query: values.query.trim() },
}));

mitmora.onAction("savePreferences", (context) => {
  mitmora.storage.set("showTimeDifference", context.values.showDelta === true);
  return { notify: strings(context).saved };
});

mitmora.onUiRender("preferences", (context) => {
  const t = strings(context);
  return {
    type: "form", id: "comparison", action: "savePreferences", label: t.save,
    fields: [{ id: "showDelta", type: "checkbox", label: t.showDelta, value: showDelta() }],
  };
});

function difference(value, base) {
  if (!Number.isFinite(value) || !Number.isFinite(base)) return "—";
  const delta = Math.round(value - base);
  return (delta > 0 ? "+" : "") + delta;
}

mitmora.onUiRender("compare", (context) => {
  const t = strings(context);
  const flows = context.flowIds.slice(0, MAX_COMPARED).map((id) => mitmora.flows.get(id, { body: "none" }))
    .filter((flow) => flow && flow.type === "http");
  if (!flows.length) return { type: "text", tone: "muted", text: t.empty };
  const includeDelta = showDelta();
  const base = flows[0].durationMs;
  const columns = ["HTTP", t.url, t.status, t.time, t.size];
  if (includeDelta) columns.push(t.delta);
  columns.push("");
  const rows = flows.map((flow) => {
    const cells = [
      flow.method, flow.url, String(flow.statusCode ?? "—"),
      Number.isFinite(flow.durationMs) ? String(Math.round(flow.durationMs)) : "—",
      flow.response ? String(flow.response.bodySize) : "—",
    ];
    if (includeDelta) cells.push(difference(flow.durationMs, base));
    return { value: flow.id, cells };
  });
  const children = [];
  if (context.flowIds.length > MAX_COMPARED) {
    children.push({ type: "text", tone: "muted", text: t.capped(MAX_COMPARED) });
  }
  children.push({
    type: "actionTable", columns, rows, action: "openFlow", label: t.open,
  }, {
    type: "form", id: "trafficFilter", action: "filterTraffic", label: t.apply,
    fields: [{ id: "query", type: "text", label: t.query, value: flows[0].host || "" }],
  });
  return { type: "column", children };
});
