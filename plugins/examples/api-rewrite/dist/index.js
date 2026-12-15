mitmora.onFlowHook("rewriteApi", function (flow) {
  var count = (mitmora.storage.get("rewriteCount") || 0) + 1;
  mitmora.storage.set("rewriteCount", count);
  var body = {
    rewrittenBy: "com.mitmora.api-rewrite",
    path: flow.request.path,
    rewriteCount: count,
  };
  return {
    mark: "rewritten",
    response: {
      statusCode: 200,
      setHeaders: [
        ["Content-Type", "application/json"],
        ["X-Mitmora-Rewritten", "true"],
      ],
      bodyText: JSON.stringify(body),
    },
  };
});

mitmora.onMcpTool("stats", function () {
  return {
    rewriteCount: mitmora.storage.get("rewriteCount") || 0,
  };
});
