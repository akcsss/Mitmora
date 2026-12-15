/// <reference path="../../mitmora-plugin.d.ts" />

mitmora.onFlowHook("inspect", (flow) => {
  const seen = (mitmora.storage.get<number>("seen") ?? 0) + 1;
  mitmora.storage.set("seen", seen);
  return {
    response: {
      setHeaders: [["X-Mitmora-Plugin-Seen", String(seen)]],
    },
  };
});
