//! Sandboxed QuickJS script runtime: one dedicated OS thread per script plugin, bounded memory,
//! stack and per-call execution timeout, permission-gated `mitmora` API and automatic disable on
//! repeated failures (ADR-0010 §4, FR-PLUG-006, FR-PLUG-008).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use mitmora_plugin_api::{Permissions, PluginId};
use rquickjs::{Context, Function, Runtime as JsRuntime};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::bus::{BusEvent, MessageBus};
use crate::flows::PluginFlowSource;
use crate::storage::{PluginKvStore, PluginLogBuffer, PluginLogLevel};

/// Default QuickJS heap limit per script plugin (16 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 16 << 20;
/// Default QuickJS stack limit per script plugin (512 KiB).
pub const DEFAULT_STACK_LIMIT_BYTES: usize = 512 << 10;
/// Default wall-clock timeout for a single script invocation (100 ms, ADR-0010 §4).
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_millis(100);
/// Calls that may wait for a plugin's thread at once; more are refused at once.
pub(crate) const MAX_QUEUED_CALLS: usize = 64;
/// How long a call other than a flow hook (a render, an action, a job step) may wait for the
/// plugin's thread on top of its execution time.
const QUEUE_WAIT: Duration = Duration::from_secs(2);
/// Thread hand-off allowance added to a flow hook's execution time.
const HOOK_GRACE: Duration = Duration::from_millis(20);

/// Default consecutive error/timeout threshold before a plugin is automatically disabled.
pub const DEFAULT_MAX_CONSECUTIVE_FAILURES: u32 = 5;

/// Resource limits enforced on every script plugin runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptLimits {
    /// Maximum QuickJS heap memory in bytes.
    pub memory_limit_bytes: usize,
    /// Maximum QuickJS call stack in bytes.
    pub max_stack_size_bytes: usize,
    /// Maximum execution time per invocation before the interrupt handler aborts it.
    pub call_timeout: Duration,
    /// Consecutive failures before the runtime disables itself automatically.
    pub max_consecutive_failures: u32,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            max_stack_size_bytes: DEFAULT_STACK_LIMIT_BYTES,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
        }
    }
}

/// Request passed to a host-supplied [`PluginFetcher`] after permission validation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginFetchRequest {
    /// Target URL (`http://` or `https://`).
    pub url: String,
    /// HTTP method (defaults to `GET`).
    #[serde(default = "default_get")]
    pub method: String,
    /// Optional request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Optional UTF-8 request body.
    #[serde(default)]
    pub body: Option<String>,
    /// What is left of the calling handler's time budget, set by the host. A fetch runs
    /// outside the script's interrupt check, so the fetcher must not take longer.
    #[serde(skip)]
    pub budget: Option<Duration>,
}

fn default_get() -> String {
    "GET".to_owned()
}

/// Response returned to a plugin from `mitmora.fetch(...)`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginFetchResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers.
    pub headers: BTreeMap<String, String>,
    /// Response body as UTF-8 text (lossy if binary).
    pub body: String,
}

/// Host HTTP fetcher injected for permission-checked `mitmora.fetch` calls.
pub trait PluginFetcher: Send + Sync {
    /// Executes an already permission-checked HTTP request synchronously from the plugin thread.
    fn fetch(&self, req: PluginFetchRequest) -> Result<PluginFetchResponse, String>;
}

/// Optional host callbacks exposed to permissioned script APIs.
#[derive(Clone, Default)]
pub struct ScriptHostCallbacks {
    /// Runtime message bus for notifications and auto-disable events.
    pub bus: Option<MessageBus>,
    /// Host clipboard writer (gated by `permissions.clipboard`).
    pub clipboard: Option<Arc<dyn Fn(String) + Send + Sync>>,
    /// Host HTTP fetcher (gated by `permissions.fetch`).
    pub fetcher: Option<Arc<dyn PluginFetcher>>,
    /// Captured flows (gated by `permissions.flows`).
    pub flows: Option<Arc<dyn PluginFlowSource>>,
}

impl std::fmt::Debug for ScriptHostCallbacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHostCallbacks")
            .field("has_bus", &self.bus.is_some())
            .field("has_clipboard", &self.clipboard.is_some())
            .field("has_fetcher", &self.fetcher.is_some())
            .field("has_flows", &self.flows.is_some())
            .finish()
    }
}

/// Errors returned when starting or invoking a QuickJS script plugin.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ScriptError {
    /// Failed to spawn or initialize the plugin's QuickJS runtime.
    #[error("script initialization failed: {0}")]
    Init(String),
    /// The plugin exceeded its per-call execution timeout.
    #[error("script timed out after {0} ms")]
    Timeout(u64),
    /// The script threw a runtime exception or exhausted its memory limit.
    #[error("script error: {0}")]
    Execution(String),
    /// The plugin was automatically disabled after repeated failures.
    #[error("plugin was automatically disabled after consecutive failures")]
    AutoDisabled,
    /// The plugin runtime thread has shut down.
    #[error("script runtime is closed")]
    Closed,
    /// Too many calls are already waiting for the plugin; this one was not run.
    #[error("plugin is busy: {0} calls are waiting")]
    Busy(usize),
}

enum Command {
    Call {
        category: String,
        id: String,
        payload_json: String,
        /// When the caller stops waiting; a call still queued then is not run at all.
        deadline: Instant,
        reply: oneshot::Sender<Result<String, ScriptError>>,
    },
    Shutdown,
}

/// Running sandboxed QuickJS instance for one script plugin.
pub struct ScriptRuntime {
    plugin_id: PluginId,
    permissions: Permissions,
    limits: ScriptLimits,
    tx: mpsc::SyncSender<Command>,
    logs: Arc<PluginLogBuffer>,
    disabled: Arc<AtomicBool>,
    consecutive_failures: Arc<AtomicU32>,
    callbacks: ScriptHostCallbacks,
}

impl std::fmt::Debug for ScriptRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptRuntime")
            .field("plugin_id", &self.plugin_id)
            .field("disabled", &self.disabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Drop for ScriptRuntime {
    fn drop(&mut self) {
        // A full queue drains and the thread ends once the sender is gone.
        let _ = self.tx.try_send(Command::Shutdown);
    }
}

impl ScriptRuntime {
    /// Spawns a dedicated QuickJS thread, installs the sandboxed `mitmora` API and evaluates
    /// `source`.
    pub fn spawn(
        plugin_id: PluginId,
        source: String,
        permissions: Permissions,
        limits: ScriptLimits,
        kv: Arc<PluginKvStore>,
        logs: Arc<PluginLogBuffer>,
        callbacks: ScriptHostCallbacks,
    ) -> Result<Self, ScriptError> {
        let (tx, rx) = mpsc::sync_channel::<Command>(MAX_QUEUED_CALLS);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), ScriptError>>(1);
        let thread_plugin = plugin_id.clone();
        let thread_perms = permissions.clone();
        let thread_logs = Arc::clone(&logs);
        let thread_callbacks = callbacks.clone();

        std::thread::Builder::new()
            .name(format!("mitmora-js-{}", plugin_id.as_str()))
            .spawn(move || {
                run_js_thread(
                    thread_plugin,
                    source,
                    thread_perms,
                    limits,
                    kv,
                    thread_logs,
                    thread_callbacks,
                    init_tx,
                    rx,
                );
            })
            .map_err(|e| ScriptError::Init(format!("cannot spawn thread: {e}")))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                plugin_id,
                permissions,
                limits,
                tx,
                logs,
                disabled: Arc::new(AtomicBool::new(false)),
                consecutive_failures: Arc::new(AtomicU32::new(0)),
                callbacks,
            }),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(ScriptError::Init("script thread exited during init".into())),
        }
    }

    /// The plugin id.
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// The permissions declared by this plugin.
    pub fn permissions(&self) -> &Permissions {
        &self.permissions
    }

    /// Log buffer capturing `console.*`, `mitmora.log` and runtime faults.
    pub fn logs(&self) -> &Arc<PluginLogBuffer> {
        &self.logs
    }

    /// Whether the plugin has been automatically disabled due to repeated errors/timeouts.
    pub fn is_auto_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    pub(crate) fn disabled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.disabled)
    }

    /// Re-enables an auto-disabled plugin and clears its failure counter.
    pub fn reset_auto_disable(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.disabled.store(false, Ordering::Relaxed);
    }

    /// Invokes a registered handler in `category` under `id` with a JSON payload.
    pub async fn call(
        &self,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        if self.is_auto_disabled() {
            return Err(ScriptError::AutoDisabled);
        }
        let payload_json = serde_json::to_string(payload)
            .map_err(|e| ScriptError::Execution(format!("serialize payload: {e}")))?;
        // A flow hook holds up traffic, so its budget covers waiting for the thread as well as
        // running; other calls may queue a little longer.
        let budget = if category == "flowHook" {
            self.limits.call_timeout + HOOK_GRACE
        } else {
            self.limits.call_timeout + QUEUE_WAIT
        };
        let deadline = Instant::now() + budget;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(Command::Call {
                category: category.to_owned(),
                id: id.to_owned(),
                payload_json,
                deadline,
                reply: reply_tx,
            })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => ScriptError::Busy(MAX_QUEUED_CALLS),
                mpsc::TrySendError::Disconnected(_) => ScriptError::Closed,
            })?;

        // Past the deadline the caller goes on without the result; a late reply is dropped,
        // so its patch is never applied.
        let waited = tokio::time::timeout_at(deadline.into(), reply_rx).await;
        let result = match waited {
            Ok(reply) => reply.map_err(|_| ScriptError::Closed)?,
            Err(_) => Err(ScriptError::Busy(MAX_QUEUED_CALLS)),
        };
        match result {
            Ok(raw_json) => {
                self.consecutive_failures.store(0, Ordering::Relaxed);
                serde_json::from_str(&raw_json).map_err(|e| {
                    ScriptError::Execution(format!("invalid handler return JSON: {e}"))
                })
            }
            // Queue backpressure is not a plugin bug; do not auto-disable healthy plugins under
            // burst traffic.
            Err(err @ ScriptError::Busy(_)) => Err(err),
            Err(err) => {
                self.record_failure(&err);
                Err(err)
            }
        }
    }

    fn record_failure(&self, err: &ScriptError) {
        self.logs.push(PluginLogLevel::Error, err.to_string());
        let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= self.limits.max_consecutive_failures
            && !self.disabled.swap(true, Ordering::Relaxed)
        {
            let msg = format!(
                "plugin `{}` auto-disabled after {count} consecutive failures (last: {err})",
                self.plugin_id
            );
            self.logs.push(PluginLogLevel::Error, msg.clone());
            tracing::warn!(plugin = %self.plugin_id, "{msg}");
            if let Some(bus) = &self.callbacks.bus {
                bus.publish(BusEvent::PluginChanged {
                    id: self.plugin_id.clone(),
                });
                bus.publish(BusEvent::Log {
                    level: "WARN".into(),
                    target: format!("plugin.{}", self.plugin_id),
                    message: msg,
                });
            }
        }
    }
}

/// Core JS bootstrap that creates the `mitmora` global API, `console`, CommonJS shim and
/// handler dispatch helper.
const BOOTSTRAP_JS: &str = r#"
(function() {
  const __handlers = Object.create(null);
  function __reg(category, id, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("handler must be a function");
    }
    if (!__handlers[category]) __handlers[category] = Object.create(null);
    __handlers[category][id] = fn;
  }

  globalThis.__mitmora_dispatch = function(category, id, payloadJson) {
    const bucket = __handlers[category];
    let fn = bucket ? bucket[id] : undefined;
    if (!fn && globalThis.module && globalThis.module.exports) {
      const exp = globalThis.module.exports;
      if (typeof exp[id] === "function") fn = exp[id];
      else if (exp[category] && typeof exp[category][id] === "function") fn = exp[category][id];
    }
    if (!fn) {
      return "null";
    }
    const input = JSON.parse(payloadJson);
    const out = fn(input);
    return JSON.stringify(out === undefined ? null : out);
  };

  function __flows(op, args) {
    const raw = __host_flows(op, JSON.stringify(args));
    if (raw.startsWith("ERR:")) throw new Error(raw.slice(4));
    return JSON.parse(raw);
  }

  function __fmt(args) {
    return Array.prototype.map.call(args, function(a) {
      if (typeof a === "string") return a;
      try { return JSON.stringify(a); } catch (_) { return String(a); }
    }).join(" ");
  }

  globalThis.console = {
    log: function() { __host_log("info", __fmt(arguments)); },
    info: function() { __host_log("info", __fmt(arguments)); },
    warn: function() { __host_log("warn", __fmt(arguments)); },
    error: function() { __host_log("error", __fmt(arguments)); },
  };

  globalThis.mitmora = {
    log: function(level, msg) { __host_log(String(level || "info"), String(msg ?? "")); },
    storage: {
      get: function(key) {
        const raw = __host_storage_get(String(key));
        return raw === "" ? null : JSON.parse(raw);
      },
      set: function(key, val) {
        const err = __host_storage_set(String(key), JSON.stringify(val));
        if (err) throw new Error(err);
      },
      delete: function(key) {
        const res = __host_storage_delete(String(key));
        if (res.startsWith("ERR:")) throw new Error(res.slice(4));
        return res === "1";
      },
      keys: function() {
        const raw = __host_storage_keys();
        if (raw.startsWith("ERR:")) throw new Error(raw.slice(4));
        return JSON.parse(raw);
      },
    },
    fetch: function(url, options) {
      const req = Object.assign({ url: String(url), method: "GET" }, options || {});
      const raw = __host_fetch(JSON.stringify(req));
      if (raw.startsWith("ERR:")) throw new Error(raw.slice(4));
      return JSON.parse(raw);
    },
    notify: function(title, body) {
      const err = __host_notify(String(title || ""), String(body || ""));
      if (err) throw new Error(err);
    },
    flows: {
      list: function(filter, limit) {
        return __flows("list", { filter: filter == null ? null : String(filter), limit: limit });
      },
      get: function(id, options) {
        return __flows("get", { id: String(id), body: options && options.body });
      },
      har: function(ids) { return __flows("har", { ids: Array.prototype.map.call(ids || [], String) }); },
    },
    clipboard: {
      write: function(text) {
        const err = __host_clipboard_write(String(text || ""));
        if (err) throw new Error(err);
      },
    },
    onFlowHook: function(id, fn) { __reg("flowHook", String(id), fn); },
    onRuleType: function(id, fn) { __reg("ruleType", String(id), fn); },
    onBodyCodec: function(id, fn) { __reg("bodyCodec", String(id), fn); },
    onContentView: function(id, fn) { __reg("contentView", String(id), fn); },
    onFilterPredicate: function(id, fn) { __reg("filterPredicate", String(id), fn); },
    onExporter: function(id, fn) { __reg("exporter", String(id), fn); },
    onImporter: function(id, fn) { __reg("importer", String(id), fn); },
    onCodeGenerator: function(id, fn) { __reg("codeGenerator", String(id), fn); },
    onAction: function(id, fn) { __reg("action", String(id), fn); },
    onUiRender: function(id, fn) { __reg("uiRender", String(id), fn); },
    onFlowColumn: function(id, fn) { __reg("flowColumn", String(id), fn); },
    onJobStep: function(id, fn) { __reg("jobStep", String(id), fn); },
    onJobFinish: function(id, fn) { __reg("jobFinish", String(id), fn); },
    onMcpTool: function(id, fn) { __reg("mcpTool", String(id), fn); },
    onMcpPrompt: function(id, fn) { __reg("mcpPrompt", String(id), fn); },
    onMcpResource: function(id, fn) { __reg("mcpResource", String(id), fn); },
    onCliCommand: function(id, fn) { __reg("cliCommand", String(id), fn); },
    onEvent: function(topic, fn) { __reg("listener", String(topic), fn); },
  };

  globalThis.exports = {};
  globalThis.module = { exports: globalThis.exports };
})();
"#;

#[expect(
    clippy::too_many_arguments,
    reason = "thread entry bundles immutable startup state cleanly"
)]
fn run_js_thread(
    plugin_id: PluginId,
    source: String,
    permissions: Permissions,
    limits: ScriptLimits,
    kv: Arc<PluginKvStore>,
    logs: Arc<PluginLogBuffer>,
    callbacks: ScriptHostCallbacks,
    init_tx: mpsc::SyncSender<Result<(), ScriptError>>,
    rx: mpsc::Receiver<Command>,
) {
    let runtime = match JsRuntime::new() {
        Ok(rt) => rt,
        Err(err) => {
            let _ = init_tx.send(Err(ScriptError::Init(err.to_string())));
            return;
        }
    };
    runtime.set_memory_limit(limits.memory_limit_bytes);
    runtime.set_max_stack_size(limits.max_stack_size_bytes);

    let deadline_ms = Arc::new(AtomicU64::new(0));
    let timed_out = Arc::new(AtomicBool::new(false));
    {
        let dl = Arc::clone(&deadline_ms);
        let to = Arc::clone(&timed_out);
        runtime.set_interrupt_handler(Some(Box::new(move || {
            let limit = dl.load(Ordering::Relaxed);
            if limit != 0 && now_ms() >= limit {
                to.store(true, Ordering::Relaxed);
                return true;
            }
            false
        })));
    }

    let context = match Context::full(&runtime) {
        Ok(ctx) => ctx,
        Err(err) => {
            let _ = init_tx.send(Err(ScriptError::Init(err.to_string())));
            return;
        }
    };

    // Install host bindings and evaluate the plugin entry script under a generous init budget.
    let init_budget = limits.call_timeout.max(Duration::from_millis(500));
    let init_res = context.with(|ctx| -> Result<(), ScriptError> {
        install_host_bindings(
            &ctx,
            &plugin_id,
            &permissions,
            &kv,
            &logs,
            &callbacks,
            &deadline_ms,
        )?;
        set_deadline(&deadline_ms, &timed_out, init_budget);
        let eval_res = ctx
            .eval::<(), _>(BOOTSTRAP_JS)
            .and_then(|()| ctx.eval::<(), _>(source.as_str()));
        clear_deadline(&deadline_ms);
        map_js_result(&ctx, eval_res, &timed_out, init_budget)
    });

    if let Err(err) = init_res {
        logs.push(PluginLogLevel::Error, format!("init failed: {err}"));
        let _ = init_tx.send(Err(err));
        return;
    }
    let _ = init_tx.send(Ok(()));

    while let Ok(cmd) = rx.recv() {
        match cmd {
            Command::Shutdown => break,
            Command::Call {
                category,
                id,
                payload_json,
                deadline,
                reply,
            } => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || reply.is_closed() {
                    // Expired while queued: the caller has moved on, so nothing runs.
                    let _ = reply.send(Err(ScriptError::Busy(MAX_QUEUED_CALLS)));
                    continue;
                }
                let budget = remaining.min(limits.call_timeout);
                let res = context.with(|ctx| {
                    set_deadline(&deadline_ms, &timed_out, budget);
                    let call_res = (|| -> rquickjs::Result<String> {
                        let dispatch: Function<'_> = ctx.globals().get("__mitmora_dispatch")?;
                        dispatch.call((category, id, payload_json))
                    })();
                    clear_deadline(&deadline_ms);
                    map_js_result(&ctx, call_res, &timed_out, budget)
                });
                let _ = reply.send(res);
            }
        }
    }
}

fn install_host_bindings<'js>(
    ctx: &rquickjs::Ctx<'js>,
    plugin_id: &PluginId,
    permissions: &Permissions,
    kv: &Arc<PluginKvStore>,
    logs: &Arc<PluginLogBuffer>,
    callbacks: &ScriptHostCallbacks,
    deadline_ms: &Arc<AtomicU64>,
) -> Result<(), ScriptError> {
    let globals = ctx.globals();

    // __host_log(level, msg)
    let log_buf = Arc::clone(logs);
    let log_fn = Function::new(ctx.clone(), move |level: String, msg: String| {
        let lvl = match level.as_str() {
            "warn" | "warning" => PluginLogLevel::Warn,
            "error" => PluginLogLevel::Error,
            _ => PluginLogLevel::Info,
        };
        log_buf.push(lvl, msg);
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_log", log_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    // Storage bindings (gated by permissions.storage).
    let allow_storage = permissions.storage;
    let kv_get = Arc::clone(kv);
    let get_fn = Function::new(ctx.clone(), move |key: String| -> String {
        if !allow_storage {
            return String::new();
        }
        kv_get.get(&key).unwrap_or_default()
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_storage_get", get_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let kv_set = Arc::clone(kv);
    let set_fn = Function::new(ctx.clone(), move |key: String, val: String| -> String {
        if !allow_storage {
            return "permission denied: plugin does not declare `storage` permission".into();
        }
        match kv_set.set(key, val) {
            Ok(()) => String::new(),
            Err(err) => err,
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_storage_set", set_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let kv_del = Arc::clone(kv);
    let del_fn = Function::new(ctx.clone(), move |key: String| -> String {
        if !allow_storage {
            return "ERR:permission denied: plugin does not declare `storage` permission".into();
        }
        match kv_del.delete(&key) {
            Ok(true) => "1".into(),
            Ok(false) => "0".into(),
            Err(err) => format!("ERR:{err}"),
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_storage_delete", del_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let kv_keys = Arc::clone(kv);
    let keys_fn = Function::new(ctx.clone(), move || -> String {
        if !allow_storage {
            return "ERR:permission denied: plugin does not declare `storage` permission".into();
        }
        serde_json::to_string(&kv_keys.keys()).unwrap_or_else(|_| "[]".into())
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_storage_keys", keys_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    // Fetch binding (gated by permissions.fetch host whitelist).
    let fetch_perms = permissions.clone();
    let fetcher = callbacks.fetcher.clone();
    let fetch_deadline = Arc::clone(deadline_ms);
    let fetch_fn = Function::new(ctx.clone(), move |req_json: String| -> String {
        let mut req: PluginFetchRequest = match serde_json::from_str(&req_json) {
            Ok(r) => r,
            Err(e) => return format!("ERR:invalid fetch request: {e}"),
        };
        let limit = fetch_deadline.load(Ordering::Relaxed);
        if limit != 0 {
            let left = limit.saturating_sub(now_ms());
            if left == 0 {
                return "ERR:fetch skipped: the handler's time budget is used up".into();
            }
            req.budget = Some(Duration::from_millis(left));
        }
        let uri: http::Uri = match req.url.parse() {
            Ok(u) => u,
            Err(e) => return format!("ERR:invalid fetch URL `{}`: {e}", req.url),
        };
        let Some(host) = uri.host() else {
            return format!("ERR:fetch URL `{}` has no host", req.url);
        };
        if !fetch_perms.may_fetch(host) {
            return format!(
                "ERR:permission denied: plugin is not permitted to fetch host `{host}`"
            );
        }
        let Some(client) = &fetcher else {
            return "ERR:host fetch client is not configured".into();
        };
        match client.fetch(req) {
            Ok(resp) => serde_json::to_string(&resp)
                .unwrap_or_else(|e| format!("ERR:serialize fetch response: {e}")),
            Err(err) => format!("ERR:{err}"),
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_fetch", fetch_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    // Notification binding (gated by permissions.notifications).
    let allow_notify = permissions.notifications;
    let notify_bus = callbacks.bus.clone();
    let notify_plugin = plugin_id.clone();
    let notify_logs = Arc::clone(logs);
    let notify_fn = Function::new(ctx.clone(), move |title: String, body: String| -> String {
        if !allow_notify {
            return "permission denied: plugin does not declare `notifications` permission".into();
        }
        notify_logs.push(PluginLogLevel::Info, format!("notify: {title}: {body}"));
        if let Some(bus) = &notify_bus {
            bus.publish(BusEvent::PluginNotification {
                plugin: notify_plugin.clone(),
                title,
                body,
            });
        }
        String::new()
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_notify", notify_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    // Clipboard binding (gated by permissions.clipboard).
    let allow_clip = permissions.clipboard;
    let clip_cb = callbacks.clipboard.clone();
    let clip_bus = callbacks.bus.clone();
    let clip_plugin = plugin_id.clone();
    let clip_fn = Function::new(ctx.clone(), move |text: String| -> String {
        if !allow_clip {
            return "permission denied: plugin does not declare `clipboard` permission".into();
        }
        // A host callback takes precedence; otherwise the interface copies it from the bus.
        if let Some(cb) = &clip_cb {
            cb(text);
        } else if let Some(bus) = &clip_bus {
            bus.publish(BusEvent::ClipboardWrite {
                plugin: clip_plugin.clone(),
                text,
            });
        }
        String::new()
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_clipboard_write", clip_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    crate::flows::install_binding(ctx, permissions, callbacks.flows.clone())
        .map_err(|e| ScriptError::Init(e.to_string()))?;
    Ok(())
}

fn now_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let origin = *EPOCH.get_or_init(Instant::now);
    // Add 1 so a deadline value of 0 always means "no deadline armed".
    (origin.elapsed().as_millis() as u64).saturating_add(1)
}

fn set_deadline(deadline_ms: &AtomicU64, timed_out: &AtomicBool, timeout: Duration) {
    timed_out.store(false, Ordering::Relaxed);
    let ms = timeout.as_millis().max(1) as u64;
    deadline_ms.store(now_ms().saturating_add(ms), Ordering::Relaxed);
}

fn clear_deadline(deadline_ms: &AtomicU64) {
    deadline_ms.store(0, Ordering::Relaxed);
}

fn map_js_result<T>(
    ctx: &rquickjs::Ctx<'_>,
    res: rquickjs::Result<T>,
    timed_out: &AtomicBool,
    timeout: Duration,
) -> Result<T, ScriptError> {
    match res {
        Ok(val) => Ok(val),
        Err(err) => {
            if timed_out.swap(false, Ordering::Relaxed) {
                return Err(ScriptError::Timeout(timeout.as_millis() as u64));
            }
            let detail = match err {
                rquickjs::Error::Exception => {
                    let exc = ctx.catch();
                    exc.as_exception()
                        .and_then(|e| e.message())
                        .or_else(|| exc.as_string().and_then(|s| s.to_string().ok()))
                        .unwrap_or_else(|| "JavaScript exception".into())
                }
                other => other.to_string(),
            };
            Err(ScriptError::Execution(detail))
        }
    }
}
