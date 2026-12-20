//! Sandboxed QuickJS script runtime: one dedicated OS thread per script plugin, bounded memory,
//! stack and per-call execution timeout, permission-gated `mitmora` API and automatic disable on
//! repeated failures (ADR-0010 §4, FR-PLUG-006, FR-PLUG-008).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, mpsc};
use std::time::{Duration, Instant};

use mitmora_plugin_api::{Permissions, PluginId, ResourcePath};
use rquickjs::{Context, Function, Runtime as JsRuntime};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::bus::{BusEvent, MessageBus};
use crate::flows::PluginFlowSource;
use crate::resources::{MAX_ASSET_BYTES, read_plugin_bytes, read_plugin_text};
use crate::storage::{PluginKvStore, PluginLogBuffer, PluginLogLevel};
use crate::util;

/// One extension entry tracked for `mitmora.extensions.list`, paired with an optional
/// auto-disable flag so disabled plugins vanish from discovery dynamically.
#[derive(Clone, Debug)]
pub(crate) struct ExtensionSnapshotEntry {
    pub(crate) entry: serde_json::Value,
    pub(crate) disabled: Option<Arc<AtomicBool>>,
}

/// Thread-safe snapshot of active extensions keyed by extension point name.
pub(crate) type ExtensionSnapshot = RwLock<BTreeMap<String, Vec<ExtensionSnapshotEntry>>>;

#[derive(Clone, Copy, Debug)]
struct ScriptThreadCtx {
    on_script_thread: bool,
    in_flow_hook: bool,
    read_only: bool,
    deadline_ms: u64,
}

impl ScriptThreadCtx {
    const IDLE: Self = Self {
        on_script_thread: false,
        in_flow_hook: false,
        read_only: false,
        deadline_ms: 0,
    };
}

thread_local! {
    static SCRIPT_THREAD_CTX: Cell<ScriptThreadCtx> = const { Cell::new(ScriptThreadCtx::IDLE) };
}

struct ScriptCtxGuard(ScriptThreadCtx);

impl ScriptCtxGuard {
    fn enter(next: ScriptThreadCtx) -> Self {
        let prev = SCRIPT_THREAD_CTX.with(|c| c.replace(next));
        Self(prev)
    }
}

impl Drop for ScriptCtxGuard {
    fn drop(&mut self) {
        SCRIPT_THREAD_CTX.with(|c| c.set(self.0));
    }
}

/// Returns `true` when the calling OS thread is a plugin QuickJS thread.
pub fn is_on_script_thread() -> bool {
    SCRIPT_THREAD_CTX.with(|c| c.get().on_script_thread)
}

/// Returns `true` when the calling OS thread is currently executing a hot-path `flowHook`.
pub fn is_in_flow_hook() -> bool {
    SCRIPT_THREAD_CTX.with(|c| c.get().in_flow_hook)
}

/// Returns the remaining wall-clock budget (in milliseconds) of the active script invocation,
/// if called from a plugin QuickJS thread with an armed deadline.
pub fn current_script_remaining_ms() -> Option<u64> {
    SCRIPT_THREAD_CTX.with(|c| {
        let limit = c.get().deadline_ms;
        if limit == 0 {
            None
        } else {
            Some(limit.saturating_sub(now_ms()))
        }
    })
}

/// Returns `true` when the active script handler is a read-only evaluation hook
/// (`bodyCodec` / `filterPredicate`) where side effects are prohibited.
pub(crate) fn is_read_only_eval() -> bool {
    SCRIPT_THREAD_CTX.with(|c| c.get().read_only)
}

/// Default QuickJS heap limit per script plugin (16 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 16 << 20;
/// Default QuickJS stack limit per script plugin (512 KiB).
pub const DEFAULT_STACK_LIMIT_BYTES: usize = 512 << 10;
/// Default wall-clock timeout for hot-path script calls (100 ms, ADR-0010 §4).
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_millis(100);
/// Default wall-clock timeout for non-hot-path tasks (actions, jobs, MCP, exporters, UI render).
pub const DEFAULT_TASK_TIMEOUT: Duration = Duration::from_secs(10);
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
    /// Maximum execution time for hot-path invocations (flow hooks, codecs, predicates, columns).
    pub call_timeout: Duration,
    /// Maximum execution time for non-hot-path tasks (actions, jobs, MCP, exporters, imports).
    pub task_timeout: Duration,
    /// Consecutive failures before the runtime disables itself automatically.
    pub max_consecutive_failures: u32,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            max_stack_size_bytes: DEFAULT_STACK_LIMIT_BYTES,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            task_timeout: DEFAULT_TASK_TIMEOUT,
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
    /// Optional Base64-encoded binary request body (mutually exclusive with `body`).
    #[serde(default)]
    pub body_base64: Option<String>,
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
    /// Exact Base64-encoded response bytes (when provided by the host fetcher).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

/// Host HTTP fetcher injected for permission-checked `mitmora.fetch` calls.
pub trait PluginFetcher: Send + Sync {
    /// Executes an already permission-checked HTTP request synchronously from the plugin thread.
    fn fetch(&self, req: PluginFetchRequest) -> Result<PluginFetchResponse, String>;
}

/// Predicate checking whether the user granted a plugin dynamic access to an outbound host.
pub type UserFetchCheck = Arc<dyn Fn(&PluginId, &str) -> bool + Send + Sync>;

/// Optional host callbacks exposed to permissioned script APIs.
#[derive(Clone, Default)]
pub struct ScriptHostCallbacks {
    /// Runtime message bus for notifications and auto-disable events.
    pub bus: Option<MessageBus>,
    /// Host clipboard writer (gated by `permissions.clipboard`).
    pub clipboard: Option<Arc<dyn Fn(String) + Send + Sync>>,
    /// Host HTTP fetcher (gated by `permissions.fetch` or user-granted hosts).
    pub fetcher: Option<Arc<dyn PluginFetcher>>,
    /// Dynamic user-granted fetch host predicate (consulted only when `permissions.fetch_user_hosts` is true).
    pub user_fetch_allowed: Option<UserFetchCheck>,
    /// Captured flows (gated by `permissions.flows`).
    pub flows: Option<Arc<dyn PluginFlowSource>>,
}

impl std::fmt::Debug for ScriptHostCallbacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptHostCallbacks")
            .field("has_bus", &self.bus.is_some())
            .field("has_clipboard", &self.clipboard.is_some())
            .field("has_fetcher", &self.fetcher.is_some())
            .field("has_user_fetch_allowed", &self.user_fetch_allowed.is_some())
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

enum ReplyChannel {
    Async(oneshot::Sender<Result<String, ScriptError>>),
    Sync(mpsc::SyncSender<Result<String, ScriptError>>),
}

impl ReplyChannel {
    fn is_closed(&self) -> bool {
        match self {
            Self::Async(tx) => tx.is_closed(),
            Self::Sync(_) => false,
        }
    }

    fn send(self, value: Result<String, ScriptError>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(value);
            }
            Self::Sync(tx) => {
                let _ = tx.send(value);
            }
        }
    }
}

enum Command {
    Call {
        category: String,
        id: String,
        payload_json: String,
        /// When true, all side-effecting host bindings refuse mutations during this call.
        read_only: bool,
        /// Per-invocation execution timeout on the JS thread.
        exec_timeout: Duration,
        /// When the caller stops waiting; a call still queued then is not run at all.
        deadline: Instant,
        reply: ReplyChannel,
    },
    Shutdown,
}

/// Categories that run on the proxy / filtering / UI-row hot path and stay under `call_timeout`.
fn is_hot_path_category(category: &str) -> bool {
    matches!(
        category,
        "flowHook" | "bodyCodec" | "filterPredicate" | "contentView" | "flowColumn" | "listener"
    )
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
        Self::spawn_with_context(
            plugin_id,
            source,
            permissions,
            limits,
            kv,
            logs,
            callbacks,
            None,
            None,
        )
    }

    /// Spawns a dedicated QuickJS thread with optional plugin asset root and extension snapshot.
    #[expect(
        clippy::too_many_arguments,
        reason = "internal constructor forwarding startup context to the dedicated JS thread"
    )]
    pub(crate) fn spawn_with_context(
        plugin_id: PluginId,
        source: String,
        permissions: Permissions,
        limits: ScriptLimits,
        kv: Arc<PluginKvStore>,
        logs: Arc<PluginLogBuffer>,
        callbacks: ScriptHostCallbacks,
        plugin_root: Option<PathBuf>,
        extensions_snapshot: Option<Arc<ExtensionSnapshot>>,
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
                    plugin_root,
                    extensions_snapshot,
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

    fn timeout_for(&self, category: &str) -> (Duration, Duration) {
        if is_hot_path_category(category) {
            let exec = self.limits.call_timeout;
            let wait = if category == "flowHook" {
                exec + HOOK_GRACE
            } else {
                exec + QUEUE_WAIT
            };
            (exec, wait)
        } else {
            let exec = self.limits.task_timeout.max(self.limits.call_timeout);
            (exec, exec + QUEUE_WAIT)
        }
    }

    fn finish_call(
        &self,
        result: Result<String, ScriptError>,
    ) -> Result<serde_json::Value, ScriptError> {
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
        let (exec_timeout, budget) = self.timeout_for(category);
        let deadline = Instant::now() + budget;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .try_send(Command::Call {
                category: category.to_owned(),
                id: id.to_owned(),
                payload_json,
                read_only: false,
                exec_timeout,
                deadline,
                reply: ReplyChannel::Async(reply_tx),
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
        self.finish_call(result)
    }

    /// Synchronously invokes a handler on the plugin's OS thread without requiring a Tokio
    /// runtime. Intended for bounded hot-path hooks (`bodyCodec`, `filterPredicate`).
    pub fn call_blocking(
        &self,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        self.call_blocking_inner(category, id, payload, false)
    }

    /// Synchronously invokes a read-only evaluation handler (`bodyCodec` / `filterPredicate`),
    /// rejecting any side-effecting host bindings (`storage`, `fetch`, `notify`, `clipboard`,
    /// `flows.setMark`/`setComment`/`replay`) while the handler executes.
    pub fn call_blocking_read_only(
        &self,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        self.call_blocking_inner(category, id, payload, true)
    }

    fn call_blocking_inner(
        &self,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
        read_only: bool,
    ) -> Result<serde_json::Value, ScriptError> {
        if is_on_script_thread() {
            return Err(ScriptError::Execution(
                "re-entrant synchronous plugin call is not allowed".into(),
            ));
        }
        if self.is_auto_disabled() {
            return Err(ScriptError::AutoDisabled);
        }
        let payload_json = serde_json::to_string(payload)
            .map_err(|e| ScriptError::Execution(format!("serialize payload: {e}")))?;
        let (exec_timeout, _) = self.timeout_for(category);
        let budget = exec_timeout + HOOK_GRACE;
        let deadline = Instant::now() + budget;
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .try_send(Command::Call {
                category: category.to_owned(),
                id: id.to_owned(),
                payload_json,
                read_only,
                exec_timeout,
                deadline,
                reply: ReplyChannel::Sync(reply_tx),
            })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => ScriptError::Busy(MAX_QUEUED_CALLS),
                mpsc::TrySendError::Disconnected(_) => ScriptError::Closed,
            })?;

        let result = match reply_rx.recv_timeout(budget) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ScriptError::Busy(MAX_QUEUED_CALLS)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ScriptError::Closed),
        };
        self.finish_call(result)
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

  function __unwrapTagged(raw) {
    if (raw.startsWith("ERR:")) throw new Error(raw.slice(4));
    if (raw.startsWith("OK:")) return raw.slice(3);
    return raw;
  }

  function __bytesArg(input) {
    if (input && typeof input === "object" && typeof input.base64 === "string") {
      return { dataBase64: input.base64 };
    }
    return { data: String(input ?? "") };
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
      setMark: function(id, mark) {
        return __flows("setMark", { id: String(id), mark: String(mark ?? "") });
      },
      setComment: function(id, comment) {
        return __flows("setComment", { id: String(id), comment: String(comment ?? "") });
      },
      replay: function(id) {
        return __flows("replay", { id: String(id) });
      },
    },
    clipboard: {
      write: function(text) {
        const err = __host_clipboard_write(String(text || ""));
        if (err) throw new Error(err);
      },
    },
    encoding: {
      base64Encode: function(text) {
        return __unwrapTagged(__host_encoding("base64Encode", JSON.stringify(__bytesArg(text))));
      },
      base64Decode: function(b64) {
        return __unwrapTagged(__host_encoding("base64Decode", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      gzipCompress: function(input) {
        return __unwrapTagged(__host_encoding("gzipCompress", JSON.stringify(__bytesArg(input))));
      },
      gzipDecompress: function(b64) {
        return __unwrapTagged(__host_encoding("gzipDecompress", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      gzipDecompressText: function(b64) {
        return __unwrapTagged(__host_encoding("gzipDecompressText", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      deflateCompress: function(input) {
        return __unwrapTagged(__host_encoding("deflateCompress", JSON.stringify(__bytesArg(input))));
      },
      deflateDecompress: function(b64) {
        return __unwrapTagged(__host_encoding("deflateDecompress", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      deflateDecompressText: function(b64) {
        return __unwrapTagged(__host_encoding("deflateDecompressText", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      zlibDecompress: function(b64) {
        return __unwrapTagged(__host_encoding("zlibDecompress", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
      zlibDecompressText: function(b64) {
        return __unwrapTagged(__host_encoding("zlibDecompressText", JSON.stringify({ dataBase64: String(b64 ?? "") })));
      },
    },
    crypto: {
      sha256Hex: function(input) {
        return __unwrapTagged(__host_crypto("sha256Hex", JSON.stringify(__bytesArg(input))));
      },
      sha256Base64: function(input) {
        return __unwrapTagged(__host_crypto("sha256Base64", JSON.stringify(__bytesArg(input))));
      },
      hmacSha256Hex: function(key, input) {
        const k = __bytesArg(key);
        const d = __bytesArg(input);
        return __unwrapTagged(__host_crypto("hmacSha256Hex", JSON.stringify({
          key: k.data, keyBase64: k.dataBase64, data: d.data, dataBase64: d.dataBase64
        })));
      },
      hmacSha256Base64: function(key, input) {
        const k = __bytesArg(key);
        const d = __bytesArg(input);
        return __unwrapTagged(__host_crypto("hmacSha256Base64", JSON.stringify({
          key: k.data, keyBase64: k.dataBase64, data: d.data, dataBase64: d.dataBase64
        })));
      },
    },
    assets: {
      readText: function(path) {
        return __unwrapTagged(__host_asset_read(String(path ?? ""), "text"));
      },
      readBase64: function(path) {
        return __unwrapTagged(__host_asset_read(String(path ?? ""), "base64"));
      },
    },
    extensions: {
      list: function(point) {
        return JSON.parse(__host_extensions_list(String(point ?? "")));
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
    plugin_root: Option<PathBuf>,
    extensions_snapshot: Option<Arc<ExtensionSnapshot>>,
    init_tx: mpsc::SyncSender<Result<(), ScriptError>>,
    rx: mpsc::Receiver<Command>,
) {
    let _thread_guard = ScriptCtxGuard::enter(ScriptThreadCtx {
        on_script_thread: true,
        in_flow_hook: false,
        read_only: false,
        deadline_ms: 0,
    });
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
            plugin_root,
            extensions_snapshot,
            &deadline_ms,
        )?;
        set_deadline(&deadline_ms, &timed_out, init_budget);
        let _init_ctx = ScriptCtxGuard::enter(ScriptThreadCtx {
            on_script_thread: true,
            in_flow_hook: false,
            read_only: false,
            deadline_ms: deadline_ms.load(Ordering::Relaxed),
        });
        let eval_res = ctx
            .eval::<(), _>(BOOTSTRAP_JS)
            .and_then(|()| ctx.eval::<(), _>(source.as_str()));
        drop(_init_ctx);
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
                read_only,
                exec_timeout,
                deadline,
                reply,
            } => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || reply.is_closed() {
                    // Expired while queued: the caller has moved on, so nothing runs.
                    reply.send(Err(ScriptError::Busy(MAX_QUEUED_CALLS)));
                    continue;
                }
                let budget = remaining.min(exec_timeout);
                let in_flow_hook = category == "flowHook";
                let res = context.with(|ctx| {
                    set_deadline(&deadline_ms, &timed_out, budget);
                    let _call_ctx = ScriptCtxGuard::enter(ScriptThreadCtx {
                        on_script_thread: true,
                        in_flow_hook,
                        read_only,
                        deadline_ms: deadline_ms.load(Ordering::Relaxed),
                    });
                    let call_res = (|| -> rquickjs::Result<String> {
                        let dispatch: Function<'_> = ctx.globals().get("__mitmora_dispatch")?;
                        dispatch.call((category, id, payload_json))
                    })();
                    drop(_call_ctx);
                    clear_deadline(&deadline_ms);
                    map_js_result(&ctx, call_res, &timed_out, budget)
                });
                reply.send(res);
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "installs all sandboxed host bindings for one QuickJS context"
)]
fn install_host_bindings<'js>(
    ctx: &rquickjs::Ctx<'js>,
    plugin_id: &PluginId,
    permissions: &Permissions,
    kv: &Arc<PluginKvStore>,
    logs: &Arc<PluginLogBuffer>,
    callbacks: &ScriptHostCallbacks,
    plugin_root: Option<PathBuf>,
    extensions_snapshot: Option<Arc<ExtensionSnapshot>>,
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
        if is_read_only_eval() {
            return "permission denied: `storage.set` is not allowed in read-only evaluation hooks"
                .into();
        }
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
        if is_read_only_eval() {
            return "ERR:permission denied: `storage.delete` is not allowed in read-only evaluation hooks"
                .into();
        }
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

    // Fetch binding (gated by permissions.fetch + optional user-granted hosts).
    let fetch_perms = permissions.clone();
    let fetch_plugin = plugin_id.clone();
    let user_fetch = callbacks.user_fetch_allowed.clone();
    let fetcher = callbacks.fetcher.clone();
    let fetch_deadline = Arc::clone(deadline_ms);
    let fetch_fn = Function::new(ctx.clone(), move |req_json: String| -> String {
        if is_read_only_eval() {
            return "ERR:permission denied: `fetch` is not allowed in read-only evaluation hooks"
                .into();
        }
        let mut req: PluginFetchRequest = match serde_json::from_str(&req_json) {
            Ok(r) => r,
            Err(e) => return format!("ERR:invalid fetch request: {e}"),
        };
        if req.body.is_some() && req.body_base64.is_some() {
            return "ERR:fetch request cannot specify both `body` and `bodyBase64`".into();
        }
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
        let permitted = fetch_perms.may_fetch(host)
            || (fetch_perms.fetch_user_hosts
                && user_fetch
                    .as_ref()
                    .is_some_and(|check| check(&fetch_plugin, host)));
        if !permitted {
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
        if is_read_only_eval() {
            return "permission denied: `notify` is not allowed in read-only evaluation hooks"
                .into();
        }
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
        if is_read_only_eval() {
            return "permission denied: `clipboard.writeText` is not allowed in read-only evaluation hooks"
                .into();
        }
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

    install_pure_bindings(ctx, plugin_root, extensions_snapshot)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BytesPayload {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    key_base64: Option<String>,
}

fn decode_bytes_field(text: Option<String>, b64: Option<String>) -> Result<Vec<u8>, String> {
    match (text, b64) {
        (Some(_), Some(_)) => Err("give either text or base64, not both".into()),
        (None, Some(b)) => util::base64_decode(&b),
        (Some(t), None) => Ok(t.into_bytes()),
        (None, None) => Ok(Vec::new()),
    }
}

fn install_pure_bindings<'js>(
    ctx: &rquickjs::Ctx<'js>,
    plugin_root: Option<PathBuf>,
    extensions_snapshot: Option<Arc<ExtensionSnapshot>>,
) -> Result<(), ScriptError> {
    let globals = ctx.globals();

    let enc_fn = Function::new(ctx.clone(), |op: String, args_json: String| -> String {
        let payload: BytesPayload = match serde_json::from_str(&args_json) {
            Ok(p) => p,
            Err(e) => return format!("ERR:invalid encoding payload: {e}"),
        };
        let res: Result<String, String> = (|| {
            let bytes = decode_bytes_field(payload.data, payload.data_base64)?;
            match op.as_str() {
                "base64Encode" => util::base64_encode_bounded(&bytes),
                "base64Decode" => String::from_utf8(bytes)
                    .map_err(|e| format!("decoded base64 is not valid UTF-8: {e}")),
                "gzipCompress" => util::gzip_compress(&bytes).map(|b| util::base64_encode(&b)),
                "gzipDecompress" => util::gzip_decompress(&bytes).map(|b| util::base64_encode(&b)),
                "gzipDecompressText" => {
                    let out = util::gzip_decompress(&bytes)?;
                    String::from_utf8(out)
                        .map_err(|e| format!("decompressed gzip is not valid UTF-8: {e}"))
                }
                "deflateCompress" => {
                    util::deflate_compress(&bytes).map(|b| util::base64_encode(&b))
                }
                "deflateDecompress" => {
                    util::deflate_decompress(&bytes).map(|b| util::base64_encode(&b))
                }
                "deflateDecompressText" => {
                    let out = util::deflate_decompress(&bytes)?;
                    String::from_utf8(out)
                        .map_err(|e| format!("decompressed deflate is not valid UTF-8: {e}"))
                }
                "zlibDecompress" => util::zlib_decompress(&bytes).map(|b| util::base64_encode(&b)),
                "zlibDecompressText" => {
                    let out = util::zlib_decompress(&bytes)?;
                    String::from_utf8(out)
                        .map_err(|e| format!("decompressed zlib is not valid UTF-8: {e}"))
                }
                other => Err(format!("unknown encoding operation `{other}`")),
            }
        })();
        match res {
            Ok(val) => format!("OK:{val}"),
            Err(err) => format!("ERR:{err}"),
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_encoding", enc_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let crypto_fn = Function::new(ctx.clone(), |op: String, args_json: String| -> String {
        let payload: BytesPayload = match serde_json::from_str(&args_json) {
            Ok(p) => p,
            Err(e) => return format!("ERR:invalid crypto payload: {e}"),
        };
        let res: Result<String, String> = (|| {
            let data = decode_bytes_field(payload.data, payload.data_base64)?;
            match op.as_str() {
                "sha256Hex" => Ok(util::sha256_hex(&data)),
                "sha256Base64" => Ok(util::sha256_base64(&data)),
                "hmacSha256Hex" => {
                    let key = decode_bytes_field(payload.key, payload.key_base64)?;
                    Ok(util::hmac_sha256_hex(&key, &data))
                }
                "hmacSha256Base64" => {
                    let key = decode_bytes_field(payload.key, payload.key_base64)?;
                    Ok(util::hmac_sha256_base64(&key, &data))
                }
                other => Err(format!("unknown crypto operation `{other}`")),
            }
        })();
        match res {
            Ok(val) => format!("OK:{val}"),
            Err(err) => format!("ERR:{err}"),
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_crypto", crypto_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let asset_fn = Function::new(ctx.clone(), move |path: String, mode: String| -> String {
        let Some(root) = &plugin_root else {
            return "ERR:plugin has no asset directory".into();
        };
        let rel: ResourcePath = match path.parse() {
            Ok(rel) => rel,
            Err(e) => return format!("ERR:invalid asset path: {e}"),
        };
        let res = match mode.as_str() {
            "text" => read_plugin_text(root, &rel, MAX_ASSET_BYTES),
            "base64" => {
                read_plugin_bytes(root, &rel, MAX_ASSET_BYTES).map(|b| util::base64_encode(&b))
            }
            other => Err(format!("unknown asset read mode `{other}`")),
        };
        match res {
            Ok(val) => format!("OK:{val}"),
            Err(err) => format!("ERR:{err}"),
        }
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_asset_read", asset_fn)
        .map_err(|e| ScriptError::Init(e.to_string()))?;

    let ext_fn = Function::new(ctx.clone(), move |point: String| -> String {
        let Some(snapshot) = &extensions_snapshot else {
            return "[]".into();
        };
        let guard = snapshot.read().unwrap_or_else(PoisonError::into_inner);
        let Some(list) = guard.get(&point) else {
            return "[]".into();
        };
        let active: Vec<&serde_json::Value> = list
            .iter()
            .filter(|item| {
                !item
                    .disabled
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Relaxed))
            })
            .map(|item| &item.entry)
            .collect();
        serde_json::to_string(&active).unwrap_or_else(|_| "[]".into())
    })
    .map_err(|e| ScriptError::Init(e.to_string()))?;
    globals
        .set("__host_extensions_list", ext_fn)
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
