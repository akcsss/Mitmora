//! Flow inspection, editing, interception, replay, diff and export (`FlowService`).

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_formats::ExportFormat;
use mitmora_model::{Body, Flow, FlowId, Headers};
use serde::{Deserialize, Serialize};

use crate::service::{ContentViewOutput, ServiceError};

/// Flow file formats supported by CLI and MCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowFileFormat {
    /// Native mitmproxy typed netstrings.
    Mitm,
    /// HAR 1.2.
    Har,
}

/// Result of importing a flow file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowFileImportSummary {
    /// Flows added to the store.
    pub imported: usize,
    /// Entries that could not be read and were left out.
    pub skipped: usize,
}

/// Metadata describing a registered content view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentViewInfo {
    /// Stable view id (e.g. `"json"`, `"hex"`).
    pub id: String,
    /// Human-readable display name (e.g. `"JSON"`, `"Hex Dump"`).
    pub name: String,
}

/// Editable fields of an HTTP request or response.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePatch {
    /// Replacement HTTP method (request only).
    pub method: Option<String>,
    /// Replacement URL (request only; updates host/port/path/Host header).
    pub url: Option<String>,
    /// Replacement status code (response only).
    pub status_code: Option<u16>,
    /// Replacement reason phrase (response only).
    pub reason: Option<String>,
    /// Replacement header list (preserves order and case).
    pub headers: Option<Vec<(String, String)>>,
    /// Incremental header updates applied after `headers` (replaces existing header or appends).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_headers: Option<Vec<(String, String)>>,
    /// Header names to remove (case-insensitive), applied after `headers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_headers: Option<Vec<String>>,
    /// Replacement raw body bytes (updates `Content-Length` unless chunked).
    pub body: Option<Vec<u8>>,
    /// Replacement body given as decoded content. It is re-encoded with the message's
    /// resulting `Content-Encoding` so headers and bytes stay consistent; takes precedence over
    /// `body`. Used by editors that show decoded text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded_body: Option<Vec<u8>>,
}

/// Editable fields applied to an HTTP flow (either in-store or while intercepted).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowPatch {
    /// Request edits.
    pub request: Option<MessagePatch>,
    /// Response edits (applied if a response exists, or creates a synthetic response when
    /// `status_code` is provided).
    pub response: Option<MessagePatch>,
    /// Replacement marker string.
    pub marked: Option<String>,
    /// Replacement comment string.
    pub comment: Option<String>,
}

/// Difference for a single header field between two flows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderDiff {
    /// Header name.
    pub name: String,
    /// Value(s) on the left flow.
    pub left: Vec<String>,
    /// Value(s) on the right flow.
    pub right: Vec<String>,
}

/// Structural diff between two HTTP flows (FR-VIEW-009, FR-MCP-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDiff {
    /// Left flow id.
    pub left_id: String,
    /// Right flow id.
    pub right_id: String,
    /// `(left_method, right_method)` if they differ.
    pub method: Option<(String, String)>,
    /// `(left_url, right_url)` if they differ.
    pub url: Option<(String, String)>,
    /// `(left_status, right_status)` if they differ.
    pub status_code: Option<(Option<u16>, Option<u16>)>,
    /// Request header differences.
    pub request_headers: Vec<HeaderDiff>,
    /// Response header differences.
    pub response_headers: Vec<HeaderDiff>,
    /// Unified text diff lines for the decoded request body (empty if equal).
    pub request_body_diff: Vec<String>,
    /// Unified text diff lines for the decoded response body (empty if equal).
    pub response_body_diff: Vec<String>,
}

/// Queries, edits, intercepts, replays and exports flows (FR-VIEW-*, FR-ACT-*, FR-MCP-002).
#[async_trait]
pub trait FlowService: Send + Sync {
    /// Lists flows matching an optional mitmproxy filter expression, paginated.
    fn list(
        &self,
        filter: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Arc<Flow>>, ServiceError>;

    /// Counts flows matching an optional mitmproxy filter expression.
    fn count(&self, filter: Option<&str>) -> Result<usize, ServiceError>;

    /// Returns all stored flows in creation order (for background UI indexing).
    fn all_flows(&self) -> Vec<Arc<Flow>>;

    /// Validates a mitmproxy filter expression, returning a positioned parse error on failure.
    fn validate_filter(&self, expr: &str) -> Result<(), mitmora_filter::ParseError>;

    /// Returns one flow snapshot by id.
    fn get(&self, id: FlowId) -> Option<Arc<Flow>>;

    /// Whether a flow has local user edits that can be reverted.
    fn is_modified(&self, id: FlowId) -> bool;

    /// Full-text search across URL, headers and cached body bytes (FR-VIEW-007).
    fn search(&self, query: &str, limit: usize) -> Vec<FlowId>;

    /// Reads the raw bytes of a body (loading from disk when spilled).
    fn read_body(&self, body: &Body) -> Result<Bytes, ServiceError>;

    /// Reads and content-decodes (`gzip`/`deflate`/`br`/`zstd`) a message body.
    fn decode_body(&self, headers: &Headers, body: &Body) -> Result<Bytes, ServiceError>;

    /// Lists all registered content views.
    fn content_views(&self) -> Vec<ContentViewInfo>;

    /// Renders decoded bytes with either a chosen view id or automatic detection.
    fn render_content(
        &self,
        view_id: Option<&str>,
        data: &[u8],
        content_type: Option<&str>,
        grpc_encoding: Option<&str>,
    ) -> Result<(String, ContentViewOutput), ServiceError>;

    /// Exports a flow as cURL, raw HTTP, JS `fetch`, or Python `requests` (FR-VIEW-010).
    fn export_flow(&self, id: FlowId, format: ExportFormat) -> Result<String, ServiceError>;

    /// Freezes the requested snapshots for inspection and subsequent export.
    /// `None` includes the whole store, even if a viewer has paused its list.
    fn prepare_export(&self, ids: Option<&[FlowId]>) -> crate::FlowBatch;

    /// Writes the HTTP flows among `ids`, in that order, as a HAR 1.2 file at `path`
    /// (FR-FILE-002/003). Bodies are written decoded; other flows and unknown ids are left out.
    /// Returns the number of entries written. Blocking: call it off the UI thread.
    fn export_har(&self, ids: &[FlowId], path: &Path) -> Result<usize, ServiceError>;

    /// Adds the flows of the HAR file at `path` to the store (FR-FILE-002). Blocking.
    fn import_har(&self, path: &Path) -> Result<FlowFileImportSummary, ServiceError>;

    /// Writes a capture to an open stream, returning the number of flows written. Blocking.
    fn write_flow_file(
        &self,
        ids: &[FlowId],
        format: FlowFileFormat,
        output: &mut dyn Write,
    ) -> Result<usize, ServiceError>;

    /// Loads a capture from an open stream and publishes the imported flows. Blocking.
    fn read_flow_file(
        &self,
        format: FlowFileFormat,
        input: &mut dyn Read,
    ) -> Result<FlowFileImportSummary, ServiceError>;

    /// Computes a structural diff between two HTTP flows (FR-VIEW-009).
    fn diff_flows(&self, left: FlowId, right: FlowId) -> Result<FlowDiff, ServiceError>;

    /// Sets a flow's marker (FR-ACT-004).
    fn set_mark(&self, id: FlowId, mark: String) -> Result<Arc<Flow>, ServiceError>;

    /// Sets a flow's comment (FR-ACT-004).
    fn set_comment(&self, id: FlowId, comment: String) -> Result<Arc<Flow>, ServiceError>;

    /// Applies edits to a stored HTTP flow (records pre-edit snapshot for revert).
    fn update_flow(&self, id: FlowId, patch: FlowPatch) -> Result<Arc<Flow>, ServiceError>;

    /// Duplicates a flow under a new id (FR-ACT-003).
    fn duplicate(&self, id: FlowId) -> Result<Arc<Flow>, ServiceError>;

    /// Reverts user edits made to a flow (FR-ACT-003).
    fn revert(&self, id: FlowId) -> Result<Arc<Flow>, ServiceError>;

    /// Deletes one flow from the store (FR-ACT-003).
    fn delete(&self, id: FlowId) -> bool;

    /// Clears all stored flows (FR-ACT-003).
    fn clear(&self);

    /// Sets or clears the intercept filter expression (`None` disables filter).
    fn set_intercept_filter(&self, filter: Option<&str>) -> Result<(), ServiceError>;

    /// Current intercept filter expression, if any.
    fn intercept_filter(&self) -> Option<String>;

    /// Enables or pauses interception while keeping the filter.
    fn set_intercept_active(&self, active: bool);

    /// Whether interception is currently active.
    fn is_intercept_active(&self) -> bool;

    /// Identifiers of flows currently paused at an interception breakpoint.
    fn intercepted_flows(&self) -> Vec<FlowId>;

    /// Resumes a paused flow, optionally applying `patch` first (FR-ACT-001).
    fn resume_flow(&self, id: FlowId, patch: Option<FlowPatch>) -> Result<bool, ServiceError>;

    /// Kills a paused flow (FR-ACT-001).
    fn kill_flow(&self, id: FlowId) -> bool;

    /// Resumes every paused flow unchanged (FR-ACT-001).
    fn resume_all(&self) -> usize;

    /// Replays a stored HTTP flow (optionally applying `patch` before sending, FR-ACT-002).
    async fn replay(&self, id: FlowId, patch: Option<FlowPatch>)
    -> Result<Arc<Flow>, ServiceError>;
}
