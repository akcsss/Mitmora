//! Reviewed capture snapshots shared by desktop exports and saved sessions.

use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use mitmora_formats::{ExportFormat, mitm::write_flow};
use mitmora_model::{Flow, FlowId};
use mitmora_store::FlowStore;

use super::{har, payload};
use crate::ServiceError;

/// Counts for the HTTP portion of a reviewed selection. Truncated and incomplete can overlap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HarSummary {
    /// HTTP exchanges that will be written.
    pub http: usize,
    /// Exchanges with a partial request, response or WebSocket message log.
    pub truncated: usize,
    /// Exchanges still in progress or without a response.
    pub incomplete: usize,
    /// Transport flows that the HAR format cannot represent.
    pub excluded: usize,
}

/// File types which can be produced from one reviewed selection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum BatchFormat {
    /// HTTP Archive.
    #[default]
    Har,
    /// Native mitmproxy records, including transport flows.
    Mitm,
    /// A text file with one cURL command per request.
    Curl,
    /// Byte-preserving HTTP messages, separated by a blank line.
    Http,
}

/// Results available only after the completed file has been published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchReport {
    /// Number of entries written in the selected format.
    pub count: usize,
    /// Actual bytes, including metadata and encoding overhead.
    pub bytes: u64,
}

/// Holds the exact snapshots the user reviewed, including non-HTTP entries.
pub struct FlowBatch {
    store: Arc<FlowStore>,
    pub(crate) flows: Vec<Arc<Flow>>,
    summary: HarSummary,
    /// Retained request body bytes. Excludes framing and headers.
    pub request_bytes: u64,
    /// Retained response body bytes. Excludes framing and headers.
    pub response_bytes: u64,
    /// Common client IP if the selection belongs to just one source.
    pub source: Option<IpAddr>,
}

impl std::fmt::Debug for FlowBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowBatch")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

impl FlowBatch {
    pub(crate) fn new(store: Arc<FlowStore>, ids: Option<&[FlowId]>) -> Self {
        let flows = match ids {
            Some(ids) => store.get_many(ids),
            None => store.all(),
        };
        Self::from_flows(store, flows)
    }

    /// Returns the ordered ids of every flow frozen in this batch.
    pub fn flow_ids(&self) -> Vec<FlowId> {
        self.flows.iter().map(|flow| flow.id()).collect()
    }

    pub(crate) fn from_flows(store: Arc<FlowStore>, flows: Vec<Arc<Flow>>) -> Self {
        let mut summary = HarSummary::default();
        let mut request_bytes = 0u64;
        let mut response_bytes = 0u64;
        let mut source = None;
        for (i, flow) in flows.iter().enumerate() {
            let ip = Some(flow.client_ip());
            if i == 0 {
                source = ip;
            } else if source != ip {
                source = None;
            }
            let Flow::Http(http) = flow.as_ref() else {
                summary.excluded += 1;
                continue;
            };
            summary.http += 1;
            request_bytes = request_bytes.saturating_add(http.request.body.retained_size());
            if let Some(resp) = &http.response {
                response_bytes = response_bytes.saturating_add(resp.body.retained_size());
            }
            if http.in_progress_at_capture() || http.response.is_none() {
                summary.incomplete += 1;
            }
            if http.request.body.is_truncated()
                || http
                    .response
                    .as_ref()
                    .is_some_and(|r| r.body.is_truncated())
                || http
                    .websocket
                    .as_ref()
                    .is_some_and(|ws| ws.messages.omitted().messages != 0)
            {
                summary.truncated += 1;
            }
        }
        Self {
            store,
            flows,
            summary,
            request_bytes,
            response_bytes,
            source,
        }
    }

    /// Exact HTTP inclusion and omission counts without reading body files.
    pub fn summary(&self) -> HarSummary {
        self.summary
    }

    /// Number of entries for this output. Only .mitm can include non-HTTP traffic.
    pub fn count(&self, format: BatchFormat) -> usize {
        if format == BatchFormat::Mitm {
            self.flows.len()
        } else {
            self.summary.http
        }
    }

    /// Capture times in output order.
    pub fn timestamps(&self) -> impl Iterator<Item = f64> + '_ {
        self.flows.iter().map(|flow| flow.timestamp_created())
    }

    /// Writes the reviewed bytes atomically. A failed read leaves the old file intact.
    pub fn write(&self, path: &Path, format: BatchFormat) -> Result<BatchReport, ServiceError> {
        payload::write_file(path, |writer| self.write_to(writer, format))
            .map(|(count, bytes)| BatchReport { count, bytes })
            .map_err(|error| {
                let code = if format == BatchFormat::Har {
                    "har_write_failed"
                } else {
                    "flow_file_write_failed"
                };
                ServiceError::new(code, format!("{}: {error}", path.display()))
            })
    }

    pub(crate) fn write_to(
        &self,
        mut output: &mut dyn Write,
        format: BatchFormat,
    ) -> io::Result<usize> {
        if format == BatchFormat::Har {
            return har::encode(&self.store, self.flows.iter().cloned(), output);
        }
        let mut count = 0;
        for flow in &self.flows {
            if format == BatchFormat::Mitm {
                write_flow(&mut output, flow, |body| self.store.read_body(body))?;
            } else if let Flow::Http(http) = flow.as_ref() {
                if format == BatchFormat::Curl {
                    let command = payload::command(&self.store, http, ExportFormat::Curl)
                        .map_err(io::Error::other)?;
                    writeln!(output, "{command}")?;
                } else {
                    let body = self.store.read_body(&http.request.body)?;
                    let response = http
                        .response
                        .as_ref()
                        .map(|r| self.store.read_body(&r.body))
                        .transpose()?;
                    let bytes = mitmora_formats::export::raw_http(
                        http,
                        ExportFormat::RawHttp,
                        &body,
                        response.as_deref(),
                    )
                    .map_err(io::Error::other)?;
                    if count > 0 {
                        output.write_all(b"\r\n\r\n")?;
                    }
                    output.write_all(&bytes)?;
                }
            } else {
                continue;
            }
            count += 1;
        }
        Ok(count)
    }
}
