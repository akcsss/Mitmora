//! The flow store as scripts see it through `mitmora.flows` (permission `flows: read`).

use std::sync::Arc;

use mitmora_filter::Filter;
use mitmora_model::{Body, Flow, FlowId, Headers, HttpFlow};
use mitmora_plugins::{FlowBodies, PluginFlowSource, ScriptBody};
use mitmora_store::FlowStore;
use serde_json::{Value, json};

use crate::backend::flows::flow_matches;

/// [`PluginFlowSource`] over the runtime's flow store.
pub(crate) struct RuntimeFlowSource {
    pub(crate) store: Arc<FlowStore>,
}

impl PluginFlowSource for RuntimeFlowSource {
    fn list(&self, filter: Option<&str>, limit: usize) -> Result<Vec<Value>, String> {
        let filter = filter
            .map(|expr| Filter::parse(expr).map_err(|error| error.to_string()))
            .transpose()?;
        let mut flows: Vec<Value> = self
            .store
            .all()
            .iter()
            .rev()
            .filter(|flow| {
                filter
                    .as_ref()
                    .is_none_or(|f| flow_matches(&self.store, flow, f))
            })
            .take(limit)
            .map(|flow| summary(flow))
            .collect();
        flows.reverse();
        Ok(flows)
    }

    fn get(&self, id: &str, bodies: FlowBodies) -> Result<Option<Value>, String> {
        let Ok(id) = id.parse::<FlowId>() else {
            return Ok(None);
        };
        Ok(self.store.get(id).map(|flow| self.detail(&flow, bodies)))
    }

    fn har(&self, ids: &[String]) -> Result<String, String> {
        /// Maximum serialized HAR size returned to a script plugin in one call (16 MiB).
        const MAX_PLUGIN_HAR_BYTES: usize = 16 * 1024 * 1024;
        struct BoundedWriter {
            buf: Vec<u8>,
            limit: usize,
        }
        impl std::io::Write for BoundedWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if self.buf.len().saturating_add(data.len()) > self.limit {
                    return Err(std::io::Error::other(format!(
                        "HAR export exceeds plugin limit ({} bytes)",
                        self.limit
                    )));
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let ids: Vec<FlowId> = ids.iter().filter_map(|id| id.parse().ok()).collect();
        let mut output = BoundedWriter {
            buf: Vec::new(),
            limit: MAX_PLUGIN_HAR_BYTES,
        };
        crate::backend::har::write_flows(&self.store, &ids, &mut output)
            .map_err(|error| error.to_string())?;
        String::from_utf8(output.buf).map_err(|error| error.to_string())
    }
}

fn summary(flow: &Flow) -> Value {
    match flow {
        Flow::Http(http) => {
            let response = http.response.as_ref();
            json!({
                "id": http.id.to_string(),
                "clientIp": flow.client_ip(),
                "type": "http",
                "method": http.request.method_str(),
                "url": http.request.pretty_url(),
                "host": http.request.pretty_host(),
                "statusCode": response.map(|r| r.status_code),
                "contentType": response.and_then(|r| r.headers.get_str("content-type")),
                "size": response.map_or(http.request.body.size(), |r| r.body.size()),
                "timestamp": http.timestamp_created,
                "durationMs": http.request.timestamp_start.zip(response.and_then(|r| r.timestamp_end))
                    .map(|(start, end)| ((end - start) * 1000.0).max(0.0)),
                "mark": http.marked,
                "comment": http.comment,
                "error": http.error.as_ref().map(|e| &e.msg),
            })
        }
        other => json!({
            "id": other.id().to_string(),
            "clientIp": other.client_ip(),
            "type": other.protocol(),
        }),
    }
}

impl RuntimeFlowSource {
    fn detail(&self, flow: &Flow, bodies: FlowBodies) -> Value {
        let Flow::Http(http) = flow else {
            return summary(flow);
        };
        let mut detail = summary(flow);
        detail["request"] = self.request(http, bodies != FlowBodies::None);
        detail["response"] = http.response.as_ref().map_or(Value::Null, |response| {
            let mut value = json!({
                "statusCode": response.status_code,
                "reason": response.reason_str(),
                "httpVersion": String::from_utf8_lossy(&response.http_version),
                "headers": header_pairs(&response.headers),
                "bodySize": response.body.size(),
            });
            if bodies == FlowBodies::All {
                self.attach_body(&mut value, &response.headers, &response.body);
            }
            value
        });
        detail
    }

    fn request(&self, http: &HttpFlow, include_body: bool) -> Value {
        let request = &http.request;
        let mut value = json!({
            "method": request.method_str(),
            "url": request.pretty_url(),
            "httpVersion": String::from_utf8_lossy(&request.http_version),
            "headers": header_pairs(&request.headers),
            "bodySize": request.body.size(),
        });
        if include_body {
            self.attach_body(&mut value, &request.headers, &request.body);
        }
        value
    }

    /// Adds `bodyText` or `bodyBase64`, reading a spilled body back from disk.
    fn attach_body(&self, value: &mut Value, headers: &Headers, body: &Body) {
        let Ok(raw) = self.store.read_body(body) else {
            return;
        };
        let body = ScriptBody::new(headers, &raw);
        if let Some(text) = body.body_text {
            value["bodyText"] = Value::String(text);
        }
        if let Some(base64) = body.body_base64 {
            value["bodyBase64"] = Value::String(base64);
        }
    }
}

fn header_pairs(headers: &Headers) -> Vec<[String; 2]> {
    headers
        .iter()
        .map(|(name, value)| {
            [
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ]
        })
        .collect()
}
