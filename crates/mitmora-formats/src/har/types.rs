//! The HAR 1.2 document structure (<http://www.softwareishard.com/blog/har-12-spec/>).
//!
//! Every field has a default so that files from other tools with missing fields still load;
//! optional fields are left out when writing.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Top level of a HAR file, as read. (Writing streams the same structure, see `HarWriter`.)
#[derive(Deserialize)]
pub(super) struct Har {
    pub log: Log,
}

/// The `log` object. Entries stay raw JSON here, so one bad entry does not reject the file.
#[derive(Deserialize)]
pub(super) struct Log {
    #[serde(default)]
    pub entries: Vec<Value>,
}

/// The application that wrote the file.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Creator {
    pub name: String,
    pub version: String,
}

/// One request/response exchange.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Entry {
    pub started_date_time: String,
    pub time: f64,
    pub request: HarRequest,
    pub response: HarResponse,
    pub cache: Map<String, Value>,
    pub timings: Timings,
    #[serde(rename = "serverIPAddress", skip_serializing_if = "Option::is_none")]
    pub server_ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(rename = "_resourceType", skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(rename = "_webSocketMessages", skip_serializing_if = "Option::is_none")]
    pub web_socket_messages: Option<Vec<WebSocketEntry>>,
    #[serde(rename = "_mitmoraInProgress", skip_serializing_if = "Option::is_none")]
    pub in_progress: Option<bool>,
    #[serde(
        rename = "_mitmoraWebSocketOmitted",
        skip_serializing_if = "Option::is_none"
    )]
    pub omitted: Option<OmittedMessages>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct OmittedMessages {
    pub messages: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct HarRequest {
    pub method: String,
    pub url: String,
    pub http_version: String,
    pub cookies: Vec<HarCookie>,
    pub headers: Vec<NameValue>,
    pub query_string: Vec<NameValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_data: Option<PostData>,
    pub headers_size: i64,
    pub body_size: i64,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct HarResponse {
    pub status: u16,
    pub status_text: String,
    pub http_version: String,
    pub cookies: Vec<HarCookie>,
    pub headers: Vec<NameValue>,
    pub content: Content,
    #[serde(rename = "redirectURL")]
    pub redirect_url: String,
    pub headers_size: i64,
    pub body_size: i64,
    /// Why the exchange has no response (Chrome and mitmproxy extension).
    #[serde(rename = "_error", skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A header, query parameter or form field. Reads both `{"name", "value"}` objects and
/// `[name, value]` pairs (as Slack writes them).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(from = "NameValueRepr")]
pub(super) struct NameValue {
    pub name: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NameValueRepr {
    Object {
        name: String,
        #[serde(default)]
        value: String,
    },
    Pair(String, String),
}

impl From<NameValueRepr> for NameValue {
    fn from(repr: NameValueRepr) -> Self {
        let (NameValueRepr::Object { name, value } | NameValueRepr::Pair(name, value)) = repr;
        Self { name, value }
    }
}

impl NameValue {
    pub(super) fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct HarCookie {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct PostData {
    pub mime_type: String,
    pub params: Vec<NameValue>,
    pub text: String,
    /// `base64` for a body that is not text (as for response content; not in the HAR spec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    /// Original total byte size when the captured body was truncated (Mitmora HAR extension).
    #[serde(
        rename = "_mitmoraTruncatedSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub truncated_size: Option<u64>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct Content {
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<i64>,
    pub mime_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Original total byte size when the captured body was truncated (Mitmora HAR extension).
    #[serde(
        rename = "_mitmoraTruncatedSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub truncated_size: Option<u64>,
}

/// Phase durations in milliseconds; `-1` when not applicable. `connect` includes `ssl`.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct Timings {
    pub connect: f64,
    pub ssl: f64,
    pub send: f64,
    pub wait: f64,
    pub receive: f64,
}

/// A WebSocket message (Chrome's `_webSocketMessages` extension, also written by mitmproxy).
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct WebSocketEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub time: f64,
    pub opcode: u8,
    pub data: String,
}
