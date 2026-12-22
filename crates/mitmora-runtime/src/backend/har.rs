//! HAR file export and import for [`FlowService`](crate::service::FlowService)
//! (FR-FILE-002/003).

use std::borrow::Cow;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;

use mitmora_formats::har::{BodyReader, HarWriter, from_har};
use mitmora_model::{Body, Flow, FlowId, Headers};
use mitmora_store::FlowStore;

use crate::service::{FlowFileImportSummary, ServiceError};
use mitmora_plugins::MessageBus;

/// Largest decoded body written to a HAR file. A body that decodes to more (or does not
/// decode) is written as stored.
pub(super) const MAX_EXPORT_DECODED: usize = 256 << 20;
/// Largest HAR file read: the whole document is parsed in memory.
const MAX_IMPORT_FILE: u64 = 512 << 20;
/// Name and version written as the file's creator.
const CREATOR: (&str, &str) = ("Mitmora", env!("CARGO_PKG_VERSION"));

/// Removes `Content-Encoding` from exported bodies.
struct DecodedBodies;

impl BodyReader for DecodedBodies {
    fn decoded<'a>(&self, headers: &Headers, body: &'a Body) -> Cow<'a, [u8]> {
        let raw = Cow::Borrowed(body.as_bytes());
        let Some(encoding) = headers.get_str("content-encoding") else {
            return raw;
        };
        match mitmora_proto::encoding::decode(&raw, encoding, MAX_EXPORT_DECODED) {
            Ok(decoded) => Cow::Owned(decoded),
            Err(_) => raw,
        }
    }
}

pub(crate) fn write_flows(
    store: &FlowStore,
    ids: &[FlowId],
    output: &mut dyn Write,
) -> std::io::Result<usize> {
    encode(ids.iter().filter_map(|id| store.get(*id)), output)
}

pub(super) fn encode(
    flows: impl Iterator<Item = Arc<Flow>>,
    output: &mut dyn Write,
) -> std::io::Result<usize> {
    let mut writer = HarWriter::new(output, CREATOR)?;
    for flow in flows {
        if let Flow::Http(http) = flow.as_ref() {
            writer.add(http, &DecodedBodies)?;
        }
    }
    let (_, count) = writer.finish()?;
    Ok(count)
}

/// Adds the flows of the HAR file at `path` to `store`, announcing each one on `bus`.
pub(crate) fn import(
    store: &FlowStore,
    bus: &MessageBus,
    path: &Path,
) -> Result<FlowFileImportSummary, ServiceError> {
    let mut input = File::open(path).map_err(|error| {
        ServiceError::new("har_read_failed", format!("{}: {error}", path.display()))
    })?;
    let size = input
        .metadata()
        .map_err(|error| {
            ServiceError::new("har_read_failed", format!("{}: {error}", path.display()))
        })?
        .len();
    if size > MAX_IMPORT_FILE {
        return Err(ServiceError::new(
            "har_too_large",
            format!(
                "{} is {size} bytes; at most {MAX_IMPORT_FILE} can be imported",
                path.display()
            ),
        ));
    }
    read_flows(store, bus, &mut input)
}

pub(crate) fn read_flows(
    store: &FlowStore,
    bus: &MessageBus,
    input: &mut dyn Read,
) -> Result<FlowFileImportSummary, ServiceError> {
    let mut data = Vec::new();
    let size = input
        .take(MAX_IMPORT_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|error| ServiceError::new("har_read_failed", error.to_string()))?;
    if size as u64 > MAX_IMPORT_FILE {
        return Err(ServiceError::new(
            "har_too_large",
            "HAR files must be at most 512 MiB",
        ));
    }
    let import =
        from_har(&data).map_err(|error| ServiceError::new("har_invalid", error.to_string()))?;
    let _ = bus;
    let imported = import.flows.len();
    for flow in import.flows {
        store.upsert(Flow::Http(flow));
    }
    Ok(FlowFileImportSummary {
        imported,
        skipped: import.skipped,
    })
}
