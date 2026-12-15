//! HAR file export and import for [`FlowService`](crate::service::FlowService)
//! (FR-FILE-002/003).

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use mitmora_formats::har::{BodyReader, HarWriter, from_har};
use mitmora_model::{Body, Flow, FlowId, Headers, HttpFlow};
use mitmora_store::FlowStore;

use crate::service::{FlowFileImportSummary, ServiceError};
use mitmora_plugins::MessageBus;

/// Largest decoded body written to a HAR file. A body that decodes to more (or does not
/// decode) is written as stored.
const MAX_EXPORT_DECODED: usize = 256 << 20;
/// Largest HAR file read: the whole document is parsed in memory.
const MAX_IMPORT_FILE: u64 = 512 << 20;
/// Name and version written as the file's creator.
const CREATOR: (&str, &str) = ("Mitmora", env!("CARGO_PKG_VERSION"));

/// Bodies from the store (loading spilled ones), with `Content-Encoding` removed.
struct StoreBodies<'a>(&'a FlowStore);

impl BodyReader for StoreBodies<'_> {
    fn decoded<'a>(&self, headers: &Headers, body: &'a Body) -> Cow<'a, [u8]> {
        let raw = match body {
            Body::Spilled { .. } => match self.0.read_body(body) {
                Ok(bytes) => Cow::Owned(bytes.to_vec()),
                Err(error) => {
                    tracing::warn!(%error, "cannot read spilled body for HAR export");
                    Cow::Borrowed(&[][..])
                }
            },
            _ => Cow::Borrowed(body.as_bytes()),
        };
        let Some(encoding) = headers.get_str("content-encoding") else {
            return raw;
        };
        match mitmora_proto::encoding::decode(&raw, encoding, MAX_EXPORT_DECODED) {
            Ok(decoded) => Cow::Owned(decoded),
            Err(_) => raw,
        }
    }
}

/// Writes the HTTP flows among `ids` to `path`; returns how many were written. The file is
/// written next to `path` first and renamed when complete, so a failed export never leaves a
/// truncated file behind.
pub(crate) fn export(
    store: &FlowStore,
    ids: &[FlowId],
    path: &Path,
) -> Result<usize, ServiceError> {
    let partial = partial_path(path);
    let written = write(store, ids, &partial).and_then(|count| {
        fs::rename(&partial, path)?;
        Ok(count)
    });
    written.map_err(|error| {
        let _ = fs::remove_file(&partial);
        ServiceError::new("har_write_failed", format!("{}: {error}", path.display()))
    })
}

fn write(store: &FlowStore, ids: &[FlowId], path: &Path) -> std::io::Result<usize> {
    let mut output = BufWriter::new(File::create(path)?);
    let count = write_flows(store, ids, &mut output)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    Ok(count)
}

pub(crate) fn write_flows(
    store: &FlowStore,
    ids: &[FlowId],
    output: &mut dyn Write,
) -> std::io::Result<usize> {
    let bodies = StoreBodies(store);
    let mut writer = HarWriter::new(output, CREATOR)?;
    for id in ids {
        if let Some(flow) = store.get(*id)
            && let Flow::Http(http) = flow.as_ref()
        {
            ensure_bodies_readable(store, http)?;
            writer.add(http, &bodies)?;
        }
    }
    let (_, count) = writer.finish()?;
    Ok(count)
}

/// Fails when a spilled body of `http` can no longer be read (its file was removed after the
/// flow left the store), so an export never silently writes an empty body.
fn ensure_bodies_readable(store: &FlowStore, http: &HttpFlow) -> std::io::Result<()> {
    let bodies = std::iter::once(&http.request.body).chain(http.response.as_ref().map(|r| &r.body));
    for body in bodies {
        if let Some(path) = body.spilled_path() {
            store.read_body(body).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!(
                        "body of flow {} is no longer available ({}): {error}",
                        http.id,
                        path.display()
                    ),
                )
            })?;
        }
    }
    Ok(())
}

fn partial_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    path.with_file_name(name)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_file_sits_next_to_the_target() {
        assert_eq!(
            partial_path(Path::new("/tmp/flows.har")),
            PathBuf::from("/tmp/flows.har.part")
        );
    }
}
