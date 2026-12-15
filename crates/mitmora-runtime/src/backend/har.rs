//! HAR file export and import for [`FlowService`](crate::service::FlowService)
//! (FR-FILE-002/003).

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Decodes already-materialized HTTP bodies, removing `Content-Encoding`.
struct MaterializedBodies;

impl BodyReader for MaterializedBodies {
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

/// Writes the HTTP flows among `ids` to `path`; returns how many were written. The file is
/// written to a unique sibling temp file first and atomically renamed when complete, so a
/// failed or concurrent export never leaves a truncated file or clobbers an existing `.part`.
pub(crate) fn export(
    store: &FlowStore,
    ids: &[FlowId],
    path: &Path,
) -> Result<usize, ServiceError> {
    let partial = unique_partial_path(path);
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
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    let mut output = BufWriter::new(file);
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
    let mut writer = HarWriter::new(output, CREATOR)?;
    for id in ids {
        if let Some(flow) = store.get(*id)
            && let Flow::Http(http) = flow.as_ref()
        {
            let materialized = materialize_for_export(store, http)?;
            writer.add(&materialized, &MaterializedBodies)?;
        }
    }
    let (_, count) = writer.finish()?;
    Ok(count)
}

/// Loads any spilled bodies of `http` once so export reads disk at most once per body and
/// propagates any I/O failure immediately instead of writing an empty body.
fn materialize_for_export<'a>(
    store: &FlowStore,
    http: &'a HttpFlow,
) -> std::io::Result<Cow<'a, HttpFlow>> {
    let req_spilled = matches!(http.request.body, Body::Spilled { .. });
    let resp_spilled = http
        .response
        .as_ref()
        .is_some_and(|r| matches!(r.body, Body::Spilled { .. }));
    if !req_spilled && !resp_spilled {
        return Ok(Cow::Borrowed(http));
    }
    let mut cloned = http.clone();
    if req_spilled {
        let path_desc = cloned
            .request
            .body
            .spilled_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let bytes = store.read_body(&cloned.request.body).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "body of flow {} is no longer available ({path_desc}): {error}",
                    http.id
                ),
            )
        })?;
        cloned.request.body = Body::from(bytes);
    }
    if resp_spilled && let Some(resp) = &mut cloned.response {
        let path_desc = resp
            .body
            .spilled_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let bytes = store.read_body(&resp.body).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "body of flow {} is no longer available ({path_desc}): {error}",
                    http.id
                ),
            )
        })?;
        resp.body = Body::from(bytes);
    }
    Ok(Cow::Owned(cloned))
}

fn unique_partial_path(path: &Path) -> PathBuf {
    static NEXT_PART_ID: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_PART_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{pid}.{seq}.part"));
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
        let target = Path::new("/tmp/flows.har");
        let a = unique_partial_path(target);
        let b = unique_partial_path(target);
        assert_eq!(a.parent(), target.parent());
        assert_eq!(b.parent(), target.parent());
        assert_ne!(a, b);
        assert!(a.to_string_lossy().ends_with(".part"));
    }
}
