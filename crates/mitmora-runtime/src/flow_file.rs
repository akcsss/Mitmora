//! Native flow files at the runtime boundary and incremental CLI recording.

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

use bytes::Bytes;
use mitmora_formats::mitm::{read_flow, write_flow};
use mitmora_model::{Body, Flow, FlowId};
use mitmora_store::FlowStore;

use crate::{FlowFileImportSummary, ServiceError};

pub(crate) fn write(
    store: &FlowStore,
    ids: &[FlowId],
    mut output: &mut dyn Write,
) -> io::Result<usize> {
    let mut written = 0;
    for id in ids {
        if let Some(flow) = store.get(*id) {
            write_flow(&mut output, &flow, |body| store.read_body(body))?;
            written += 1;
        }
    }
    Ok(written)
}

pub(crate) fn read(
    store: &FlowStore,
    input: &mut dyn Read,
) -> Result<FlowFileImportSummary, ServiceError> {
    let flows = snapshots(input)?;
    let imported = flows.len();
    for flow in flows {
        store.upsert(flow);
    }
    Ok(FlowFileImportSummary {
        imported,
        skipped: 0,
    })
}

pub(crate) const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Collect and validate the whole file before the first insertion into the live store.
pub(crate) fn snapshots(input: &mut dyn Read) -> Result<Vec<Flow>, ServiceError> {
    let mut input = BufReader::new(input.take(MAX_BYTES + 1));
    let mut flows = Vec::new();
    while let Some(mut flow) = read_flow(&mut input)
        .map_err(|error| ServiceError::new("mitm_read_failed", error.to_string()))?
    {
        // Each open yields independent, inactive snapshots, even if the originals still exist.
        match &mut flow {
            Flow::Http(flow) => flow.id = FlowId::new(),
            Flow::Tcp(flow) | Flow::Udp(flow) | Flow::Dns(flow) => flow.id = FlowId::new(),
            _ => return Err(ServiceError::new("mitm_read_failed", "unknown flow type")),
        }
        flows.push(flow);
    }
    if input.get_ref().limit() == 0 {
        return Err(ServiceError::new(
            "mitm_too_large",
            "flow files must be at most 512 MiB",
        ));
    }
    Ok(flows)
}

/// Incrementally writes completed flows to a new mitmproxy file.
#[derive(Debug)]
pub struct FlowRecording {
    writer: Mutex<io::Result<BufWriter<File>>>,
}

impl FlowRecording {
    /// Creates a new recording. An existing file at `path` is protected from overwrites.
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = File::options().write(true).create_new(true).open(path)?;
        Ok(Self {
            writer: Mutex::new(Ok(BufWriter::new(file))),
        })
    }

    /// Writes an already-loaded flow to the recording.
    pub fn add(&self, flow: &Flow) -> io::Result<()> {
        self.write(flow, |body| match body.spilled_path() {
            Some(path) => std::fs::read(path).map(Bytes::from),
            None => Ok(body.to_bytes()),
        })
    }

    pub(crate) fn record(&self, store: &FlowStore, flow: &Flow) {
        let _ = self.write(flow, |body| store.read_body(body));
    }

    fn write(&self, flow: &Flow, body: impl Fn(&Body) -> io::Result<Bytes>) -> io::Result<()> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let writer = guard.as_mut().map_err(|error| copy_error(error))?;
        let result = write_flow(writer, flow, body).and_then(|()| writer.flush());
        if let Err(error) = &result {
            tracing::error!(%error, "flow recording failed");
            *guard = Err(copy_error(error));
        }
        result
    }

    /// Syncs the recording to disk and reports any previous write error.
    pub fn finish(&self) -> io::Result<()> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let writer = guard.as_mut().map_err(|error| copy_error(error))?;
        writer.flush()?;
        writer.get_ref().sync_all()
    }
}

fn copy_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}
