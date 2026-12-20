//! The first line is bounded JSON so listing never needs to deserialize a body.

use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};

use super::{BatchFormat, Flags, FlowBatch, Kind, ServiceError, Session, error, flow_file};

const HEADER_LIMIT: u64 = 8192;
const DRAFT_LIMIT: usize = 64 << 20;

#[derive(Serialize, Deserialize)]
struct Manifest {
    version: u8,
    kind: Kind,
    name: String,
    created: u64,
    count: usize,
    draft_len: usize,
}

pub(super) struct Archive {
    pub info: Session,
    pub input: BufReader<File>,
    draft_len: usize,
}

impl Archive {
    pub(super) fn open(path: &Path, id: &str, flags: Flags) -> Result<Self, ServiceError> {
        let file = File::open(path).map_err(error)?;
        let size = file.metadata().map_err(error)?.len();
        let mut input = BufReader::new(file);
        let mut line = Vec::new();
        let n = input
            .by_ref()
            .take(HEADER_LIMIT)
            .read_until(b'\n', &mut line)
            .map_err(error)?;
        let meta: Manifest = serde_json::from_slice(&line).map_err(error)?;
        let offset = (n as u64).saturating_add(meta.draft_len as u64);
        if meta.version != 1
            || line.last() != Some(&b'\n')
            || meta.count == 0
            || meta.draft_len > DRAFT_LIMIT
            || (meta.kind == Kind::Draft) != (meta.draft_len > 0)
            || offset >= size
            || size - offset > flow_file::MAX_BYTES
        {
            return Err(error("Unsupported or incomplete session"));
        }
        Ok(Self {
            info: Session {
                id: id.into(),
                name: meta.name,
                created: meta.created,
                kind: meta.kind,
                count: meta.count,
                bytes: size,
                flags,
            },
            input,
            draft_len: meta.draft_len,
        })
    }

    /// Detect a missing tail even when the file ends exactly at a record boundary.
    pub(super) fn check_count(&self, count: usize) -> Result<(), ServiceError> {
        if self.info.count == count {
            Ok(())
        } else {
            Err(error(
                "Session entry count does not match the saved capture",
            ))
        }
    }

    pub(super) fn draft(&mut self) -> Result<Option<Vec<u8>>, ServiceError> {
        if self.draft_len == 0 {
            return Ok(None);
        }
        let mut bytes = vec![0; self.draft_len];
        self.input.read_exact(&mut bytes).map_err(error)?;
        Ok(Some(bytes))
    }

    pub(super) fn skip_draft(&mut self) -> Result<(), ServiceError> {
        self.input
            .seek_relative(self.draft_len as i64)
            .map_err(error)
    }
}

pub(super) fn write(
    path: &Path,
    info: &Session,
    draft: &[u8],
    batch: &FlowBatch,
) -> Result<u64, ServiceError> {
    let manifest = Manifest {
        version: 1,
        name: info.name.clone(),
        kind: info.kind,
        count: info.count,
        created: info.created,
        draft_len: draft.len(),
    };
    let header = serde_json::to_vec(&manifest).map_err(error)?;
    if header.len() >= HEADER_LIMIT as usize
        || draft.len() > DRAFT_LIMIT
        || (info.kind == Kind::Draft) == draft.is_empty()
    {
        return Err(error("Invalid session title or editor snapshot"));
    }
    crate::backend::payload::write_file(path, |writer| {
        writer.write_all(&header)?;
        writer.write_all(b"\n")?;
        writer.write_all(draft)?;
        batch.write_to(
            &mut Limited {
                writer,
                remaining: flow_file::MAX_BYTES,
            },
            BatchFormat::Mitm,
        )
    })
    .map(|(_, bytes)| bytes)
    .map_err(error)
}

/// Fail before the atomic rename if the result would be too large to reopen.
struct Limited<'a> {
    writer: &'a mut dyn Write,
    remaining: u64,
}

impl Write for Limited<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::other("Session exceeds 512 MiB"));
        }
        let n = self.writer.write(buf)?;
        self.remaining -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
