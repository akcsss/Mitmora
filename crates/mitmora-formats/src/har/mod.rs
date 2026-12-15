//! HAR 1.2 (HTTP Archive) export and import (FR-FILE-002).
//!
//! Behaviour ported from mitmproxy `addons/savehar.py` and `io/har.py` (v12.2.3, MIT), with
//! these deliberate differences:
//!
//! - Import is tolerant: missing fields get defaults, and an entry that cannot be read is
//!   skipped and counted ([`HarImport::skipped`]). mitmproxy stops at the first missing key.
//! - HTTP/2 pseudo-headers (`:method`, `:path`, ...), which browsers list among the headers,
//!   are not imported as headers.
//! - `timings.connect` includes `timings.ssl` as the HAR spec says, so `time` does not count
//!   the TLS handshake twice.
//! - Every request with a body gets `postData` (mitmproxy: only POST, PUT and PATCH), and a
//!   body that is not text is base64-encoded with `encoding: "base64"`, as for response
//!   content, instead of being mangled into lossy text. The HAR spec has no such field for
//!   `postData`, so other tools (mitmproxy too) read the base64 text as the body; Mitmora
//!   decodes it again.
//! - A body of which only the beginning was recorded (`stream_large_bodies`) is exported as
//!   that beginning, with a `comment` saying so.
//! - One `Set-Cookie` header is one cookie (see [`mitmora_model::cookies`]).
//!
//! Bodies are written decoded (`Content-Encoding` removed), as browsers do; the caller supplies
//! the decoded bytes through [`BodyReader`] because decoding and reading spilled bodies are not
//! this crate's job.

mod export;
mod import;
mod types;

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{self, Write};

use mitmora_model::{Body, ConnectionId, Headers, HttpFlow};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use self::types::{Creator, Entry, Har};
use crate::Error;

/// Supplies message bodies for export.
pub trait BodyReader {
    /// The bytes of `body` (with message headers `headers`) with `Content-Encoding` removed.
    /// Return the stored bytes when the body cannot be decoded.
    fn decoded<'a>(&self, headers: &Headers, body: &'a Body) -> Cow<'a, [u8]>;
}

/// Exports bodies as they are stored, without decoding.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawBodies;

impl BodyReader for RawBodies {
    fn decoded<'a>(&self, _headers: &Headers, body: &'a Body) -> Cow<'a, [u8]> {
        Cow::Borrowed(body.as_bytes())
    }
}

/// The flows read from a HAR file.
#[derive(Debug, Default)]
pub struct HarImport {
    /// One flow per readable entry, in file order.
    pub flows: Vec<HttpFlow>,
    /// Entries that could not be read (no valid URL or start time, wrong field types).
    pub skipped: usize,
}

/// Streams a HAR 1.2 document into `out` one entry at a time, so exporting many flows does
/// not hold the whole file in memory. Call [`HarWriter::finish`] to complete it.
pub struct HarWriter<W: Write> {
    out: W,
    seen: HashSet<ConnectionId>,
    entries: usize,
}

impl<W: Write> HarWriter<W> {
    /// Starts a document created by `creator_name` `creator_version`.
    pub fn new(mut out: W, (creator_name, creator_version): (&str, &str)) -> io::Result<Self> {
        let creator = Creator {
            name: creator_name.to_owned(),
            version: creator_version.to_owned(),
        };
        out.write_all(br#"{"log":{"version":"1.2","creator":"#)?;
        serde_json::to_writer(&mut out, &creator)?;
        out.write_all(br#","pages":[],"entries":["#)?;
        Ok(Self {
            out,
            seen: HashSet::new(),
            entries: 0,
        })
    }

    /// Appends the entry of `flow`, reading its bodies through `bodies`.
    pub fn add(&mut self, flow: &HttpFlow, bodies: &dyn BodyReader) -> io::Result<()> {
        if self.entries > 0 {
            self.out.write_all(b",")?;
        }
        let entry = export::entry(flow, bodies, &mut self.seen);
        serde_json::to_writer(&mut self.out, &entry)?;
        self.entries += 1;
        Ok(())
    }

    /// Closes the document; returns the writer and how many entries were written.
    pub fn finish(mut self) -> io::Result<(W, usize)> {
        self.out.write_all(b"]}}")?;
        self.out.flush()?;
        Ok((self.out, self.entries))
    }
}

/// Writes `flows` as a HAR 1.2 document in memory (see [`HarWriter`] for large exports).
pub fn to_har<'a>(
    flows: impl IntoIterator<Item = &'a HttpFlow>,
    creator: (&str, &str),
    bodies: &dyn BodyReader,
) -> Result<Vec<u8>, Error> {
    let export_error = |error: io::Error| Error::Export(error.to_string());
    let mut writer = HarWriter::new(Vec::new(), creator).map_err(export_error)?;
    for flow in flows {
        writer.add(flow, bodies).map_err(export_error)?;
    }
    writer.finish().map(|(out, _)| out).map_err(export_error)
}

/// Reads the flows of a HAR document.
///
/// # Errors
///
/// [`Error::Import`] if `data` is not a JSON object with a `log` object; individual bad
/// entries are skipped instead.
pub fn from_har(data: &[u8]) -> Result<HarImport, Error> {
    let har: Har = serde_json::from_slice(data)
        .map_err(|error| Error::Import(format!("not a HAR file: {error}")))?;
    let mut import = HarImport::default();
    for value in har.log.entries {
        match serde_json::from_value::<Entry>(value)
            .ok()
            .and_then(import::flow)
        {
            Some(flow) => import.flows.push(flow),
            None => import.skipped += 1,
        }
    }
    Ok(import)
}

/// A Unix timestamp (seconds) as an RFC 3339 date in UTC, to the millisecond.
/// Timestamps outside what a date can show (a `.mitm` file may hold any finite number) fall
/// back to the epoch instead of overflowing.
fn format_time(seconds: f64) -> String {
    let millis = (seconds * 1000.0).round();
    // `as` saturates for out-of-range floats; the multiplication must not overflow either.
    (millis as i128)
        .checked_mul(1_000_000)
        .and_then(|nanos| OffsetDateTime::from_unix_timestamp_nanos(nanos).ok())
        .and_then(|time| time.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

/// An RFC 3339 date as a Unix timestamp in seconds.
fn parse_time(text: &str) -> Option<f64> {
    let time = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    Some(time.unix_timestamp() as f64 + f64::from(time.nanosecond()) / 1e9)
}

#[cfg(test)]
mod tests;
