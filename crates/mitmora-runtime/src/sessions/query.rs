//! Scans are read-only. A result is located by snapshot id and ordinal rather than a live id.

use std::{
    collections::VecDeque,
    fs,
    io::{self, Read as _, Seek as _, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::SystemTime,
};

use mitmora_formats::mitm::read_flow;
use serde::Serialize;

use super::{Flow, Kind, Runtime, ServiceError, Session, archive::Archive, error};

/// Hard scan budget for a single MCP history query so repeated queries cannot exhaust desktop I/O.
const MCP_SEARCH_BYTE_BUDGET: u64 = 128 * 1024 * 1024;
const MAX_INDEXED_SESSIONS: usize = 16;
const MAX_TNET_RECORD_LEN: u64 = 256 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
struct IndexKey {
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

type IndexCache = Mutex<VecDeque<(IndexKey, Arc<Vec<u64>>)>>;

fn index_cache() -> &'static IndexCache {
    static CACHE: OnceLock<IndexCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_INDEXED_SESSIONS)))
}

/// Access is chosen by the service boundary, never by the MCP request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SessionScope {
    /// All locally owned data.
    Desktop,
    /// Only explicitly shared named captures.
    Mcp,
}

/// Read-only history facade locked to [`SessionScope::Mcp`] with scan budgets.
pub struct McpSessions<'a>(&'a Runtime);

impl McpSessions<'_> {
    /// Lists only named captures explicitly shared with MCP.
    pub fn list(&self) -> Result<Vec<Session>, ServiceError> {
        self.0.list_sessions(SessionScope::Mcp)
    }

    /// Searches shared captures within the MCP byte scan budget.
    pub fn search(
        &self,
        ids: &[String],
        query: &str,
        limit: usize,
    ) -> Result<Vec<SessionHit>, ServiceError> {
        self.0.search_sessions_bounded(
            SessionScope::Mcp,
            ids,
            query,
            limit,
            Some(MCP_SEARCH_BYTE_BUDGET),
        )
    }

    /// Reads one entry from a shared capture in O(1) time via the cached record offset index.
    pub fn flow(&self, id: &str, index: usize) -> Result<Flow, ServiceError> {
        self.0.session_flow(SessionScope::Mcp, id, index)
    }
}

/// Search metadata. Does not retain large message buffers or unsent edits.
#[derive(Clone, Debug, Serialize)]
pub struct SessionHit {
    /// Saved session key.
    pub session_id: String,
    /// Zero-based position in the original capture.
    pub index: usize,
    /// Original capture time.
    pub timestamp: f64,
    /// Request line or transport endpoints.
    pub summary: String,
}

impl Runtime {
    /// Returns a read-only facade locked to MCP-shared named captures.
    pub fn mcp_sessions(&self) -> McpSessions<'_> {
        McpSessions(self)
    }

    pub(super) fn session(&self, id: &str, access: SessionScope) -> Result<Archive, ServiceError> {
        let flags = self.settings.session_flags(id);
        if access == SessionScope::Mcp && !flags.mcp {
            return Err(error(
                "Session unavailable. Share a named capture in Traffic → More → Sessions.",
            ));
        }
        let archive = Archive::open(&self.session_path(id)?, id, flags)?;
        if access == SessionScope::Mcp && archive.info.kind != Kind::Named {
            return Err(error("Session unavailable"));
        }
        Ok(archive)
    }

    /// Favorites, then recently opened or saved captures. Isolate damaged files.
    pub fn list_sessions(&self, access: SessionScope) -> Result<Vec<Session>, ServiceError> {
        let Some(root) = &self.data_dir else {
            return Ok(Vec::new());
        };
        let dir = root.join("sessions");
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(error(e)),
        };
        let mut flags = self.settings.snapshot().session_flags;
        let mut result = Vec::new();
        for entry in entries {
            let path = entry.map_err(error)?.path();
            if !path.extension().is_some_and(|ext| ext == "session") {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let flags = flags.remove(id).unwrap_or_default();
            if self.session_path(id).is_err() || (access == SessionScope::Mcp && !flags.mcp) {
                continue;
            }
            match Archive::open(&path, id, flags) {
                Ok(archive)
                    if access == SessionScope::Desktop || archive.info.kind == Kind::Named =>
                {
                    result.push(archive.info)
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(%err, "unreadable session"),
            }
        }
        result
            .sort_by_key(|s| std::cmp::Reverse((s.flags.favorite, s.created.max(s.flags.opened))));
        Ok(result)
    }

    /// Query the specified sessions without importing any flow into the running capture.
    pub fn search_sessions(
        &self,
        access: SessionScope,
        ids: &[String],
        query: &str,
        limit: usize,
    ) -> Result<Vec<SessionHit>, ServiceError> {
        let budget = (access == SessionScope::Mcp).then_some(MCP_SEARCH_BYTE_BUDGET);
        self.search_sessions_bounded(access, ids, query, limit, budget)
    }

    fn search_sessions_bounded(
        &self,
        access: SessionScope,
        ids: &[String],
        query: &str,
        limit: usize,
        byte_budget: Option<u64>,
    ) -> Result<Vec<SessionHit>, ServiceError> {
        let query = query.trim().to_ascii_lowercase();
        let limit = limit.clamp(1, 200);
        let mut hits = Vec::new();
        let mut scanned_bytes = 0u64;
        for id in ids {
            let mut archive = self.session(id, access)?;
            archive.skip_draft()?;
            let mut last_pos = archive.input.stream_position().map_err(error)?;
            let mut index = 0;
            while let Some(flow) = read_flow(&mut archive.input).map_err(error)? {
                let pos = archive.input.stream_position().map_err(error)?;
                scanned_bytes = scanned_bytes.saturating_add(pos.saturating_sub(last_pos));
                last_pos = pos;
                if query.is_empty() || self.matches_text(&flow, &query) {
                    let summary = match &flow {
                        Flow::Http(http) => format!(
                            "{} {}",
                            http.request.method_str(),
                            http.request.pretty_url()
                        ),
                        Flow::Tcp(t) | Flow::Udp(t) | Flow::Dns(t) => {
                            let peer = t.client_conn.peername;
                            match &t.server_conn.address {
                                Some((host, port)) => format!("{peer} → {host}:{port}"),
                                None => format!("{peer} → {}", flow.protocol()),
                            }
                        }
                        _ => String::new(),
                    };
                    hits.push(SessionHit {
                        session_id: id.clone(),
                        index,
                        timestamp: flow.timestamp_created(),
                        summary: summary.chars().take(512).collect(),
                    });
                    if hits.len() >= limit {
                        return Ok(hits);
                    }
                }
                if byte_budget.is_some_and(|budget| scanned_bytes > budget) {
                    return Err(ServiceError::new(
                        "session_search_budget",
                        "Search exceeded the 128 MiB scan budget; narrow session_ids or query",
                    ));
                }
                index += 1;
            }
        }
        Ok(hits)
    }

    /// Resolve a hit directly from an authorized snapshot without altering recents.
    pub fn session_flow(
        &self,
        access: SessionScope,
        id: &str,
        index: usize,
    ) -> Result<Flow, ServiceError> {
        let path = self.session_path(id)?;
        let mut archive = self.session(id, access)?;
        let offsets = session_offsets(&path, &mut archive)?;
        let Some(&offset) = offsets.get(index) else {
            return Err(error("Session entry unavailable"));
        };
        archive.input.seek(SeekFrom::Start(offset)).map_err(error)?;
        read_flow(&mut archive.input)
            .map_err(error)?
            .ok_or_else(|| error("Session entry unavailable"))
    }

    /// Combine selected sessions into one portable native capture in selection order.
    pub fn export_sessions(&self, ids: &[String], path: &Path) -> Result<(), ServiceError> {
        if ids.is_empty() {
            return Err(error("Select sessions to export"));
        }
        crate::backend::payload::write_file(path, |out| {
            let mut bytes = 0;
            for id in ids {
                let mut archive = self
                    .session(id, SessionScope::Desktop)
                    .map_err(io::Error::other)?;
                archive.skip_draft().map_err(io::Error::other)?;
                bytes += io::copy(&mut archive.input, out)?;
                if bytes > crate::flow_file::MAX_BYTES {
                    return Err(io::Error::other("Combined capture exceeds 512 MiB"));
                }
            }
            Ok(())
        })
        .map(|_| ())
        .map_err(error)
    }
}

/// Builds or retrieves cached tnetstring record start offsets for O(1) entry lookup.
fn session_offsets(path: &Path, archive: &mut Archive) -> Result<Arc<Vec<u64>>, ServiceError> {
    let meta = fs::metadata(path).map_err(error)?;
    let key = IndexKey {
        path: path.to_path_buf(),
        size: meta.len(),
        modified: meta.modified().ok(),
    };
    {
        let mut cache = index_cache().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = cache.iter().position(|(k, _)| *k == key)
            && let Some(entry) = cache.remove(pos)
        {
            let offsets = Arc::clone(&entry.1);
            cache.push_front(entry);
            return Ok(offsets);
        }
    }
    archive.skip_draft()?;
    let mut offsets = Vec::with_capacity(archive.info.count);
    while let Some(offset) = scan_next_tnetstring_offset(&mut archive.input).map_err(error)? {
        offsets.push(offset);
    }
    let offsets = Arc::new(offsets);
    let mut cache = index_cache().lock().unwrap_or_else(PoisonError::into_inner);
    if cache.len() >= MAX_INDEXED_SESSIONS {
        cache.pop_back();
    }
    cache.push_front((key, Arc::clone(&offsets)));
    Ok(offsets)
}

/// Scans only `<len>:` and seeks over `<payload><tag>` without deserializing record contents.
fn scan_next_tnetstring_offset(input: &mut io::BufReader<fs::File>) -> io::Result<Option<u64>> {
    let start = input.stream_position()?;
    let mut len: u64 = 0;
    let mut digits = 0usize;
    loop {
        let mut byte = [0u8; 1];
        if input.read(&mut byte)? == 0 {
            return if digits == 0 {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated session record header",
                ))
            };
        }
        match byte[0] {
            b'0'..=b'9' if digits < 10 => {
                len = len
                    .saturating_mul(10)
                    .saturating_add(u64::from(byte[0] - b'0'));
                digits += 1;
            }
            b':' if digits > 0 => break,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid session record header",
                ));
            }
        }
    }
    if len > MAX_TNET_RECORD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "session record exceeds size limit",
        ));
    }
    let skip = i64::try_from(len.saturating_add(1))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "record length overflow"))?;
    input.seek_relative(skip)?;
    Ok(Some(start))
}

impl Runtime {
    /// Validate a portable capture offline and import it as one named favorite.
    pub fn import_favorite(&self, path: &Path) -> Result<Session, ServiceError> {
        let file = fs::File::open(path).map_err(error)?;
        let flows = crate::flow_file::snapshots(&mut io::BufReader::new(file))?;
        let batch = crate::FlowBatch::from_flows(
            self.store.clone(),
            flows.into_iter().map(std::sync::Arc::new).collect(),
        );
        let name = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let mut entry = self.save_session(super::SaveAs::Named(name), &batch)?;
        self.set_session_flags(&entry.id, true, false)?;
        entry.flags.favorite = true;
        Ok(entry)
    }
}
