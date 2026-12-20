//! Immutable, profile-local captures. A small manifest precedes an optional editor
//! snapshot and a standard mitmproxy stream. Only the desktop can grant MCP access.
//! Bookmarks live in settings so changing one never rewrites a capture.

mod archive;
pub(crate) mod mock;
mod query;

use std::{fs, path::PathBuf, time::SystemTime};

use mitmora_model::{Flow, FlowId};
use serde::{Deserialize, Serialize};

use crate::{BatchFormat, FlowBatch, Runtime, ServiceError, flow_file};

pub use query::{McpSessions, SessionHit, SessionScope};

/// Only named captures can be exposed to MCP or used as local response sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A user-named snapshot.
    Named,
    /// The last nonempty automatic snapshot.
    Autosave,
    /// One unsent editor buffer and its original exchange.
    Draft,
}

/// Persisted separately from content. All access is opt-in.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Flags {
    /// Pinned by the user.
    pub favorite: bool,
    /// Readable by the MCP service.
    pub mcp: bool,
    /// Last opened in the desktop, in Unix milliseconds.
    pub opened: u64,
}

/// Lightweight list entry. Never contains request or draft bodies.
#[derive(Debug, Clone, Serialize)]
pub struct Session {
    /// Opaque, validated storage key.
    pub id: String,
    /// Descriptive name, never a filesystem path.
    pub name: String,
    /// Save mechanism.
    pub kind: Kind,
    /// Unix milliseconds.
    pub created: u64,
    /// Number of recorded flows.
    pub count: usize,
    /// Actual file length.
    pub bytes: u64,
    /// Local bookmarks and access.
    pub flags: Flags,
}

/// The requested destination. Automatic snapshots replace only their own slot.
pub enum SaveAs {
    /// A new independent capture.
    Named(String),
    /// The one automatic snapshot.
    Autosave,
    /// An opaque editor state, stored independently of the original message.
    Draft {
        /// Stable key for subsequent saves of the same draft.
        key: FlowId,
        /// Display title.
        title: String,
        /// Serialized editor fields. Variable bindings are never part of this data.
        fields: Vec<u8>,
    },
}

/// Result of restoring snapshots to the desktop.
#[derive(Debug)]
pub struct Opened {
    /// Fresh selected flow id in the current store.
    pub selected: FlowId,
    /// Optional unsent editor buffer.
    pub draft: Option<Vec<u8>>,
    /// Size of the original capture.
    pub total: usize,
    /// Number of restored entries still present after applying store limits.
    pub inserted: usize,
}

impl Runtime {
    fn session_dir(&self) -> Result<PathBuf, ServiceError> {
        self.data_dir
            .as_ref()
            .map(|p| p.join("sessions"))
            .ok_or_else(|| error("A desktop profile is required for saved sessions"))
    }

    fn session_path(&self, id: &str) -> Result<PathBuf, ServiceError> {
        let key = id.strip_prefix("draft-").unwrap_or(id);
        if id != "autosave"
            && !key
                .parse::<FlowId>()
                .is_ok_and(|parsed| parsed.to_string() == key)
        {
            return Err(error("Invalid session id"));
        }
        Ok(self.session_dir()?.join(format!("{id}.session")))
    }

    /// Commit a complete snapshot atomically. User input never controls the file name.
    pub fn save_session(&self, dest: SaveAs, batch: &FlowBatch) -> Result<Session, ServiceError> {
        let (kind, id, name, draft) = match dest {
            SaveAs::Named(name) => (
                Kind::Named,
                FlowId::new().to_string(),
                name.trim().to_owned(),
                Vec::new(),
            ),
            SaveAs::Autosave => (
                Kind::Autosave,
                "autosave".into(),
                "Autosave".into(),
                Vec::new(),
            ),
            SaveAs::Draft { key, title, fields } => {
                (Kind::Draft, format!("draft-{key}"), title, fields)
            }
        };
        let count = batch.count(BatchFormat::Mitm);
        if count == 0 || (kind == Kind::Draft && count != 1) {
            return Err(error("Select captured flows to save"));
        }
        if name.is_empty() || name.len() > 1024 {
            return Err(error("Enter a session name of at most 1024 bytes"));
        }
        let mut session = Session {
            id,
            name,
            kind,
            count,
            bytes: 0,
            created: now(),
            flags: Flags::default(),
        };
        fs::create_dir_all(self.session_dir()?).map_err(error)?;
        session.bytes = archive::write(&self.session_path(&session.id)?, &session, &draft, batch)?;
        Ok(session)
    }

    /// Modify bookmarks or grant read-only access to one named snapshot.
    pub fn set_session_flags(
        &self,
        id: &str,
        favorite: bool,
        mcp: bool,
    ) -> Result<(), ServiceError> {
        let info = self.session(id, SessionScope::Desktop)?.info;
        if info.kind != Kind::Named && (mcp || favorite) {
            return Err(error("Only named sessions can be shared or favorited"));
        }
        self.settings
            .update(|settings| {
                let flags = settings.session_flags.entry(id.to_owned()).or_default();
                flags.favorite = favorite;
                flags.mcp = mcp;
            })
            .map_err(error)
    }

    /// Deletes only the validated local snapshot. Existing open records remain independent.
    pub fn delete_session(&self, id: &str) -> Result<(), ServiceError> {
        fs::remove_file(self.session_path(id)?).map_err(error)?;
        self.mock_responses.remove(id);
        self.settings
            .update(|settings| {
                settings.session_flags.remove(id);
            })
            .map_err(error)
    }

    /// Validate before insertion. If capacity shrank, keep the requested hit and its neighbours.
    pub fn open_session(&self, id: &str, index: usize) -> Result<Opened, ServiceError> {
        let mut archive = self.session(id, SessionScope::Desktop)?;
        let draft = archive.draft()?;
        let flows = flow_file::snapshots(&mut archive.input)?;
        archive.check_count(flows.len())?;
        let selected = flows
            .get(index)
            .map(Flow::id)
            .ok_or_else(|| error("Session entry unavailable"))?;
        let capacity = self
            .store
            .usage()
            .limits
            .max_flows
            .saturating_sub(self.interception.intercepted().len())
            .min(flows.len());
        if capacity == 0 {
            return Err(error(
                "Insufficient capture capacity to retain this selection",
            ));
        }
        let start = index
            .saturating_sub(capacity / 2)
            .min(flows.len() - capacity);
        let mut loaded = Vec::with_capacity(capacity);
        for flow in flows.into_iter().skip(start).take(capacity) {
            loaded.push(flow.id());
            self.store.upsert(flow);
        }
        let retained = self.store.get_many(&loaded);
        if !retained.iter().any(|flow| flow.id() == selected) {
            return Err(error(
                "Insufficient capture capacity to retain this selection",
            ));
        }
        self.settings
            .update(|settings| {
                settings
                    .session_flags
                    .entry(id.to_owned())
                    .or_default()
                    .opened = now();
            })
            .map_err(error)?;
        Ok(Opened {
            selected,
            draft,
            total: archive.info.count,
            inserted: retained.len(),
        })
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn error(message: impl ToString) -> ServiceError {
    ServiceError::new("session_error", message.to_string())
}
