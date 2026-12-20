//! Saved-session actions. All archive I/O runs outside the egui frame.

use std::{collections::BTreeSet, sync::Arc};

use mitmora_model::FlowId;
use mitmora_runtime::{
    Runtime, ServiceError,
    sessions::{Kind, Opened, SaveAs, Session, SessionHit, SessionScope},
};
use tokio::sync::oneshot;

use super::{AppViewModel, EditDraft, FlowScope, worker};
use crate::extensions::DetailTabId;

enum Outcome {
    Catalog(Vec<Session>),
    Saved(Vec<Session>),
    Matches(Vec<SessionHit>),
    Opened(Opened, String),
}

/// View state shared by the session dialog and asynchronous actions.
#[derive(Default)]
pub struct SessionPanel {
    /// Modal open.
    pub visible: bool,
    /// Captures, recent first within each pin group.
    pub entries: Vec<Session>,
    /// Limit a search or export to a subset.
    pub selected: BTreeSet<String>,
    /// Search input.
    pub query: String,
    /// Active result page.
    pub hits: Option<Vec<SessionHit>>,
    /// New session name.
    pub name: String,
    /// Pending delete confirmation.
    pub deleting: Option<String>,
    /// Show favorites only.
    pub favorites: bool,
    /// The most recent failure.
    pub error: Option<String>,
    task: Option<oneshot::Receiver<Result<Outcome, ServiceError>>>,
    refresh_pending: bool,
}

impl SessionPanel {
    /// Only one user action can run at a time.
    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    /// Stable order regardless of the order in which checkboxes were toggled.
    pub fn ids(&self, export: bool) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| !self.favorites || e.flags.favorite)
            .filter(|e| self.selected.is_empty() || self.selected.contains(&e.id))
            .filter(|e| !export || e.kind != Kind::Draft)
            .map(|e| e.id.clone())
            .collect()
    }
}

impl AppViewModel {
    /// Show the library, including any changes since it was last opened.
    pub fn open_session_library(&mut self) {
        self.sessions.visible = true;
        self.sessions.deleting = None;
        self.sessions.hits = None;
        self.refresh_sessions();
    }

    fn session_work(
        &mut self,
        job: impl FnOnce(&Runtime) -> Result<Outcome, ServiceError> + Send + 'static,
    ) {
        if self.sessions.busy() {
            return;
        }
        self.sessions.error = None;
        let runtime = Arc::clone(self.runtime());
        self.sessions.task = Some(worker::run(move || job(&runtime)));
    }

    pub(crate) fn refresh_sessions(&mut self) {
        if self.sessions.busy() {
            self.sessions.refresh_pending = true;
            return;
        }
        self.sessions.refresh_pending = false;
        self.session_work(catalog);
    }

    /// Snapshot the selection before sending any work to the background.
    pub fn save_named_session(&mut self, scope: FlowScope) {
        let name = self.sessions.name.clone();
        let batch = self.snapshot(scope);
        self.session_work(move |rt| {
            rt.save_session(SaveAs::Named(name), &batch)?;
            rt.list_sessions(SessionScope::Desktop).map(Outcome::Saved)
        });
    }

    /// Desktop-only change to sharing or bookmark status.
    pub fn update_session(&mut self, id: String, favorite: bool, share: bool) {
        self.session_work(move |rt| {
            rt.set_session_flags(&id, favorite, share)?;
            catalog(rt)
        });
    }

    /// Build the lookup off-thread and replace the active source only on success.
    pub fn activate_mock(&mut self, id: String) {
        self.session_work(move |rt| {
            rt.use_mock_session(&id)?;
            catalog(rt)
        });
    }

    /// Remove the selected local archive, leaving open entries in place.
    pub fn remove_session(&mut self, id: String) {
        self.session_work(move |rt| {
            rt.delete_session(&id)?;
            catalog(rt)
        });
    }

    /// Search the selected sessions, or all listed sessions when none are checked.
    pub fn search_library(&mut self) {
        let ids = self.sessions.ids(false);
        let query = self.sessions.query.clone();
        self.session_work(move |rt| {
            rt.search_sessions(SessionScope::Desktop, &ids, &query, 200)
                .map(Outcome::Matches)
        });
    }

    /// Append a capture and navigate to its recorded ordinal.
    pub fn restore_session(&mut self, id: String, index: usize) {
        self.session_work(move |rt| Ok(Outcome::Opened(rt.open_session(&id, index)?, id)));
    }

    /// Consume one completed action, leaving a failed dialog open for correction.
    pub fn poll_sessions(&mut self) {
        let Some(task) = &mut self.sessions.task else {
            return;
        };
        let result = match task.try_recv() {
            Ok(result) => result,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => Err(ServiceError::new(
                "session_worker",
                self.i18n.t("worker-stopped"),
            )),
        };
        self.sessions.task = None;
        match result {
            Ok(Outcome::Catalog(entries)) => {
                self.sessions
                    .selected
                    .retain(|id| entries.iter().any(|s| &s.id == id));
                self.sessions.entries = entries;
                self.sessions.deleting = None;
            }
            Ok(Outcome::Saved(entries)) => {
                self.sessions
                    .selected
                    .retain(|id| entries.iter().any(|s| &s.id == id));
                self.sessions.entries = entries;
                self.sessions.deleting = None;
                self.sessions.name.clear();
            }
            Ok(Outcome::Matches(hits)) => self.sessions.hits = Some(hits),
            Ok(Outcome::Opened(opened, source)) => {
                let draft = opened
                    .draft
                    .as_deref()
                    .map(serde_json::from_slice::<EditDraft>)
                    .transpose();
                self.reload_all_flows();
                self.reveal_flow(opened.selected);
                self.sessions.visible = false;
                match draft {
                    Ok(Some(draft)) => {
                        let key = source
                            .strip_prefix("draft-")
                            .and_then(|id| id.parse::<FlowId>().ok())
                            .unwrap_or(opened.selected);
                        self.recovery.restore = Some((opened.selected, key, draft));
                        self.detail_tab = DetailTabId::Request;
                        if self.draft.flow_id == Some(opened.selected) {
                            self.apply_recovered_draft();
                        }
                    }
                    Err(e) => self.notify_error(e.to_string()),
                    Ok(None) if opened.inserted < opened.total => self.notify(self.i18n.t_with(
                        "sessions-partial",
                        &[
                            ("count", opened.inserted as i64),
                            ("total", opened.total as i64),
                        ],
                    )),
                    Ok(None) => self.notify(
                        self.i18n
                            .t_with("sessions-restored", &[("count", opened.inserted as i64)]),
                    ),
                }
            }
            Err(e) => self.sessions.error = Some(e.message),
        }
        if std::mem::take(&mut self.sessions.refresh_pending) {
            self.refresh_sessions();
        }
    }

    /// Active mock response session metadata, if any.
    pub fn mock_session(&self) -> Option<(String, String, usize)> {
        self.runtime().mock_session()
    }

    /// Stops serving saved responses from the active mock session.
    pub fn stop_mock_session(&mut self) {
        self.runtime().stop_mock_session();
    }
}

fn catalog(rt: &Runtime) -> Result<Outcome, ServiceError> {
    rt.list_sessions(SessionScope::Desktop)
        .map(Outcome::Catalog)
}
