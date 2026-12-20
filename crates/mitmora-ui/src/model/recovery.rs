//! Opt-in, independent write queues for the last capture and unsent editors.
//! Writes are serialized and coalesced by slot so an older job cannot replace a newer one.

use std::{
    collections::VecDeque,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use mitmora_model::FlowId;
use mitmora_runtime::{BatchFormat, FlowBatch, FlowService, Runtime, sessions::SaveAs};

use super::{AppViewModel, EditDraft};

enum Snapshot {
    /// Full capture snapshot built off the UI thread so periodic autosave never stalls a frame.
    Autosave,
    Draft {
        batch: FlowBatch,
        key: FlowId,
        draft: Arc<EditDraft>,
        manual: bool,
    },
}

impl Snapshot {
    fn key(&self) -> Option<FlowId> {
        match self {
            Self::Autosave => None,
            Self::Draft { key, .. } => Some(*key),
        }
    }

    fn manual(&self) -> bool {
        matches!(self, Self::Draft { manual: true, .. })
    }

    fn merge_manual(&mut self, manual: bool) {
        if let Self::Draft { manual: m, .. } = self {
            *m |= manual;
        }
    }

    fn save(self, runtime: &Runtime) -> Result<(), String> {
        match self {
            Self::Autosave => {
                let batch = runtime.prepare_export(None);
                if batch.count(BatchFormat::Mitm) == 0 {
                    return Ok(());
                }
                runtime
                    .save_session(SaveAs::Autosave, &batch)
                    .map(|_| ())
                    .map_err(|e| e.message)
            }
            Self::Draft {
                batch, key, draft, ..
            } => {
                let destination = SaveAs::Draft {
                    key,
                    title: format!("{} {}", draft.method, draft.url)
                        .chars()
                        .take(200)
                        .collect(),
                    fields: serde_json::to_vec(&draft).map_err(|e| e.to_string())?,
                };
                runtime
                    .save_session(destination, &batch)
                    .map(|_| ())
                    .map_err(|e| e.message)
            }
        }
    }
}

/// Recovery state for this profile. No files are written with the default settings.
#[derive(Default)]
pub struct Recovery {
    /// Save changed nonempty captures once per minute.
    pub autosave: bool,
    /// Keep changed editor buffers on disk.
    pub drafts: bool,
    pub(crate) changed: bool,
    last_capture: Option<Instant>,
    last_check: Option<Instant>,
    queued: VecDeque<Snapshot>,
    writing: Option<thread::JoinHandle<Result<bool, String>>>,
    last_draft: Option<Arc<EditDraft>>,
    key: Option<FlowId>,
    pub(super) restore: Option<(FlowId, FlowId, EditDraft)>,
}

impl Recovery {
    pub(super) fn reset_selection(&mut self) {
        self.last_draft = None;
        self.key = None;
        self.restore = None;
    }

    fn enqueue(&mut self, mut snapshot: Snapshot) {
        if let Some(queued) = self
            .queued
            .iter_mut()
            .find(|other| other.key() == snapshot.key())
        {
            snapshot.merge_manual(queued.manual());
            *queued = snapshot;
            return;
        }
        self.queued.push_back(snapshot);
    }

    /// How often the UI should check for work without new input.
    pub(crate) fn poll_interval(&self) -> Option<Duration> {
        if self.writing.is_some() || !self.queued.is_empty() {
            Some(Duration::from_millis(100))
        } else if self.drafts || self.autosave {
            Some(Duration::from_secs(2))
        } else {
            None
        }
    }
}

impl AppViewModel {
    /// Save an unsent draft, even when it cannot yet be parsed as an HTTP message.
    pub fn save_current_draft(&mut self) {
        self.queue_draft(true);
        self.poll_recovery();
    }

    pub(super) fn queue_draft(&mut self, manual: bool) {
        let Some(id) = self.draft.flow_id else { return };
        if !manual {
            if !self.recovery.drafts || self.recovery.last_draft.as_deref() == Some(&self.draft) {
                return;
            }
            let baseline = self.draft.baseline.take();
            let changed = baseline.as_deref().is_some_and(|b| b != &self.draft);
            self.draft.baseline = baseline;
            if !changed {
                return;
            }
        }
        let batch = self.runtime().prepare_export(Some(&[id]));
        if batch.count(BatchFormat::Mitm) == 0 {
            return;
        }
        let key = self.recovery.key.unwrap_or(id);
        let draft = Arc::new(self.draft.clone());
        self.recovery.enqueue(Snapshot::Draft {
            batch,
            key,
            draft: Arc::clone(&draft),
            manual,
        });
        self.recovery.last_draft = Some(draft);
    }

    fn queue_capture(&mut self) {
        if self.recovery.autosave && self.recovery.changed {
            self.recovery.changed = false;
            self.recovery.enqueue(Snapshot::Autosave);
        }
    }

    pub(super) fn apply_recovered_draft(&mut self) {
        let Some((id, key, mut draft)) = self.recovery.restore.take() else {
            return;
        };
        if self.draft.flow_id != Some(id) {
            return;
        }
        draft.flow_id = Some(id);
        draft.baseline = self.draft.baseline.take();
        self.recovery.key = Some(key);
        self.recovery.last_draft = Some(Arc::new(draft.clone()));
        self.draft = draft;
        self.editing_selected = true;
    }

    /// A final join on desktop exit ensures all opted-in writes complete.
    pub fn flush_recovery(&mut self) {
        self.queue_draft(false);
        self.queue_capture();
        self.finish_snapshot();
        while let Some(pending) = self.recovery.queued.pop_front() {
            if let Err(error) = pending.save(self.runtime()) {
                tracing::warn!(%error, "cannot save recovery snapshot");
                self.notify_error(error);
            }
        }
    }

    fn finish_snapshot(&mut self) {
        if let Some(worker) = self.recovery.writing.take() {
            match worker
                .join()
                .unwrap_or_else(|_| Err(self.i18n.t("worker-stopped")))
            {
                Ok(manual) => {
                    if manual {
                        self.notify(self.i18n.t("sessions-draft-saved"));
                    }
                    if self.sessions.visible {
                        self.refresh_sessions();
                    }
                }
                Err(error) => self.notify_error(error),
            }
        }
    }

    pub(crate) fn poll_recovery(&mut self) {
        let now = Instant::now();
        if self.recovery.drafts
            && self
                .recovery
                .last_check
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
        {
            self.recovery.last_check = Some(now);
            self.queue_draft(false);
        }
        if self.recovery.autosave
            && self.recovery.last_capture.get_or_insert(now).elapsed() >= Duration::from_secs(60)
        {
            self.recovery.last_capture = Some(now);
            self.queue_capture();
        }
        if self
            .recovery
            .writing
            .as_ref()
            .is_some_and(|w| w.is_finished())
        {
            self.finish_snapshot();
        }
        if self.recovery.writing.is_none()
            && let Some(pending) = self.recovery.queued.pop_front()
        {
            let rt = Arc::clone(self.runtime());
            match thread::Builder::new()
                .name("mitmora-recovery".into())
                .spawn(move || {
                    let manual = pending.manual();
                    pending.save(&rt).map(|()| manual)
                }) {
                Ok(worker) => self.recovery.writing = Some(worker),
                Err(err) => self.notify_error(err.to_string()),
            }
        }
    }
}
