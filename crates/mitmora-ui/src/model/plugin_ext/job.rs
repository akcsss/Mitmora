//! Background plugin work survives workspace navigation. Each item retains the script
//! sandbox's individual time budget and completed results are available after cancellation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mitmora_runtime::{PluginActivation, PluginId, PluginSession, ServiceError};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc::{self, Sender};

use super::action::{ActionContext, ActionResult};
use crate::model::AppViewModel;

const MAX_ITEMS: usize = 500;
const MAX_JOBS: usize = 8;
const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct JobSpec {
    label: String,
    step: String,
    items: Vec<Value>,
    finish: Option<String>,
}

enum Update {
    Item(Option<String>),
    Finished(Option<Result<Value, ServiceError>>),
    Cancelled,
    Failed(String),
}

pub(crate) enum JobStatus {
    Running,
    Cancelling,
    Cancelled,
    Finished,
    Failed(String),
}

pub(crate) struct PluginJob {
    pub(crate) label: String,
    pub(crate) completed: usize,
    pub(crate) total: usize,
    pub(crate) summaries: Vec<String>,
    pub(crate) status: JobStatus,
    control: Arc<JobControl>,
    updates: mpsc::Receiver<Update>,
    plugin: PluginId,
    context: ActionContext,
}

struct JobControl {
    cancel: AtomicBool,
    activation: PluginActivation,
}

impl JobControl {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || !self.activation.is_active()
    }
}

impl PluginJob {
    pub(crate) fn active(&self) -> bool {
        matches!(self.status, JobStatus::Running | JobStatus::Cancelling)
    }

    pub(crate) fn cancel(&mut self) {
        if matches!(self.status, JobStatus::Running) {
            self.control.cancel.store(true, Ordering::Relaxed);
            self.status = JobStatus::Cancelling;
        }
    }
}

impl AppViewModel {
    pub(super) fn cancel_inactive_plugin_jobs(&mut self) {
        for job in &mut self.plugin_tasks.jobs {
            if job.active() && !job.control.activation.is_active() {
                job.cancel();
            }
        }
    }

    pub(super) fn start_plugin_job(
        &mut self,
        plugin: PluginId,
        context: ActionContext,
        spec: JobSpec,
    ) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.notify_error(self.i18n.t("system-chain-no-runtime"));
            return;
        };
        if spec.items.is_empty() || spec.items.len() > MAX_ITEMS {
            self.notify_error(self.i18n.t("plugin-job-item-limit"));
            return;
        }
        let Some(session) = self.runtime().plugin_session(&plugin) else {
            return;
        };
        let jobs = &mut self.plugin_tasks.jobs;
        if jobs.len() >= MAX_JOBS {
            let Some(oldest) = jobs.iter().position(|job| !job.active()) else {
                self.notify_error(self.i18n.t("plugin-job-limit"));
                return;
            };
            jobs.remove(oldest);
        }
        let (tx, rx) = mpsc::channel(32);
        let control = Arc::new(JobControl {
            cancel: AtomicBool::new(false),
            activation: session.activation().clone(),
        });
        jobs.push(PluginJob {
            label: spec.label.clone(),
            completed: 0,
            total: spec.items.len(),
            summaries: Vec::new(),
            status: JobStatus::Running,
            control: Arc::clone(&control),
            updates: rx,
            plugin: plugin.clone(),
            context: context.clone(),
        });
        handle.spawn(run(session, context, spec, control, tx));
    }

    pub(super) fn poll_plugin_jobs(&mut self) -> bool {
        let mut changed = false;
        let mut outcomes = Vec::new();
        for job in &mut self.plugin_tasks.jobs {
            while let Ok(update) = job.updates.try_recv() {
                changed = true;
                match update {
                    Update::Item(summary) => {
                        job.completed += 1;
                        job.summaries.extend(summary);
                    }
                    Update::Finished(result) => {
                        if job.control.cancelled() {
                            job.status = JobStatus::Cancelled;
                            continue;
                        }
                        job.status = JobStatus::Finished;
                        if let Some(result) = result {
                            if let Err(error) = &result {
                                job.status = JobStatus::Failed(error.message.clone());
                            } else {
                                outcomes.push(ActionResult {
                                    plugin: job.plugin.clone(),
                                    label: job.label.clone(),
                                    context: job.context.clone(),
                                    result,
                                });
                            }
                        }
                    }
                    Update::Cancelled => job.status = JobStatus::Cancelled,
                    Update::Failed(error) => {
                        job.status = if job.control.cancelled() {
                            JobStatus::Cancelled
                        } else {
                            JobStatus::Failed(error)
                        };
                    }
                }
            }
            if job.active() && job.updates.is_closed() && job.updates.is_empty() {
                job.status = JobStatus::Failed(self.i18n.t("plugin-job-interrupted"));
                changed = true;
            }
        }
        for action in outcomes {
            self.refresh_plugin_job_surface(&action.plugin, &action.context);
            self.apply_plugin_action_result(action);
        }
        changed
    }
}

async fn run(
    session: PluginSession,
    context: ActionContext,
    spec: JobSpec,
    control: Arc<JobControl>,
    tx: Sender<Update>,
) {
    let mut results = Vec::new();
    let mut bytes = 0;
    for (index, item) in spec.items.into_iter().enumerate() {
        if control.cancelled() {
            let _ = tx.send(Update::Cancelled).await;
            return;
        }
        let input = json!({ "context": &context, "item": item, "index": index });
        let value = match session.call("jobStep", &spec.step, &input).await {
            Ok(value) => value,
            Err(error) => {
                let _ = tx.send(Update::Failed(error.message)).await;
                return;
            }
        };
        if spec.finish.is_some() {
            let result = value.get("value").cloned().unwrap_or(Value::Null);
            bytes += result.to_string().len();
            if bytes > MAX_RESULT_BYTES {
                let error = ServiceError::new(
                    "plugin_job_result_limit",
                    "Plugin job result exceeds 8 MiB.",
                );
                let _ = tx.send(Update::Finished(Some(Err(error)))).await;
                return;
            }
            results.push(result);
        }
        let summary = value
            .get("summary")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(256).collect());
        if tx.send(Update::Item(summary)).await.is_err() {
            return;
        }
    }
    if control.cancelled() {
        let _ = tx.send(Update::Cancelled).await;
        return;
    }
    let result = if let Some(finish) = spec.finish {
        let input = json!({ "context": context, "results": results });
        Some(session.call("jobFinish", &finish, &input).await)
    } else {
        None
    };
    let outcome = if control.cancelled() {
        Update::Cancelled
    } else {
        Update::Finished(result)
    };
    let _ = tx.send(outcome).await;
}
