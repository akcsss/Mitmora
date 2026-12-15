//! Derived traffic columns use the same cached values for rendering and filtering.

use std::collections::{HashMap, HashSet, VecDeque};

use mitmora_model::FlowId;
use mitmora_runtime::{PluginId, PluginService, PluginText};
use serde_json::{Value, json};

use super::Outcome;
use crate::model::AppViewModel;

const BATCH_SIZE: usize = 64;

/// A plugin-contributed column. The key is scoped to the plugin.
#[derive(Debug, Clone)]
pub struct PluginColumn {
    pub(crate) key: String,
    plugin: PluginId,
    id: String,
    pub(crate) title: String,
}

pub(super) fn load(
    service: &dyn PluginService,
    text: impl Fn(&PluginText) -> String,
) -> Vec<PluginColumn> {
    let mut keys = HashSet::new();
    service
        .extensions("mitmora.flowColumn")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(plugin, ext)| {
            let id = ext.get("id")?.as_str()?.to_owned();
            let key = format!("{plugin}/{id}");
            if id.trim().is_empty() || !keys.insert(key.clone()) {
                return None;
            }
            let title = ext
                .get("title")
                .and_then(|value| serde_json::from_value(value.clone()).ok())
                .map_or_else(|| id.clone(), |title| text(&title));
            Some(PluginColumn {
                key,
                plugin,
                id,
                title,
            })
        })
        .collect()
}

#[derive(Default)]
struct Cache {
    values: HashMap<FlowId, Option<String>>,
    inflight: HashSet<FlowId>,
    pending: bool,
}

#[derive(Default)]
pub(crate) struct PluginColumns {
    generation: u64,
    cache: HashMap<String, Cache>,
    pub(crate) filter: Option<(String, String)>,
    pub(crate) hidden: HashSet<String>,
    waiting: VecDeque<FlowId>,
}

pub(super) struct ColumnBatch {
    generation: u64,
    key: String,
    values: Vec<(FlowId, Option<String>)>,
}

impl PluginColumns {
    pub(crate) fn value(&self, key: &str, id: FlowId) -> Option<&str> {
        self.cache.get(key)?.values.get(&id)?.as_deref()
    }

    pub(crate) fn invalidate(&mut self, id: FlowId) {
        for column in self.cache.values_mut() {
            column.values.remove(&id);
            column.inflight.remove(&id);
        }
    }

    pub(crate) fn reset(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.cache.clear();
        self.waiting.clear();
    }

    pub(crate) fn filter_pending(&self) -> bool {
        self.filter.as_ref().is_some_and(|(key, _)| {
            !self.waiting.is_empty() || self.cache.get(key).is_some_and(|cache| cache.pending)
        })
    }

    pub(crate) fn apply_filter(
        &mut self,
        rows: &[crate::model::FlowRow],
        visible: &mut Vec<usize>,
    ) {
        self.waiting.clear();
        let Some((key, query)) = &self.filter else {
            return;
        };
        let needle = query.to_lowercase();
        let cache = self.cache.get(key);
        visible.retain(|&index| {
            let id = rows[index].id;
            if let Some(value) = cache.and_then(|cache| cache.values.get(&id)) {
                return value
                    .as_ref()
                    .is_some_and(|value| value.to_lowercase().contains(&needle));
            }
            self.waiting.push_back(id);
            false
        });
    }
}

impl AppViewModel {
    pub(crate) fn set_plugin_column_filter(&mut self, key: String, query: String) {
        self.plugin_tasks.columns.filter = (!query.trim().is_empty()).then_some((key, query));
        self.rebuild_visible();
    }

    pub(crate) fn request_plugin_column(
        &mut self,
        key: &str,
        ids: impl IntoIterator<Item = FlowId>,
    ) {
        let Some(column) = self
            .plugin_contributions
            .columns
            .iter()
            .find(|column| column.key == key)
            .cloned()
        else {
            return;
        };
        let columns = &mut self.plugin_tasks.columns;
        let cache = columns.cache.entry(key.to_owned()).or_default();
        if cache.pending {
            return;
        }
        let ids: Vec<_> = ids
            .into_iter()
            .filter(|id| !cache.values.contains_key(id))
            .take(BATCH_SIZE)
            .collect();
        if ids.is_empty() {
            return;
        }
        let generation = columns.generation;
        let locale = self.i18n.language_code().to_owned();
        let Some(session) = self.runtime().plugin_session(&column.plugin) else {
            return;
        };
        let batch_ids = ids.clone();
        if self
            .plugin_tasks
            .spawn(session.activation().clone(), async move {
                let values = read(session, &column.id, &batch_ids, locale).await;
                Outcome::Column(ColumnBatch {
                    generation,
                    key: column.key,
                    values,
                })
            })
            .is_ok()
            && let Some(cache) = self.plugin_tasks.columns.cache.get_mut(key)
        {
            cache.pending = true;
            cache.inflight.extend(ids);
        }
    }

    pub(super) fn poll_column_filter(&mut self) {
        let columns = &mut self.plugin_tasks.columns;
        let Some((key, _)) = &columns.filter else {
            return;
        };
        let key = key.clone();
        if columns.cache.get(&key).is_some_and(|cache| cache.pending) {
            return;
        }
        let ids: Vec<_> = columns
            .waiting
            .drain(..columns.waiting.len().min(BATCH_SIZE))
            .collect();
        self.request_plugin_column(&key, ids);
    }

    pub(super) fn finish_plugin_column(&mut self, batch: ColumnBatch) {
        let columns = &mut self.plugin_tasks.columns;
        if columns.generation != batch.generation {
            return;
        }
        if let Some(cache) = columns.cache.get_mut(&batch.key) {
            for (id, value) in batch.values {
                if cache.inflight.remove(&id) {
                    cache.values.insert(id, value);
                }
            }
            cache.pending = false;
        }
        if columns
            .filter
            .as_ref()
            .is_some_and(|(key, _)| *key == batch.key)
            && columns.waiting.is_empty()
        {
            self.rebuild_visible();
        }
    }
}

async fn read(
    session: mitmora_runtime::PluginSession,
    column_id: &str,
    ids: &[FlowId],
    locale: String,
) -> Vec<(FlowId, Option<String>)> {
    let input = json!({
        "flowIds": ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "locale": locale
    });
    let result = session.call("flowColumn", column_id, &input).await;
    let values = result.as_ref().ok().and_then(Value::as_array);
    ids.iter()
        .enumerate()
        .map(|(index, &id)| {
            let value = values
                .and_then(|values| values.get(index))
                .and_then(Value::as_str)
                .map(|value| value.chars().take(256).collect());
            (id, value)
        })
        .collect()
}
