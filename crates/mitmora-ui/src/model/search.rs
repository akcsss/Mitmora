//! List filtering, named presets and navigation within the current search result.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mitmora_model::{Flow, FlowId};
use mitmora_runtime::{Filter, FlowService, SearchMatches, SearchPart};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::{AppViewModel, QuickFilter, SortDirection};
use crate::extensions::{DetailTabId, FlowColumnId};

/// A deliberately saved search. Pinned hosts and table sort order are independent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFilter {
    /// User-visible name.
    pub name: String,
    /// Full-text query or filter expression.
    pub query: String,
    /// Toolbar category.
    pub quick: QuickFilter,
    /// Selected hosts, or all hosts if empty.
    pub hosts: Vec<String>,
    /// Optional IP address, retained across alias changes.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
}

/// Per-query body matches and asynchronous plugin-predicate (`~ext`) evaluation state.
#[derive(Default)]
pub(super) struct SearchCache {
    query: String,
    pub(super) rows: HashMap<FlowId, bool>,
    /// Expression whose `~ext` plugin predicate matches are cached in `ext_matches`.
    ext_expr: String,
    /// Last completed `~ext` filter result set (evaluated off the UI thread).
    ext_matches: Option<HashSet<FlowId>>,
    /// In-flight background `~ext` filter worker.
    pending_ext: Option<(String, oneshot::Receiver<HashSet<FlowId>>)>,
}

impl SearchCache {
    /// Clears cached `~ext` results when flows change so the next rebuild refreshes them.
    pub(super) fn invalidate_ext(&mut self) {
        self.ext_expr.clear();
        self.ext_matches = None;
        self.pending_ext = None;
    }
}

/// One selected occurrence with bounded, UTF-8 safe context for the view.
#[derive(Debug, Clone)]
pub struct MatchPreview {
    /// The matching field.
    pub part: SearchPart,
    /// Byte offset in the unformatted field.
    pub offset: usize,
    /// One-based source line.
    pub line: usize,
    /// Text before the occurrence.
    pub before: String,
    /// The occurrence, preserving case.
    pub matched: String,
    /// Text after the occurrence.
    pub after: String,
}

/// Match navigation state for the selected row only.
#[derive(Default)]
pub struct DetailMatches {
    index: SearchMatches,
    ordinal: usize,
    preview: Option<MatchPreview>,
    pub(crate) row_to_reveal: Option<usize>,
}

impl DetailMatches {
    /// Current match and total, both zero when the query has no matches.
    pub fn position(&self) -> (usize, usize) {
        (
            self.ordinal + usize::from(!self.index.is_empty()),
            self.index.len(),
        )
    }

    /// Current source text, independent of the selected content renderer.
    pub fn current(&self) -> Option<&MatchPreview> {
        self.preview.as_ref()
    }

    fn locate(&mut self, ordinal: usize) {
        self.ordinal = ordinal;
        self.preview = self.index.get(ordinal).map(|hit| {
            let prefix = &hit.text[..hit.range.start];
            let suffix = &hit.text[hit.range.end..];
            // Show the source line around the actual offset, even for very long minified
            // bodies and messages beyond the normal preview window.
            let before = prefix.rsplit('\n').next().unwrap_or_default();
            let after = suffix.split('\n').next().unwrap_or_default();
            let left = before.ceil_char_boundary(before.len().saturating_sub(72));
            let right = after.floor_char_boundary(after.len().min(192));
            MatchPreview {
                part: hit.part,
                offset: hit.range.start,
                line: hit.line,
                before: if left > 0 {
                    format!("…{}", &before[left..])
                } else {
                    before.to_owned()
                },
                matched: hit.text[hit.range].to_owned(),
                after: if right < after.len() {
                    format!("{}…", &after[..right])
                } else {
                    after.to_owned()
                },
            }
        });
    }
}

impl AppViewModel {
    /// Saves the current search, quick filter and host selection under a unique name.
    pub fn save_filter(&mut self, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty()
            || self.filter_error.is_some()
            || self.saved_filters.iter().any(|f| f.name == name)
        {
            return false;
        }
        self.saved_filters.push(SavedFilter {
            name: name.to_owned(),
            query: self.query_text.clone(),
            quick: self.quick_filter,
            hosts: self.hosts.selected_hosts(),
            source: self.sources.selected,
        });
        true
    }

    /// Applies a named filter in one refilter, leaving the other presets intact.
    pub fn apply_saved_filter(&mut self, index: usize) {
        if let Some(saved) = self.saved_filters.get(index).cloned() {
            self.quick_filter = saved.quick;
            self.sources.selected = saved.source;
            self.hosts.set_selected_hosts(saved.hosts);
            self.set_query(saved.query);
        }
    }

    /// Removes a preset without affecting the current search.
    pub fn remove_saved_filter(&mut self, index: usize) {
        if index < self.saved_filters.len() {
            self.saved_filters.remove(index);
        }
    }

    fn refresh_matches(&mut self) {
        self.detail_matches = DetailMatches::default();
        if self.search_text.trim().is_empty() {
            return;
        }
        let Some(flow) = self.selected_flow_data() else {
            return;
        };
        if let Flow::Http(http) = flow.as_ref()
            && (super::detail_jobs::is_large(http) || self.draft.flow_id != Some(http.id))
        {
            self.refresh_selected_detail();
            return;
        }
        // Match the captured bytes, even while an intercepted request has unsaved edits.
        let [req, resp] = &self.detail_cache.captured;
        let index = SearchMatches::collect(&flow, &self.search_text, req, resp);
        self.set_matches(index);
    }

    pub(super) fn set_matches(&mut self, index: SearchMatches) {
        let new_result = self.detail_matches.index.is_empty();
        let ordinal = self
            .detail_matches
            .ordinal
            .min(index.len().saturating_sub(1));
        self.detail_matches.index = index;
        self.detail_matches.locate(ordinal);
        if new_result {
            self.focus_match();
        }
    }

    /// Jumps to the next occurrence, wrapping in either direction.
    pub fn step_match(&mut self, backwards: bool) {
        let n = self.detail_matches.index.len();
        if n == 0 {
            return;
        }
        let delta = if backwards { n - 1 } else { 1 };
        self.detail_matches
            .locate((self.detail_matches.ordinal + delta) % n);
        self.focus_match();
    }

    pub(crate) fn focus_match(&mut self) {
        let Some(hit) = self.detail_matches.current() else {
            return;
        };
        let part = hit.part;
        self.detail_matches.row_to_reveal = match part {
            SearchPart::RequestHeader(i)
            | SearchPart::ResponseHeader(i)
            | SearchPart::WebSocket(i)
            | SearchPart::Message(i) => Some(i),
            SearchPart::RequestBody | SearchPart::ResponseBody => Some(hit.line - 1),
            _ => None,
        };
        self.detail_tab = match part {
            SearchPart::RequestHeader(_) | SearchPart::RequestBody => {
                self.show_request_headers = matches!(part, SearchPart::RequestHeader(_));
                DetailTabId::Request
            }
            SearchPart::ResponseHeader(_) | SearchPart::ResponseBody => {
                self.show_response_headers = matches!(part, SearchPart::ResponseHeader(_));
                DetailTabId::Response
            }
            SearchPart::WebSocket(_) => DetailTabId::WebSocket,
            _ => DetailTabId::Overview,
        };
    }

    /// Updates the search box. Text starting with `~`, `!` or `(` is a mitmproxy filter
    /// expression (FR-VIEW-005); anything else searches URLs, headers and bodies (FR-VIEW-007).
    pub fn set_query(&mut self, text: String) {
        self.revealed_flow = None;
        let expression = is_filter_expression(&text);
        self.query_text = text.clone();
        self.search_text = if expression {
            String::new()
        } else {
            text.clone()
        };
        self.filter_text = if expression { text } else { String::new() };
        self.filter_error = self.runtime().validate_filter(&self.filter_text).err();
        self.refresh_matches();
        self.rebuild_visible();
    }

    /// Whether the search box currently holds a filter expression.
    pub fn query_is_expression(&self) -> bool {
        is_filter_expression(&self.query_text)
    }

    /// Updates the mitmproxy filter expression, validating syntax and rebuilding visible rows.
    pub fn set_filter_text(&mut self, expr: String) {
        self.filter_text = expr;
        self.filter_error = self.runtime().validate_filter(&self.filter_text).err();
        self.rebuild_visible();
    }

    /// Sets the quick filter pill and rebuilds visible rows.
    pub fn set_quick_filter(&mut self, quick: QuickFilter) {
        if self.quick_filter != quick {
            self.revealed_flow = None;
            self.quick_filter = quick;
            self.rebuild_visible();
        }
    }

    /// Updates the full-text search query and rebuilds visible rows.
    pub fn set_search_text(&mut self, query: String) {
        self.search_text = query;
        self.refresh_matches();
        self.rebuild_visible();
    }

    /// Toggles sorting on `column` and re-sorts visible rows.
    pub fn toggle_sort(&mut self, column: FlowColumnId) {
        if self.sort_column == column {
            self.sort_direction = self.sort_direction.flip();
        } else {
            self.sort_column = column;
            self.sort_direction = SortDirection::Asc;
        }
        self.sort_visible();
    }

    /// Polls any background `~ext` plugin filter evaluation, rebuilding visible rows on arrival.
    pub(crate) fn poll_filter_tasks(&mut self) -> bool {
        let Some((expr, rx)) = &mut self.search_cache.pending_ext else {
            return false;
        };
        match rx.try_recv() {
            Ok(matches) => {
                let matches_current = expr == self.filter_text.trim();
                self.search_cache.pending_ext = None;
                if matches_current {
                    self.search_cache.ext_expr = self.filter_text.trim().to_owned();
                    self.search_cache.ext_matches = Some(matches);
                    self.rebuild_visible();
                    return true;
                }
                false
            }
            Err(oneshot::error::TryRecvError::Empty) => false,
            Err(oneshot::error::TryRecvError::Closed) => {
                self.search_cache.pending_ext = None;
                false
            }
        }
    }

    /// Recomputes `self.visible` using quick filter, mitmproxy filter expression, search and sort.
    pub fn rebuild_visible(&mut self) {
        let filter_expr = self.filter_text.trim();
        let filter_match_set: Option<HashSet<FlowId>> =
            if !filter_expr.is_empty() && self.filter_error.is_none() {
                let uses_ext = Filter::parse(filter_expr)
                    .is_ok_and(|parsed| parsed.uses_extension_predicates());
                if uses_ext {
                    // Offload `~ext` plugin predicates to a background worker so the egui render
                    // thread never blocks on script evaluation over large capture stores.
                    if self.search_cache.ext_expr != filter_expr {
                        let already_pending = self
                            .search_cache
                            .pending_ext
                            .as_ref()
                            .is_some_and(|(expr, _)| expr == filter_expr);
                        if !already_pending {
                            let expr_owned = filter_expr.to_owned();
                            let runtime = Arc::clone(self.runtime());
                            let mut rx = super::worker::run(move || {
                                runtime
                                    .list(Some(&expr_owned), 0, usize::MAX)
                                    .map(|flows| flows.into_iter().map(|f| f.id()).collect())
                                    .unwrap_or_default()
                            });
                            // In headless / synchronous test environments `worker::run` completes
                            // immediately; harvest the ready result without requiring an extra frame.
                            if let Ok(ready) = rx.try_recv() {
                                self.search_cache.ext_expr = filter_expr.to_owned();
                                self.search_cache.ext_matches = Some(ready);
                                self.search_cache.pending_ext = None;
                            } else {
                                self.search_cache.pending_ext = Some((filter_expr.to_owned(), rx));
                            }
                        }
                    }
                    self.search_cache.ext_matches.clone()
                } else {
                    self.search_cache.invalidate_ext();
                    self.runtime()
                        .list(Some(filter_expr), 0, usize::MAX)
                        .ok()
                        .map(|flows| flows.into_iter().map(|f| f.id()).collect())
                }
            } else {
                self.search_cache.invalidate_ext();
                None
            };

        let search_trimmed = self.search_text.trim().to_ascii_lowercase();
        let runtime = Arc::clone(self.runtime());
        if self.search_cache.query != search_trimmed {
            self.search_cache.query = search_trimmed.clone();
            self.search_cache.rows.clear();
        }

        self.visible.clear();
        self.visible.reserve(self.rows.len());
        for (idx, row) in self.rows.iter().enumerate() {
            if Some(row.id) == self.revealed_flow && self.selected_flow == Some(row.id) {
                self.visible.push(idx);
                continue;
            }
            if self
                .sources
                .selected
                .is_some_and(|ip| row.source != Some(ip))
                || !row.matches_quick(self.quick_filter)
                || (self.quick_filter == QuickFilter::WebSocket
                    && self.active_sockets_only
                    && !row.websocket_active)
                || !self.hosts.accepts(&row.host)
            {
                continue;
            }
            if let Some(set) = &filter_match_set
                && !set.contains(&row.id)
            {
                continue;
            }
            if !search_trimmed.is_empty() && !row.search_haystack.contains(&search_trimmed) {
                let found = self.search_cache.rows.entry(row.id).or_insert_with(|| {
                    runtime
                        .get(row.id)
                        .is_some_and(|flow| runtime.matches_text(&flow, &search_trimmed))
                });
                if !*found {
                    continue;
                }
            }
            self.visible.push(idx);
        }
        self.plugin_tasks
            .columns
            .apply_filter(&self.rows, &mut self.visible);
        if let Some(id) = self.revealed_flow
            && self.selected_flow == Some(id)
            && let Some(&index) = self.row_index_by_id.get(&id)
            && !self.visible.contains(&index)
        {
            self.visible.push(index);
        }
        self.retain_visible_selection();
        self.sort_visible();
    }

    fn sort_visible(&mut self) {
        let col = self.sort_column;
        let dir = self.sort_direction;
        let rows = &self.rows;
        self.visible.sort_by(|&a, &b| {
            let ra = &rows[a];
            let rb = &rows[b];
            let ord = match col {
                FlowColumnId::Index => ra.index.cmp(&rb.index),
                FlowColumnId::Source => ra.source.cmp(&rb.source),
                FlowColumnId::Method => ra.method.cmp(&rb.method),
                FlowColumnId::Url => (&ra.host, &ra.path).cmp(&(&rb.host, &rb.path)),
                FlowColumnId::Status => ra.status.cmp(&rb.status),
                FlowColumnId::Process => ra.process.cmp(&rb.process).then(ra.pid.cmp(&rb.pid)),
                FlowColumnId::ContentType => ra.content_type.cmp(&rb.content_type),
                FlowColumnId::Size => ra.size.cmp(&rb.size),
                FlowColumnId::Duration => ra.duration_ms.cmp(&rb.duration_ms),
                FlowColumnId::Time => ra.timestamp_created.total_cmp(&rb.timestamp_created),
            };
            match dir {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            }
        });
    }
}

/// Whether search box text is a filter expression rather than plain search text.
fn is_filter_expression(text: &str) -> bool {
    text.trim_start().starts_with(['~', '!', '('])
}
