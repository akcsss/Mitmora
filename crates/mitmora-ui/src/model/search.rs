//! List filtering, named presets and navigation within the current search result.

use mitmora_model::Flow;
use mitmora_runtime::{FlowService, SearchMatches, SearchPart};
use serde::{Deserialize, Serialize};

use super::matches::Judge;
use super::{AppViewModel, QuickFilter, SortDirection};
use crate::extensions::{DetailTabId, FlowColumnId, MessagePart};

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

/// One selected occurrence with bounded, UTF-8 safe context for the view.
#[derive(Debug, Clone)]
pub struct MatchPreview {
    /// The matching field.
    pub part: SearchPart,
    /// Byte offset in the unformatted field.
    pub offset: usize,
    /// One-based source line.
    pub line: usize,
    /// Byte offset in the source line.
    pub column: usize,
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
                column: before.len(),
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
            SearchPart::RequestHeader(_) => {
                self.request_part = Some(MessagePart::Headers);
                DetailTabId::Request
            }
            SearchPart::RequestBody => {
                self.request_part = Some(MessagePart::Body);
                DetailTabId::Request
            }
            SearchPart::ResponseHeader(_) => {
                self.response_part = Some(MessagePart::Headers);
                DetailTabId::Response
            }
            SearchPart::ResponseBody => {
                self.response_part = Some(MessagePart::Body);
                DetailTabId::Response
            }
            SearchPart::WebSocket(_) => DetailTabId::WebSocket,
            _ => DetailTabId::Overview,
        };
    }

    /// Updates the search box. Text starting with `~`, `!` or `(` is a mitmproxy filter
    /// expression; anything else searches URLs, headers and bodies.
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

    /// Whether the list still waits for a filter or search to go through the capture.
    pub(crate) fn filter_working(&self) -> bool {
        self.filter_matches.is_working() || self.text_matches.is_working()
    }

    /// Takes in what a filter or search has found on its worker thread.
    pub(crate) fn poll_filter_tasks(&mut self) -> bool {
        if !self.filter_working() {
            return false;
        }
        let arrived = self.advance_matches();
        if arrived {
            self.rebuild_visible();
        }
        arrived
    }

    fn advance_matches(&mut self) -> bool {
        self.filter_matches.advance(&self.runtime) | self.text_matches.advance(&self.runtime)
    }

    /// The filter expression in effect; an invalid one filters nothing.
    fn filter_judge(&self) -> Option<Judge> {
        let expression = self.filter_text.trim();
        if expression.is_empty() || self.filter_error.is_some() {
            return None;
        }
        self.runtime.matcher(expression).ok().map(Judge::Filter)
    }

    fn text_judge(&self) -> Option<Judge> {
        let needle = self.search_text.trim().to_ascii_lowercase();
        (!needle.is_empty()).then_some(Judge::Text(needle))
    }

    /// Judges every flow again, as plugins that take part in filters and searches have changed.
    pub(super) fn rejudge_flows(&mut self) {
        let (filter, text) = (self.filter_judge(), self.text_judge());
        self.filter_matches.rejudge(filter, self.rows.iter());
        self.text_matches.rejudge(text, self.rows.iter());
    }

    fn update_queries(&mut self) {
        if self.filter_matches.query() != self.filter_text.trim() {
            let judge = self.filter_judge();
            let query = self.filter_text.trim().to_owned();
            self.filter_matches.restart(query, judge, self.rows.iter());
        }
        if self.text_matches.query() != self.search_text.trim() {
            let judge = self.text_judge();
            let query = self.search_text.trim().to_owned();
            self.text_matches.restart(query, judge, self.rows.iter());
        }
    }

    /// Recomputes `self.visible` using quick filter, mitmproxy filter expression, search and sort.
    pub fn rebuild_visible(&mut self) {
        self.update_queries();
        self.advance_matches();
        self.visible.clear();
        self.visible.reserve(self.rows.len());
        for (idx, row) in self.rows.iter().enumerate() {
            if Some(row.id) == self.revealed_flow && self.selected_flow == Some(row.id) {
                self.visible.push(idx);
                continue;
            }
            let shown = self
                .sources
                .selected
                .is_none_or(|ip| row.source == Some(ip))
                && row.matches_quick(self.quick_filter)
                && (self.quick_filter != QuickFilter::WebSocket
                    || !self.active_sockets_only
                    || row.websocket_active)
                && self.hosts.accepts(&row.host)
                && self.filter_matches.shows(row.id)
                && self.text_matches.shows(row.id);
            if shown {
                self.visible.push(idx);
            }
        }
        self.plugin_tasks
            .columns
            .apply_filter(&self.rows, &mut self.visible);
        if let Some(id) = self.revealed_flow
            && self.selected_flow == Some(id)
            && let Some(index) = self.rows.position(id)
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
