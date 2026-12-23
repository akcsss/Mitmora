//! Host sidebar of the Flows page: per-host flow and error counts maintained incrementally
//! as rows arrive, plus the list's search, sort, pinning and multi-select filter.
//!
//! Counting is O(1) per row update, and the sorted list is rebuilt only when something it
//! depends on changed, so the sidebar stays cheap with 100k flows.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::model::flow_row::{FlowRow, QuickFilter};

/// Aggregated traffic for one host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostStats {
    /// Number of flows to this host.
    pub flows: usize,
    /// Flows that failed or answered 4xx/5xx.
    pub errors: usize,
    /// Creation time of the newest flow (Unix seconds).
    pub last_seen: f64,
}

/// Host list sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostSort {
    /// Most recently active first.
    #[default]
    Recent,
    /// Alphabetical.
    Name,
}

/// Host sidebar state.
#[derive(Debug, Default)]
pub struct HostList {
    stats: HashMap<String, HostStats>,
    search: String,
    sort: HostSort,
    pinned: HashSet<String>,
    selected: HashSet<String>,
    /// Hosts in display order (pinned first), `None` when it must be rebuilt.
    order: Option<Vec<String>>,
}

fn is_error(row: &FlowRow) -> bool {
    row.matches_quick(QuickFilter::Errors)
}

impl HostList {
    /// Forgets every count (the selection, pins, search and sort are kept).
    pub fn reset(&mut self) {
        self.stats.clear();
        self.order = None;
    }

    /// Accounts for `new`, replacing the contribution of `old` when the row was updated.
    pub fn observe(&mut self, old: Option<&FlowRow>, new: &FlowRow) {
        if let Some(old) = old {
            if old.host == new.host {
                if let Some(stats) = self.stats.get_mut(&new.host) {
                    stats.errors = (stats.errors + usize::from(is_error(new)))
                        .saturating_sub(usize::from(is_error(old)));
                }
                return;
            }
            self.forget(old);
        }
        let stats = self.stats.entry(new.host.clone()).or_default();
        stats.flows += 1;
        stats.errors += usize::from(is_error(new));
        stats.last_seen = stats.last_seen.max(new.timestamp_created);
        self.order = None;
    }

    /// Takes back the contribution of a row that is gone.
    pub(super) fn forget(&mut self, row: &FlowRow) {
        if let Some(stats) = self.stats.get_mut(&row.host) {
            stats.flows = stats.flows.saturating_sub(1);
            stats.errors = stats.errors.saturating_sub(usize::from(is_error(row)));
            if stats.flows == 0 {
                self.stats.remove(&row.host);
            }
        }
        self.order = None;
    }

    /// Counts for `host`, if it has any flows.
    pub fn stats(&self, host: &str) -> Option<&HostStats> {
        self.stats.get(host)
    }

    /// Number of distinct hosts.
    pub fn host_count(&self) -> usize {
        self.stats.len()
    }

    /// Current search text.
    pub fn search(&self) -> &str {
        &self.search
    }

    /// Filters the list to hosts containing `text` (case-insensitive).
    pub fn set_search(&mut self, text: String) {
        if self.search != text {
            self.search = text;
            self.order = None;
        }
    }

    /// Current sort order.
    pub fn sort(&self) -> HostSort {
        self.sort
    }

    /// Changes the sort order.
    pub fn set_sort(&mut self, sort: HostSort) {
        if self.sort != sort {
            self.sort = sort;
            self.order = None;
        }
    }

    /// Whether `host` is pinned to the top.
    pub fn is_pinned(&self, host: &str) -> bool {
        self.pinned.contains(host)
    }

    /// Pinned hosts, sorted (for saving).
    pub fn pinned_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.pinned.iter().cloned().collect();
        hosts.sort();
        hosts
    }

    /// Replaces the pinned hosts (restoring saved preferences).
    pub fn set_pinned(&mut self, hosts: impl IntoIterator<Item = String>) {
        self.pinned = hosts.into_iter().collect();
        self.order = None;
    }

    /// Pins or unpins `host`.
    pub fn toggle_pin(&mut self, host: &str) {
        if !self.pinned.remove(host) {
            self.pinned.insert(host.to_owned());
        }
        self.order = None;
    }

    /// Whether `host` is part of the table filter.
    pub fn is_selected(&self, host: &str) -> bool {
        self.selected.contains(host)
    }

    /// Hosts the table is filtered to (empty: all hosts).
    pub fn selected_count(&self) -> usize {
        self.selected.len()
    }

    pub(super) fn selected_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<_> = self.selected.iter().cloned().collect();
        hosts.sort_unstable();
        hosts
    }

    pub(super) fn set_selected_hosts(&mut self, hosts: Vec<String>) {
        self.selected = hosts.into_iter().collect();
        self.order = None;
    }

    /// Whether the table should show a flow to `host`.
    pub fn accepts(&self, host: &str) -> bool {
        self.selected.is_empty() || self.selected.contains(host)
    }

    /// Applies a click on `host`: a plain click shows only that host (or all hosts again when
    /// it already was the only one), Ctrl adds or removes it.
    pub fn click(&mut self, host: &str, toggle: bool) {
        self.order = None;
        if toggle {
            if !self.selected.remove(host) {
                self.selected.insert(host.to_owned());
            }
        } else if self.selected.len() == 1 && self.selected.contains(host) {
            self.selected.clear();
        } else {
            self.selected.clear();
            self.selected.insert(host.to_owned());
        }
    }

    /// Shows all hosts again. Returns whether the filter changed.
    pub fn clear_selection(&mut self) -> bool {
        let changed = !self.selected.is_empty();
        self.selected.clear();
        self.order = None;
        changed
    }

    /// Hosts in display order: pinned first, then by the sort order, filtered by the search.
    /// Selected hosts the search or a lack of flows would hide lead the list, as a filter that
    /// cannot be seen looks like missing traffic.
    pub fn ordered(&mut self) -> &[String] {
        self.prepare_order();
        self.order()
    }

    /// The display order computed by the last [`HostList::prepare_order`].
    pub fn order(&self) -> &[String] {
        self.order.as_deref().unwrap_or_default()
    }

    /// Rebuilds the display order if anything it depends on changed.
    pub fn prepare_order(&mut self) {
        self.order.get_or_insert_with(|| {
            let needle = self.search.trim().to_lowercase();
            let found = |host: &&String| {
                self.stats.contains_key(*host)
                    && (needle.is_empty() || host.to_lowercase().contains(&needle))
            };
            let mut hosts: Vec<String> = self.stats.keys().filter(found).cloned().collect();
            hosts.sort_by(|a, b| {
                let pinned = self.pinned.contains(b).cmp(&self.pinned.contains(a));
                pinned.then_with(|| match self.sort {
                    HostSort::Name => a.cmp(b),
                    HostSort::Recent => recency(&self.stats, b, a).then_with(|| a.cmp(b)),
                })
            });
            let hidden = self.selected.iter().filter(|host| !found(host));
            let mut order: Vec<String> = hidden.cloned().collect();
            order.sort_unstable();
            order.append(&mut hosts);
            order
        });
    }
}

fn recency(stats: &HashMap<String, HostStats>, a: &str, b: &str) -> Ordering {
    let seen = |host: &str| stats.get(host).map_or(0.0, |s| s.last_seen);
    seen(a).total_cmp(&seen(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitmora_model::FlowId;

    fn row(host: &str, status: u16, created: f64) -> FlowRow {
        FlowRow {
            index: 0,
            id: FlowId::new(),
            mark: String::new(),
            method: "GET".into(),
            host: host.into(),
            path: "/".into(),
            status: Some(status),
            content_type: String::new(),
            size: 0,
            duration_ms: None,
            timestamp_created: created,
            intercepted: false,
            has_error: false,
            is_websocket: false,
            websocket_active: false,
            source: None,
            is_http: true,
            message_count: None,
            search_haystack: String::new(),
            process: String::new(),
            pid: None,
        }
    }

    #[test]
    fn counts_follow_added_and_updated_rows() {
        let mut list = HostList::default();
        let first = row("a.test", 200, 1.0);
        list.observe(None, &first);
        list.observe(None, &row("a.test", 500, 2.0));
        list.observe(None, &row("b.test", 200, 3.0));
        assert_eq!(
            list.stats("a.test").map(|s| (s.flows, s.errors)),
            Some((2, 1))
        );

        let failed = row("a.test", 404, 1.0);
        list.observe(Some(&first), &failed);
        assert_eq!(list.stats("a.test").map(|s| s.errors), Some(2));

        let moved = row("c.test", 200, 4.0);
        list.observe(Some(&failed), &moved);
        assert_eq!(
            list.stats("a.test").map(|s| (s.flows, s.errors)),
            Some((1, 1))
        );
        assert_eq!(list.host_count(), 3);
    }

    #[test]
    fn pinned_hosts_lead_then_recent_or_name_order_and_search_filters() {
        let mut list = HostList::default();
        list.observe(None, &row("old.test", 200, 1.0));
        list.observe(None, &row("new.test", 200, 9.0));
        list.observe(None, &row("api.test", 200, 5.0));
        assert_eq!(list.ordered(), ["new.test", "api.test", "old.test"]);
        list.set_sort(HostSort::Name);
        assert_eq!(list.ordered(), ["api.test", "new.test", "old.test"]);
        list.toggle_pin("old.test");
        assert_eq!(list.ordered(), ["old.test", "api.test", "new.test"]);
        list.set_search("NEW".into());
        assert_eq!(list.ordered(), ["new.test"]);
    }

    #[test]
    fn a_selected_host_stays_listed_while_it_filters_the_table() {
        let mut list = HostList::default();
        list.observe(None, &row("a.test", 200, 1.0));
        list.observe(None, &row("b.test", 200, 2.0));
        list.click("a.test", false);
        assert_eq!(list.ordered(), ["b.test", "a.test"]);
        list.set_search("b.".into());
        assert_eq!(list.ordered(), ["a.test", "b.test"]);
        list.reset();
        list.observe(None, &row("b.test", 200, 3.0));
        assert_eq!(list.ordered(), ["a.test", "b.test"]);
        list.clear_selection();
        assert_eq!(list.ordered(), ["b.test"]);
    }

    #[test]
    fn clicks_filter_to_one_host_or_several_with_ctrl() {
        let mut list = HostList::default();
        assert!(list.accepts("a.test"));
        list.click("a.test", false);
        assert!(list.accepts("a.test") && !list.accepts("b.test"));
        list.click("b.test", true);
        assert_eq!(list.selected_count(), 2);
        list.click("b.test", false);
        assert!(!list.accepts("a.test"));
        list.click("b.test", false);
        assert!(list.accepts("a.test"));
    }
}
