//! Multi-selection of flow table rows with desktop click semantics (FR-VIEW-001):
//! a plain click selects one row, Ctrl toggles a row, Shift extends a range from the anchor
//! and Ctrl+Shift adds that range to the current selection.

use std::collections::HashSet;

use mitmora_model::FlowId;
use mitmora_runtime::FlowService;

use crate::model::AppViewModel;

/// Keyboard modifiers held during a row click.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClickModifiers {
    /// Ctrl (Cmd on macOS): toggle or add.
    pub toggle: bool,
    /// Shift: extend a range from the anchor row.
    pub range: bool,
}

/// Selected flow ids plus the anchor row used for Shift ranges.
#[derive(Debug, Clone, Default)]
pub struct FlowSelection {
    ids: HashSet<FlowId>,
    anchor: Option<FlowId>,
}

impl FlowSelection {
    /// Number of selected flows.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether nothing is selected.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Whether `id` is selected.
    pub fn contains(&self, id: FlowId) -> bool {
        self.ids.contains(&id)
    }

    /// Replaces the selection with the single row `id`.
    pub fn select_only(&mut self, id: FlowId) {
        self.ids.clear();
        self.ids.insert(id);
        self.anchor = Some(id);
    }

    /// Clears the selection.
    pub fn clear(&mut self) {
        self.ids.clear();
        self.anchor = None;
    }

    /// Selects every id in `order` (Ctrl+A).
    pub fn select_all(&mut self, order: impl IntoIterator<Item = FlowId>) {
        self.ids.extend(order);
    }

    /// Applies a click on `id`; `order` is the visible row order used to resolve ranges.
    /// Returns whether `id` is selected afterwards.
    pub fn click(&mut self, id: FlowId, modifiers: ClickModifiers, order: &[FlowId]) -> bool {
        match (modifiers.toggle, modifiers.range) {
            (false, false) => self.select_only(id),
            (true, false) => {
                if !self.ids.remove(&id) {
                    self.ids.insert(id);
                }
                self.anchor = Some(id);
            }
            (add, true) => {
                let range = self
                    .anchor
                    .and_then(|anchor| range_between(order, anchor, id));
                match range {
                    Some(range) => {
                        if !add {
                            self.ids.clear();
                        }
                        self.ids.extend(range.iter().copied());
                    }
                    None => self.select_only(id),
                }
            }
        }
        self.ids.contains(&id)
    }

    /// Selected ids in `order` (ids outside `order` are left out).
    pub fn ordered(&self, order: impl IntoIterator<Item = FlowId>) -> Vec<FlowId> {
        order
            .into_iter()
            .filter(|id| self.ids.contains(id))
            .collect()
    }

    /// Drops ids for which `keep` returns `false` (e.g. rows that were filtered or deleted).
    pub fn retain(&mut self, mut keep: impl FnMut(FlowId) -> bool) {
        self.ids.retain(|id| keep(*id));
        if self
            .anchor
            .is_some_and(|anchor| !self.ids.contains(&anchor))
        {
            self.anchor = None;
        }
    }
}

impl AppViewModel {
    /// Ids of the visible rows in display order.
    pub fn visible_ids(&self) -> Vec<FlowId> {
        self.visible
            .iter()
            .filter_map(|&idx| self.rows.get(idx).map(|row| row.id))
            .collect()
    }

    /// Applies a row click; the clicked row becomes the detail flow when it ends up selected.
    pub fn click_flow(&mut self, id: FlowId, modifiers: ClickModifiers) {
        let order = if modifiers.range {
            self.visible_ids()
        } else {
            Vec::new()
        };
        if self.selection.click(id, modifiers, &order) {
            self.select_flow(Some(id));
        } else if self.selected_flow == Some(id) {
            // Ctrl-click removed the detail flow; the rest of the selection stays.
            self.select_flow(None);
        }
    }

    /// Selects every visible row (Ctrl+A).
    pub fn select_all_visible(&mut self) {
        let ids = self.visible_ids();
        self.selection.select_all(ids);
    }

    /// Deletes every selected flow (or the detail flow when nothing is selected).
    pub fn delete_selected(&mut self) {
        let mut ids = self.selection.ordered(self.visible_ids());
        if ids.is_empty() {
            ids.extend(self.selected_flow);
        }
        for id in ids {
            self.runtime().delete(id);
        }
        self.selection.clear();
        self.poll_events();
    }

    /// Drops selected ids that are no longer visible (called after the filters changed).
    pub(crate) fn retain_visible_selection(&mut self) {
        if self.selection.is_empty() {
            return;
        }
        let visible: HashSet<FlowId> = self.visible_ids().into_iter().collect();
        self.selection.retain(|id| visible.contains(&id));
    }

    /// Applies a click in the host sidebar and refilters the table.
    pub fn click_host(&mut self, host: &str, toggle: bool) {
        self.hosts.click(host, toggle);
        self.rebuild_visible();
    }

    /// Shows flows to every host again.
    pub fn show_all_hosts(&mut self) {
        if self.hosts.clear_selection() {
            self.rebuild_visible();
        }
    }
}

/// The inclusive slice of `order` between `a` and `b`, in either direction.
fn range_between(order: &[FlowId], a: FlowId, b: FlowId) -> Option<&[FlowId]> {
    let first = order.iter().position(|id| *id == a)?;
    let second = order.iter().position(|id| *id == b)?;
    Some(&order[first.min(second)..=first.max(second)])
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: ClickModifiers = ClickModifiers {
        toggle: false,
        range: false,
    };
    const CTRL: ClickModifiers = ClickModifiers {
        toggle: true,
        range: false,
    };
    const SHIFT: ClickModifiers = ClickModifiers {
        toggle: false,
        range: true,
    };
    const CTRL_SHIFT: ClickModifiers = ClickModifiers {
        toggle: true,
        range: true,
    };

    fn ids(n: usize) -> Vec<FlowId> {
        (0..n).map(|_| FlowId::new()).collect()
    }

    #[test]
    fn plain_click_selects_one_and_ctrl_toggles() {
        let order = ids(4);
        let mut sel = FlowSelection::default();
        assert!(sel.click(order[1], PLAIN, &order));
        assert!(sel.click(order[3], CTRL, &order));
        assert_eq!(sel.ordered(order.iter().copied()), vec![order[1], order[3]]);
        assert!(!sel.click(order[1], CTRL, &order));
        assert_eq!(sel.ordered(order.iter().copied()), vec![order[3]]);
        sel.click(order[0], PLAIN, &order);
        assert_eq!(sel.len(), 1);
    }

    #[test]
    fn shift_selects_a_range_in_either_direction_and_ctrl_shift_adds_it() {
        let order = ids(6);
        let mut sel = FlowSelection::default();
        sel.click(order[4], PLAIN, &order);
        sel.click(order[1], SHIFT, &order);
        assert_eq!(sel.ordered(order.iter().copied()), order[1..=4].to_vec());
        // Shift again re-anchors nothing: the range is replaced from the same anchor.
        sel.click(order[5], SHIFT, &order);
        assert_eq!(sel.ordered(order.iter().copied()), order[4..=5].to_vec());
        sel.click(order[0], CTRL, &order);
        sel.click(order[1], CTRL_SHIFT, &order);
        assert_eq!(sel.len(), 4);
    }

    #[test]
    fn shift_without_a_visible_anchor_selects_only_the_row() {
        let order = ids(3);
        let mut sel = FlowSelection::default();
        sel.click(order[2], SHIFT, &order);
        assert_eq!(sel.ordered(order.iter().copied()), vec![order[2]]);
        sel.retain(|id| id != order[2]);
        assert!(sel.is_empty());
        sel.click(order[0], SHIFT, &order);
        assert_eq!(sel.len(), 1);
    }
}
