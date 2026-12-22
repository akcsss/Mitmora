//! The rows behind the flow table.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Index;

use mitmora_model::{Flow, FlowId};

use super::flow_row::FlowRow;

/// The rows of the flow table in the order the flows were first seen.
///
/// Flows leave at the front as fast as they arrive at the back once the capture has reached its
/// limit, so both are cheap. Rows keep their display number for good.
#[derive(Debug, Default)]
pub struct FlowRows {
    /// Ascending by [`FlowRow::index`].
    rows: VecDeque<FlowRow>,
    /// The display number of every flow in `rows`.
    numbers: HashMap<FlowId, usize>,
    last_number: usize,
}

impl FlowRows {
    /// Number of rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether there are no rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The row at `position`.
    pub fn get(&self, position: usize) -> Option<&FlowRow> {
        self.rows.get(position)
    }

    /// The rows in order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &FlowRow> + ExactSizeIterator {
        self.rows.iter()
    }

    /// Whether `id` has a row.
    pub fn contains(&self, id: FlowId) -> bool {
        self.numbers.contains_key(&id)
    }

    /// Where the row of `id` is.
    pub fn position(&self, id: FlowId) -> Option<usize> {
        let number = self.numbers.get(&id)?;
        self.rows.binary_search_by_key(number, |row| row.index).ok()
    }

    /// The row of `id`.
    pub fn find(&self, id: FlowId) -> Option<&FlowRow> {
        self.get(self.position(id)?)
    }

    /// Updates the row of `flow`, or adds one at the end. Returns the row it replaced.
    pub(super) fn put(&mut self, flow: &Flow) -> (Option<FlowRow>, &FlowRow) {
        if let Some(position) = self.position(flow.id()) {
            let row = &mut self.rows[position];
            let old = std::mem::replace(row, FlowRow::from_flow(row.index, flow));
            return (Some(old), row);
        }
        self.last_number += 1;
        self.numbers.insert(flow.id(), self.last_number);
        self.rows
            .push_back(FlowRow::from_flow(self.last_number, flow));
        (None, &self.rows[self.rows.len() - 1])
    }

    /// Removes the rows of `ids` and returns them.
    pub(super) fn remove(&mut self, ids: &HashSet<FlowId>) -> Vec<FlowRow> {
        let listed = ids.iter().filter(|id| self.numbers.remove(*id).is_some());
        let count = listed.count();
        let mut removed = Vec::with_capacity(count);
        // Evicted flows are the oldest ones.
        while removed.len() < count
            && let Some(row) = self.rows.pop_front_if(|row| ids.contains(&row.id))
        {
            removed.push(row);
        }
        if removed.len() < count {
            let (gone, kept) = std::mem::take(&mut self.rows)
                .into_iter()
                .partition::<VecDeque<_>, _>(|row| ids.contains(&row.id));
            removed.extend(gone);
            self.rows = kept;
        }
        removed
    }

    /// Replaces all rows by those of `flows`. Flows that had a row keep their number.
    pub(super) fn reload<'a>(&mut self, flows: impl Iterator<Item = &'a Flow>) {
        let known = std::mem::take(&mut self.numbers);
        self.rows.clear();
        for flow in flows {
            let number = known.get(&flow.id()).copied().unwrap_or_else(|| {
                self.last_number += 1;
                self.last_number
            });
            self.numbers.insert(flow.id(), number);
            self.rows.push_back(FlowRow::from_flow(number, flow));
        }
        // A flow can have been listed ahead of older ones that were left out at first.
        self.rows.make_contiguous().sort_by_key(|row| row.index);
    }

    /// Removes all rows and releases their memory; numbering goes on.
    pub(super) fn clear(&mut self) {
        *self = Self {
            last_number: self.last_number,
            ..Self::default()
        };
    }

    /// How many rows fit into the memory held.
    pub fn capacity(&self) -> usize {
        self.rows.capacity()
    }
}

/// Rows numbered in ascending order.
impl From<Vec<FlowRow>> for FlowRows {
    fn from(rows: Vec<FlowRow>) -> Self {
        Self {
            numbers: rows.iter().map(|row| (row.id, row.index)).collect(),
            last_number: rows.last().map_or(0, |row| row.index),
            rows: rows.into(),
        }
    }
}

impl Index<usize> for FlowRows {
    type Output = FlowRow;

    fn index(&self, position: usize) -> &FlowRow {
        &self.rows[position]
    }
}

#[cfg(test)]
mod tests {
    use mitmora_model::{ClientConn, ServerConn, TcpFlow};

    use super::*;

    fn flow() -> Flow {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let client = ClientConn::new(peer, peer, 0.0);
        Flow::Tcp(TcpFlow::new(client, ServerConn::new(None), 0.0))
    }

    fn numbers(rows: &FlowRows) -> Vec<usize> {
        rows.iter().map(|row| row.index).collect()
    }

    #[test]
    fn rows_keep_their_numbers_while_others_leave() {
        let flows: Vec<Flow> = (0..6).map(|_| flow()).collect();
        let mut rows = FlowRows::default();
        for flow in &flows {
            rows.put(flow);
        }
        let ids = |positions: &[usize]| positions.iter().map(|&i| flows[i].id()).collect();
        assert_eq!(rows.remove(&ids(&[0, 1])).len(), 2);
        assert_eq!(numbers(&rows), [3, 4, 5, 6]);
        assert_eq!(rows.position(flows[4].id()), Some(2));
        // From the front and the middle at once, and one that is gone already.
        assert_eq!(rows.remove(&ids(&[0, 2, 4])).len(), 2);
        assert_eq!(numbers(&rows), [4, 6]);
        assert_eq!(rows.position(flows[5].id()), Some(1));
        assert!(rows.find(flows[4].id()).is_none());

        assert!(rows.put(&flows[3]).0.is_some(), "updated in place");
        rows.put(&flow());
        assert_eq!(numbers(&rows), [4, 6, 7]);

        rows.reload(flows.iter());
        assert_eq!(numbers(&rows), [4, 6, 8, 9, 10, 11]);
        assert_eq!(rows.position(flows[3].id()), Some(0));
        rows.clear();
        rows.put(&flows[0]);
        assert_eq!(numbers(&rows), [12]);
    }
}
