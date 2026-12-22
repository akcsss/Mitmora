//! The messages of a long-lived connection (WebSocket, raw TCP), cheap to clone.
//!
//! Live connections are snapshotted into the flow store after every message. With a `Vec`,
//! every snapshot copies all messages so far, so recording a long connection costs quadratic
//! time (mitmproxy pays the same). The log seals full chunks behind `Arc`s instead: a clone
//! copies one pointer per chunk plus the open chunk. Hooks only change the newest message,
//! which is always in the open chunk.
//!
//! A log can also stop keeping messages ([`MessageLog::limit_last`]) to bound the memory of a
//! connection that runs for hours; omitted messages are still counted.

use std::sync::Arc;

/// Messages per sealed chunk.
const CHUNK: usize = 64;

/// Most messages a limited log keeps, whatever their size: many tiny or empty messages would
/// otherwise accumulate without bound.
const MAX_KEPT_MESSAGES: usize = 10_000;

/// A message a [`MessageLog`] can hold.
pub trait LoggedMessage: Clone {
    /// Size of the message's content in bytes.
    fn content_len(&self) -> usize;
}

/// Messages that went through the connection but are not kept in the flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Omitted {
    /// How many messages.
    pub messages: u64,
    /// Their content size in bytes.
    pub bytes: u64,
}

/// An append-only list of messages; see the module documentation.
#[derive(Clone, Debug)]
pub struct MessageLog<T> {
    /// Full chunks with their content size.
    sealed: Vec<(Arc<[T]>, usize)>,
    /// Content size of all sealed chunks.
    sealed_bytes: usize,
    open: Vec<T>,
    omitted: Omitted,
}

impl<T> Default for MessageLog<T> {
    fn default() -> Self {
        Self {
            sealed: Vec::new(),
            sealed_bytes: 0,
            open: Vec::new(),
            omitted: Omitted::default(),
        }
    }
}

impl<T: LoggedMessage> MessageLog<T> {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of kept messages.
    pub fn len(&self) -> usize {
        self.sealed.len() * CHUNK + self.open.len()
    }

    /// Whether no message is kept.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends a message.
    pub fn push(&mut self, message: T) {
        if self.open.len() == CHUNK {
            let chunk = std::mem::replace(&mut self.open, Vec::with_capacity(CHUNK));
            let size = chunk.iter().map(T::content_len).sum();
            self.sealed_bytes += size;
            self.sealed.push((chunk.into(), size));
        }
        self.open.push(message);
    }

    /// The newest message.
    pub fn last(&self) -> Option<&T> {
        self.open
            .last()
            .or_else(|| self.sealed.last().and_then(|(chunk, _)| chunk.last()))
    }

    /// The newest message, for changing it.
    pub fn last_mut(&mut self) -> Option<&mut T> {
        self.unseal_if_open_is_empty();
        self.open.last_mut()
    }

    /// Removes and returns the newest message.
    pub fn pop(&mut self) -> Option<T> {
        self.unseal_if_open_is_empty();
        self.open.pop()
    }

    /// Stops keeping the newest message, counting it as omitted instead.
    pub fn omit_last(&mut self) {
        if let Some(message) = self.pop() {
            self.omitted.messages = self.omitted.messages.saturating_add(1);
            self.omitted.bytes = self
                .omitted
                .bytes
                .saturating_add(message.content_len() as u64);
        }
    }

    /// Omits the message at `index` if the messages before it already hold `limit` bytes or are
    /// 10 000, so a connection keeps about `limit` bytes of content. Does nothing unless that
    /// message is the newest one: an addon may have removed it, and then nothing else must go.
    pub fn limit_last(&mut self, index: usize, limit: usize) {
        let Some(last) = self.last().filter(|_| index + 1 == self.len()) else {
            return;
        };
        if self.len() > MAX_KEPT_MESSAGES || self.content_len() - last.content_len() >= limit {
            self.omit_last();
        }
    }

    /// Restore omission counters when loading a capture with a partial message history.
    pub fn restore_omitted(&mut self, omitted: Omitted) {
        self.omitted = omitted;
    }

    /// The messages that are not kept.
    pub fn omitted(&self) -> Omitted {
        self.omitted
    }

    /// The `index`-th kept message.
    pub fn get(&self, index: usize) -> Option<&T> {
        match self.sealed.get(index / CHUNK) {
            Some((chunk, _)) => chunk.get(index % CHUNK),
            None => self.open.get(index - self.sealed.len() * CHUNK),
        }
    }

    /// The kept messages, oldest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.sealed
            .iter()
            .flat_map(|(chunk, _)| chunk.iter())
            .chain(&self.open)
    }

    /// Total content size of the kept messages, in bytes.
    pub fn content_len(&self) -> usize {
        self.sealed_bytes + self.open.iter().map(T::content_len).sum::<usize>()
    }

    /// Approximate memory held by the kept messages, in bytes. Small messages take more room
    /// than their content.
    pub fn memory_size(&self) -> usize {
        self.content_len() + self.len() * size_of::<T>()
    }

    /// Makes the newest sealed chunk open again (copying it) when the open one is empty, so
    /// the newest message can change. Happens only after `pop` emptied the open chunk.
    fn unseal_if_open_is_empty(&mut self) {
        if self.open.is_empty()
            && let Some((chunk, size)) = self.sealed.pop()
        {
            self.sealed_bytes -= size;
            self.open = chunk.to_vec();
        }
    }
}

impl<T: LoggedMessage + PartialEq> PartialEq for MessageLog<T> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.omitted == other.omitted && self.iter().eq(other.iter())
    }
}

impl<T: LoggedMessage> FromIterator<T> for MessageLog<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut log = Self::new();
        for message in iter {
            log.push(message);
        }
        log
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl LoggedMessage for Vec<u8> {
        fn content_len(&self) -> usize {
            self.len()
        }
    }

    fn log(count: u8) -> MessageLog<Vec<u8>> {
        (0..count).map(|n| vec![n]).collect()
    }

    #[test]
    fn messages_keep_their_order_across_chunks() {
        let log = log(150);
        assert_eq!(log.len(), 150);
        assert_eq!(log.get(0), Some(&vec![0]));
        assert_eq!(log.get(64), Some(&vec![64]));
        assert_eq!(log.get(149), Some(&vec![149]));
        assert_eq!(log.get(150), None);
        let all: Vec<u8> = log.iter().map(|message| message[0]).collect();
        assert_eq!(all, (0..150).collect::<Vec<_>>());
        assert_eq!(log.content_len(), 150);
    }

    #[test]
    fn clones_share_sealed_chunks() {
        let log = log(130);
        let clone = log.clone();
        assert!(Arc::ptr_eq(&log.sealed[1].0, &clone.sealed[1].0));
        assert_eq!(log, clone);
    }

    #[test]
    fn the_newest_message_can_change_or_be_omitted() {
        let mut log = log(65);
        log.last_mut().unwrap().push(9);
        assert_eq!(log.last(), Some(&vec![64, 9]));
        log.omit_last();
        assert_eq!(log.len(), 64);
        log.last_mut().unwrap().push(7);
        assert_eq!(
            log.get(63),
            Some(&vec![63, 7]),
            "the sealed chunk was opened again"
        );
        assert_eq!(
            log.omitted(),
            Omitted {
                messages: 1,
                bytes: 2
            }
        );
    }

    #[test]
    fn messages_past_the_limit_are_counted_but_not_kept() {
        let mut log = MessageLog::new();
        for n in 0..100 {
            log.push(vec![n; 10]);
            log.limit_last(log.len() - 1, 650);
        }
        assert_eq!(log.len(), 65, "the message crossing the limit is kept");
        assert_eq!(log.content_len(), 650);
        let omitted = Omitted {
            messages: 35,
            bytes: 350,
        };
        assert_eq!(log.omitted(), omitted);
    }

    #[test]
    fn tiny_messages_are_limited_and_counted_by_the_room_they_take() {
        let mut log = MessageLog::new();
        for _ in 0..MAX_KEPT_MESSAGES + 5 {
            log.push(Vec::new());
            log.limit_last(log.len() - 1, 1024);
        }
        assert_eq!(log.len(), MAX_KEPT_MESSAGES);
        assert_eq!(log.omitted().messages, 5);
        assert_eq!(log.content_len(), 0);
        assert_eq!(log.memory_size(), MAX_KEPT_MESSAGES * size_of::<Vec<u8>>());
    }

    #[test]
    fn a_removed_message_does_not_cost_its_predecessor() {
        let mut log = log(65);
        log.pop();
        log.limit_last(64, 0);
        assert_eq!(log.len(), 64);
        assert_eq!(log.content_len(), 64, "sizes follow the unsealed chunk");
    }
}
