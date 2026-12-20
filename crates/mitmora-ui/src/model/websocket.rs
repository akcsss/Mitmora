//! Direction and content selection over an append-only, bounded message log.

use std::ops::Range;

use mitmora_model::{WebSocketData, WebSocketMessage};

#[derive(Default)]
pub(crate) struct Inspector {
    pub direction: Option<bool>,
    pub query: String,
    pub visible: Vec<usize>,
    pub selected: Option<usize>,
    pub hex: bool,
    pub lines: Vec<Range<usize>>,
    scanned: usize,
}

impl Inspector {
    pub(crate) fn refresh(&mut self, ws: &WebSocketData, changed: bool, jump: Option<usize>) {
        if jump.is_some() {
            self.direction = None;
            self.query.clear();
        }
        if changed || jump.is_some() || self.scanned > ws.messages.len() {
            self.scanned = 0;
            self.visible.clear();
        }
        if self.scanned != ws.messages.len() {
            let query = self.query.to_lowercase();
            self.visible
                .extend((self.scanned..ws.messages.len()).filter(|&index| {
                    ws.messages.get(index).is_some_and(|msg| {
                        self.direction
                            .is_none_or(|client| msg.from_client == client)
                            && (query.is_empty() || msg.text().to_lowercase().contains(&query))
                    })
                }));
            self.scanned = ws.messages.len();
        }
        let selected = jump
            .or_else(|| {
                self.selected
                    .filter(|i| self.visible.binary_search(i).is_ok())
            })
            .or_else(|| self.visible.first().copied());
        if selected != self.selected {
            self.select(ws, selected);
        }
    }

    pub(crate) fn select(&mut self, ws: &WebSocketData, index: Option<usize>) {
        self.selected = index;
        self.lines.clear();
        if let Some(msg) = index.and_then(|i| ws.messages.get(i)) {
            self.hex = readable(msg).is_none();
            self.index(msg);
        }
    }

    /// Split very long minified text on UTF-8 boundaries. Only visible lines are laid out.
    pub(crate) fn index(&mut self, msg: &WebSocketMessage) {
        self.lines.clear();
        if self.hex {
            return;
        }
        let Some(text) = readable(msg) else { return };
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            let end = start + line.len();
            while start < end {
                let next = text.floor_char_boundary((start + 192).min(end));
                self.lines.push(start..next);
                start = next;
            }
        }
    }
}

pub(crate) fn readable(msg: &WebSocketMessage) -> Option<&str> {
    std::str::from_utf8(&msg.content).ok().filter(|s| {
        !s.chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitmora_model::MessageKind;

    #[test]
    fn messages_preserve_original_indices_and_full_utf8_content() {
        let mut ws = WebSocketData::default();
        let mut state = Inspector {
            direction: Some(false),
            query: "MATCH".into(),
            ..Default::default()
        };
        ws.messages.push(WebSocketMessage::new(
            MessageKind::Text,
            true,
            "match".into(),
            1.0,
        ));
        state.refresh(&ws, false, None);
        assert!(state.visible.is_empty());
        let text = "文🙂".repeat(512) + "match\nend";
        ws.messages.push(WebSocketMessage::new(
            MessageKind::Binary,
            false,
            text.clone().into(),
            2.0,
        ));
        state.refresh(&ws, false, None);
        assert_eq!(state.selected, Some(1));
        assert!(!state.hex);
        assert_eq!(
            state
                .lines
                .iter()
                .map(|r| &text[r.clone()])
                .collect::<String>(),
            text
        );
        state.refresh(&ws, false, Some(0));
        assert_eq!(state.selected, Some(0));
        assert_eq!(state.visible, vec![0, 1]);
    }
}
