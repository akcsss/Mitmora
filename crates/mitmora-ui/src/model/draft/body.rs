//! Lossless conversion between the structured editor and a decoded message body.

use std::fmt::Write as _;

use mitmora_model::Body;
use mitmora_runtime::InspectedBody;
use serde::{Deserialize, Serialize};

use super::DraftError;

/// Largest body that can be edited, in the editor or by way of a file.
pub const MAX_EDIT_BYTES: usize = 4 << 20;
/// Longest text put into the editor. It lays out all of its text on every change, which takes
/// 20 ms for this much; longer bodies are saved to a file, edited there and loaded again.
const MAX_INLINE_TEXT: usize = 256 << 10;

/// Reason an inspected body can only be downloaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadOnly {
    /// The capture contains only a preview or has already been forwarded.
    Stream,
    /// Body loading or HTTP decoding failed.
    Decode,
    /// Too large to edit interactively.
    Size,
}

/// Editable decoded payload. Hex is a reversible presentation, never a wire encoding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftBody {
    /// UTF-8 or whitespace-separated hexadecimal octets.
    pub text: String,
    /// Display as hexadecimal.
    pub hex: bool,
    /// Read-only state from the captured message.
    pub locked: Option<ReadOnly>,
    /// Whether the text is too long for the editor. Decided when the body is set, so that the
    /// editor does not go away while someone types.
    #[serde(default)]
    pub external: bool,
}

impl DraftBody {
    pub(super) fn inspect(body: &Body, stream: bool, inspected: &InspectedBody) -> Self {
        let locked = if stream || body.is_truncated() {
            Some(ReadOnly::Stream)
        } else if !inspected.decoded {
            Some(ReadOnly::Decode)
        } else if inspected.bytes.len() > MAX_EDIT_BYTES {
            Some(ReadOnly::Size)
        } else {
            return Self::from_bytes(&inspected.bytes);
        };
        Self {
            locked,
            ..Self::default()
        }
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        match std::str::from_utf8(bytes) {
            Ok(text) if !text.contains('\0') => Self::from_text(text.into(), false),
            _ => Self::from_text(hex_text(bytes), true),
        }
    }

    fn from_text(text: String, hex: bool) -> Self {
        Self {
            external: text.len() > MAX_INLINE_TEXT,
            text,
            hex,
            locked: None,
        }
    }

    /// Replaces an editable body, choosing a lossless display mode.
    pub fn load(&mut self, bytes: &[u8]) -> Result<(), DraftError> {
        if self.locked.is_some() {
            return Err(DraftError::ReadOnlyReplace);
        }
        check_size(bytes.len())?;
        *self = Self::from_bytes(bytes);
        Ok(())
    }

    /// Returns the edited bytes, rejecting malformed hex before any state is changed.
    pub fn bytes(&self) -> Result<Vec<u8>, DraftError> {
        if self.locked.is_some() {
            return Err(DraftError::ReadOnlyEdit);
        }
        if !self.hex {
            check_size(self.text.len())?;
            return Ok(self.text.as_bytes().to_vec());
        }
        let mut high = None;
        let mut out = Vec::new();
        for (pos, ch) in self.text.bytes().enumerate() {
            if ch.is_ascii_whitespace() {
                continue;
            }
            let digit = char::from(ch)
                .to_digit(16)
                .ok_or(DraftError::InvalidHexDigit(pos + 1))? as u8;
            match high.take() {
                None => high = Some(digit),
                Some(first) => {
                    check_size(out.len() + 1)?;
                    out.push(first << 4 | digit);
                }
            }
        }
        if high.is_some() {
            return Err(DraftError::IncompleteHexByte);
        }
        Ok(out)
    }

    /// Switches representation only when the conversion is lossless.
    pub fn toggle_hex(&mut self) -> Result<(), DraftError> {
        let bytes = self.bytes()?;
        let text = if self.hex {
            String::from_utf8(bytes).map_err(|_| DraftError::NotUtf8)?
        } else {
            hex_text(&bytes)
        };
        *self = Self::from_text(text, !self.hex);
        Ok(())
    }
}

fn check_size(n: usize) -> Result<(), DraftError> {
    if n > MAX_EDIT_BYTES {
        return Err(DraftError::BodyTooLarge);
    }
    Ok(())
}

fn hex_text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 {
            text.push(if i % 16 == 0 { '\n' } else { ' ' });
        }
        let _ = write!(text, "{byte:02x}");
    }
    text
}
