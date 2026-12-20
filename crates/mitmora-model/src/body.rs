//! Message bodies.

use std::path::{Path, PathBuf};

use bytes::Bytes;

/// A raw (still content-encoded) HTTP message body.
///
/// Decoding (`Content-Encoding`) happens on demand in the view layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Body {
    /// No body bytes.
    #[default]
    Empty,
    /// The complete body, held in memory.
    Bytes(Bytes),
    /// A large body spilled to a temporary file in the session directory (ADR-0006).
    Spilled {
        /// Path of the temporary file holding the raw bytes.
        path: PathBuf,
        /// Full byte length of the spilled body.
        size: u64,
    },
    /// A streamed body (`stream_large_bodies`) of which only the beginning was kept.
    Truncated {
        /// The first bytes of the body.
        prefix: Bytes,
        /// The size of the whole body in bytes.
        size: u64,
    },
}

impl Body {
    /// Number of bytes held in memory. For a spilled body this is `0`; for a truncated body it
    /// is the kept prefix length, less than [`size`](Self::size).
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether no bytes are held in memory and the total size is zero.
    pub fn is_empty(&self) -> bool {
        self.size() == 0
    }

    /// The size of the whole body as transferred.
    pub fn size(&self) -> u64 {
        match self {
            Body::Truncated { size, .. } | Body::Spilled { size, .. } => *size,
            other => other.len() as u64,
        }
    }

    /// Bytes available for offline inspection, including any bytes spilled to disk.
    pub fn retained_size(&self) -> u64 {
        if self.is_truncated() {
            self.len() as u64
        } else {
            self.size()
        }
    }

    /// Whether only the beginning of the body was kept.
    pub fn is_truncated(&self) -> bool {
        matches!(self, Body::Truncated { .. })
    }

    /// Whether the body bytes are stored on disk rather than in memory.
    pub fn is_spilled(&self) -> bool {
        matches!(self, Body::Spilled { .. })
    }

    /// Path to the spilled file, if this body was spilled to disk.
    pub fn spilled_path(&self) -> Option<&Path> {
        match self {
            Body::Spilled { path, .. } => Some(path.as_path()),
            _ => None,
        }
    }

    /// The bytes held in memory: the whole body, the kept beginning of a truncated one, or
    /// empty when empty or spilled.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Body::Empty | Body::Spilled { .. } => &[],
            Body::Bytes(bytes) | Body::Truncated { prefix: bytes, .. } => bytes,
        }
    }

    /// The bytes held in memory as a cheaply cloneable [`Bytes`].
    pub fn to_bytes(&self) -> Bytes {
        match self {
            Body::Empty | Body::Spilled { .. } => Bytes::new(),
            Body::Bytes(bytes) | Body::Truncated { prefix: bytes, .. } => bytes.clone(),
        }
    }
}

impl From<Bytes> for Body {
    fn from(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Body::Empty
        } else {
            Body::Bytes(bytes)
        }
    }
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Bytes::from(bytes).into()
    }
}

impl From<&'static [u8]> for Body {
    fn from(bytes: &'static [u8]) -> Self {
        Bytes::from_static(bytes).into()
    }
}

impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Bytes::from_static(text.as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_normalises_to_empty_variant() {
        assert_eq!(Body::from(Vec::new()), Body::Empty);
        assert_eq!(Body::from("abc").len(), 3);
    }

    #[test]
    fn truncated_bodies_know_their_full_size() {
        let body = Body::Truncated {
            prefix: Bytes::from_static(b"abc"),
            size: 10,
        };
        assert_eq!((body.len(), body.size()), (3, 10));
        assert!(body.is_truncated() && !Body::from("abc").is_truncated());
        assert_eq!(body.as_bytes(), b"abc");
    }
}
