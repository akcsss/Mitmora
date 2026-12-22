//! Message bodies.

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
    /// The beginning of a streamed body, of which the rest was not kept
    /// (`stream_large_bodies`) or never arrived.
    Truncated {
        /// The first bytes of the body.
        prefix: Bytes,
        /// How many bytes were transferred.
        size: u64,
    },
}

impl Body {
    /// Number of bytes held in memory; for a truncated body the length of the kept beginning.
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether no bytes were transferred.
    pub fn is_empty(&self) -> bool {
        self.size() == 0
    }

    /// The size of the body as transferred, whether or not all of it was kept.
    pub fn size(&self) -> u64 {
        match self {
            Body::Truncated { size, .. } => *size,
            other => other.len() as u64,
        }
    }

    /// Whether this is only the beginning of the body.
    pub fn is_truncated(&self) -> bool {
        matches!(self, Body::Truncated { .. })
    }

    /// The bytes held in memory: the whole body, or the kept beginning of a truncated one.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Body::Empty => &[],
            Body::Bytes(bytes) | Body::Truncated { prefix: bytes, .. } => bytes,
        }
    }

    /// The bytes held in memory as a cheaply cloneable [`Bytes`].
    pub fn to_bytes(&self) -> Bytes {
        match self {
            Body::Empty => Bytes::new(),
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
