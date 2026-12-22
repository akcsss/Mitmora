//! Message bodies as scripts see them: decoded from their `Content-Encoding`, then as UTF-8
//! text, or as base64 when the bytes are not text.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mitmora_model::Headers;
use mitmora_proto::Error as DecodeError;
use mitmora_proto::encoding::decode;
use serde::Serialize;

/// Largest decoded body handed to a script (2 MiB); larger bodies are left out.
pub const MAX_SCRIPT_BODY_BYTES: usize = 2 << 20;

/// A body in the form scripts receive it. At most one of the two fields is set; both are
/// absent for an empty body, one larger than [`MAX_SCRIPT_BODY_BYTES`], or one that is not in
/// memory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptBody {
    /// The decoded body, when it is valid UTF-8.
    pub body_text: Option<String>,
    /// The decoded body in base64, when it is binary.
    pub body_base64: Option<String>,
}

impl ScriptBody {
    /// Decodes `raw` according to the `Content-Encoding` in `headers`. A body that cannot be
    /// decoded (unknown or corrupt encoding) is passed on as received, unlike one that decodes to
    /// more than [`MAX_SCRIPT_BODY_BYTES`].
    pub fn new(headers: &Headers, raw: &[u8]) -> Self {
        if raw.is_empty() || raw.len() > MAX_SCRIPT_BODY_BYTES {
            return Self::default();
        }
        let coding = headers.get_str("content-encoding");
        let decoded = match coding.map(|coding| decode(raw, coding, MAX_SCRIPT_BODY_BYTES)) {
            Some(Ok(decoded)) => decoded,
            Some(Err(DecodeError::DecodedBodyTooLarge { .. })) => return Self::default(),
            Some(Err(_)) | None => raw.to_vec(),
        };
        if decoded.is_empty() {
            return Self::default();
        }
        match String::from_utf8(decoded) {
            Ok(text) => Self {
                body_text: Some(text),
                body_base64: None,
            },
            Err(error) => Self {
                body_text: None,
                body_base64: Some(STANDARD.encode(error.into_bytes())),
            },
        }
    }
}

/// Validates a script mutation before any of its fields are applied.
pub(crate) fn replacement(
    text: Option<String>,
    base64: Option<String>,
) -> Result<Option<Vec<u8>>, &'static str> {
    let bytes = match (text, base64) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => return Err("provide only one of bodyText or bodyBase64"),
        (Some(text), None) => text.into_bytes(),
        (None, Some(encoded)) => {
            if encoded.len() > MAX_SCRIPT_BODY_BYTES.div_ceil(3) * 4 {
                return Err("body exceeds the script body limit");
            }
            STANDARD.decode(encoded).map_err(|_| "invalid bodyBase64")?
        }
    };
    if bytes.len() > MAX_SCRIPT_BODY_BYTES {
        return Err("body exceeds the script body limit");
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bodies_are_decoded_then_given_as_text_or_base64() {
        let mut gzip = Headers::new();
        gzip.append("Content-Encoding", "gzip");
        let packed = mitmora_proto::encoding::encode(br#"{"ok":true}"#, "gzip").unwrap();
        let body = ScriptBody::new(&gzip, &packed);
        assert_eq!(body.body_text.as_deref(), Some(r#"{"ok":true}"#));
        assert_eq!(body.body_base64, None);

        let binary = ScriptBody::new(&Headers::new(), &[0xff, 0x00, 0x01]);
        assert_eq!(binary.body_text, None);
        assert_eq!(binary.body_base64.as_deref(), Some("/wAB"));

        // A body that claims an encoding it does not have is passed on as received.
        assert_eq!(
            ScriptBody::new(&gzip, b"plain").body_text.as_deref(),
            Some("plain")
        );
        assert_eq!(ScriptBody::new(&Headers::new(), b""), ScriptBody::default());

        // One that is too large once decoded is left out, not passed on compressed.
        let large = vec![b'a'; MAX_SCRIPT_BODY_BYTES + 1];
        let packed = mitmora_proto::encoding::encode(&large, "gzip").unwrap();
        assert_eq!(ScriptBody::new(&gzip, &packed), ScriptBody::default());
    }
}
