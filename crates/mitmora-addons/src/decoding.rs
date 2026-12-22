//! Matching filters against decoded bodies.

use std::borrow::Cow;

use mitmora_filter::{ContentDecoder, Filter, FlowRef};

/// Largest body decoded for a filter or a rule; larger ones are searched as transferred.
pub(crate) const MATCH_DECODE_LIMIT: usize = 16 << 20;

/// Whether `filter` (none matches everything) selects the flow.
pub(crate) fn matches<'a>(filter: Option<&Filter>, flow: impl Into<FlowRef<'a>>) -> bool {
    filter.is_none_or(|filter| filter.matches_with(flow, &EncodingDecoder))
}

/// Decodes bodies with the engine's codecs, up to [`MATCH_DECODE_LIMIT`].
struct EncodingDecoder;

impl ContentDecoder for EncodingDecoder {
    fn decode<'a>(&self, content_encoding: &str, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        mitmora_proto::encoding::decode(body, content_encoding, MATCH_DECODE_LIMIT)
            .ok()
            .map(Cow::Owned)
    }
}
