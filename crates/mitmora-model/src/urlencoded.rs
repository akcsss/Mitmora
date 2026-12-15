//! Percent-decoding and `application/x-www-form-urlencoded` pairs, as used by URL query strings
//! and form bodies.
//!
//! Behaviour ported from mitmproxy `net/http/url.py` (`decode`, which uses Python's
//! `urllib.parse.parse_qsl(keep_blank_values=True)`), v12.2.3, MIT. Invalid escapes are kept as
//! they are and invalid UTF-8 becomes U+FFFD, so decoding never fails.

/// Decodes `%XX` escapes. A `+` stays a `+` (paths and other URL parts).
pub fn percent_decode(text: &str) -> String {
    decode(text, false)
}

/// Decodes a form value: `%XX` escapes, and `+` as a space.
pub fn form_decode(text: &str) -> String {
    decode(text, true)
}

/// The `name=value` pairs of a query string or form body, in order, decoded. Pairs without `=`
/// get an empty value; empty pairs (`a=1&&b=2`) are skipped.
pub fn parse_pairs(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (form_decode(name), form_decode(value))
        })
        .collect()
}

/// The query string of a request target (`/path?query#fragment`), without `?` and fragment.
pub fn query_of(path: &str) -> Option<&str> {
    let without_fragment = path.split_once('#').map_or(path, |(before, _)| before);
    without_fragment.split_once('?').map(|(_, query)| query)
}

fn decode(text: &str, plus_is_space: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let escaped = (byte == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| Some((hex_value(hex[0])? << 4) | hex_value(hex[1])?));
        match (escaped, byte) {
            (Some(value), _) => {
                out.push(value);
                index += 3;
                continue;
            }
            (None, b'+') if plus_is_space => out.push(b' '),
            (None, other) => out.push(other),
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_keeps_invalid_escapes_and_plus() {
        assert_eq!(percent_decode("%E4%B8%AD%zz%"), "中%zz%");
        assert_eq!(percent_decode("%ff"), "\u{fffd}");
        assert_eq!(percent_decode("a+b%2B"), "a+b+");
    }

    #[test]
    fn form_decoding_turns_plus_into_space() {
        assert_eq!(form_decode("a+b%2B%20c"), "a b+ c");
    }

    #[test]
    fn pairs_are_decoded_in_order_and_keep_blank_values() {
        assert_eq!(
            parse_pairs("q=%E4%B8%AD+%E6%96%87&flag&&empty=&q=2"),
            [
                ("q".to_owned(), "中 文".to_owned()),
                ("flag".to_owned(), String::new()),
                ("empty".to_owned(), String::new()),
                ("q".to_owned(), "2".to_owned()),
            ]
        );
    }

    #[test]
    fn query_excludes_the_fragment() {
        assert_eq!(query_of("/a?x=1#top"), Some("x=1"));
        assert_eq!(query_of("/a?"), Some(""));
        assert_eq!(query_of("/a#x?y"), None);
        assert_eq!(query_of("/a"), None);
    }
}
