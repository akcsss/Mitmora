//! `Cookie` and `Set-Cookie` header parsing.
//!
//! Behaviour ported from mitmproxy `net/http/cookies.py` (v12.2.3, MIT), with one deliberate
//! difference: mitmproxy splits a `Set-Cookie` value on commas and guesses where an `Expires`
//! date (which contains a comma) ends. RFC 6265 §3 has servers send one cookie per `Set-Cookie`
//! header, and browsers read it that way, so here every header is exactly one cookie and commas
//! are never separators.

/// A cookie set by a `Set-Cookie` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value, unquoted.
    pub value: String,
    /// Attributes in order (`Path`, `Domain`, `Secure`, ...), with `None` for flags.
    pub attributes: Vec<(String, Option<String>)>,
}

impl SetCookie {
    /// The value of attribute `name` (case-insensitive); `Some("")` for a flag.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(attribute, _)| attribute.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_deref().unwrap_or(""))
    }
}

/// The `name=value` pairs of a `Cookie` header value, in order. Pairs without a name and value
/// are skipped; quoted values are unquoted. `;` always separates pairs (RFC 6265 does not allow
/// it inside a cookie value, quoted or not).
pub fn parse_cookie_header(line: &str) -> Vec<(String, String)> {
    line.split(';')
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let (name, value) = (name.trim(), unquote(value.trim()));
            (!name.is_empty() || !value.is_empty()).then(|| (name.to_owned(), value))
        })
        .collect()
}

/// The cookie of one `Set-Cookie` header value, or `None` if it is empty.
pub fn parse_set_cookie_header(line: &str) -> Option<SetCookie> {
    let mut parts = line.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let attributes = parts
        .filter_map(|part| {
            let (key, value) = match part.split_once('=') {
                Some((key, value)) => (key.trim(), Some(unquote(value.trim()))),
                None => (part.trim(), None),
            };
            (!key.is_empty()).then(|| (key.to_owned(), value))
        })
        .collect();
    Some(SetCookie {
        name: name.to_owned(),
        value: unquote(value.trim()),
        attributes,
    })
}

/// Removes surrounding double quotes and backslash escapes (mitmproxy `_read_quoted_string`).
fn unquote(value: &str) -> String {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return value.to_owned();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            out.extend(chars.next());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_header_pairs_are_trimmed_and_unquoted() {
        assert_eq!(
            parse_cookie_header(r#"a=1; b="x y" ; ; flag; c=d=e"#),
            [
                ("a".to_owned(), "1".to_owned()),
                ("b".to_owned(), "x y".to_owned()),
                ("flag".to_owned(), String::new()),
                ("c".to_owned(), "d=e".to_owned()),
            ]
        );
    }

    #[test]
    fn set_cookie_is_one_cookie_even_with_a_comma_in_expires() {
        let cookie = parse_set_cookie_header(
            "sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly",
        )
        .unwrap();
        assert_eq!(
            (cookie.name.as_str(), cookie.value.as_str()),
            ("sid", "abc")
        );
        assert_eq!(
            cookie.attribute("expires"),
            Some("Wed, 21 Oct 2026 07:28:00 GMT")
        );
        assert_eq!(cookie.attribute("PATH"), Some("/"));
        assert_eq!(cookie.attribute("secure"), Some(""));
        assert_eq!(cookie.attribute("domain"), None);
    }

    #[test]
    fn set_cookie_without_a_name_is_ignored() {
        assert_eq!(parse_set_cookie_header("=x; Path=/"), None);
        assert_eq!(parse_set_cookie_header("novalue"), None);
    }
}
