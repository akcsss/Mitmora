//! The `[/flow-filter]/subject/replacement` option syntax and the string escapes it uses.
//!
//! Behaviour ported from mitmproxy `utils/spec.py`, `utils/strutils.py`
//! (`escaped_str_to_bytes`) and Python's `re` replacement templates (v12.2.3, MIT).

use std::path::PathBuf;

use bytes::Bytes;
use mitmora_filter::Filter;

/// A rule option split into its parts; the separator is the option's first character.
#[derive(Debug)]
pub(crate) struct Spec<'a> {
    /// `None` matches every flow.
    pub(crate) filter: Option<Filter>,
    pub(crate) subject: &'a str,
    pub(crate) replacement: &'a str,
}

/// Splits `[/flow-filter]/subject/replacement`; the replacement may contain the separator.
pub(crate) fn parse_spec(option: &str) -> Result<Spec<'_>, String> {
    let (filter, subject, replacement) = match split(option, 3)?[..] {
        [subject, replacement] => (None, subject, replacement),
        [filter, subject, replacement] => (Some(parse_filter(filter)?), subject, replacement),
        _ => return Err("Invalid number of parameters (2 or 3 are expected)".to_owned()),
    };
    Ok(Spec {
        filter,
        subject,
        replacement,
    })
}

/// Splits an option at its separator (its first character) into at most `limit` parts, like
/// Python's `str.split(sep, limit - 1)`.
pub(crate) fn split(option: &str, limit: usize) -> Result<Vec<&str>, String> {
    let mut chars = option.chars();
    let separator = chars.next().ok_or("Empty option")?;
    Ok(chars.as_str().splitn(limit, separator).collect())
}

pub(crate) fn parse_filter(text: &str) -> Result<Filter, String> {
    Filter::parse(text).map_err(|error| format!("Invalid filter {text:?}: {error}"))
}

/// The value a rule inserts: literal bytes, or the contents of a file read on each use (so
/// the file can be edited while the proxy runs). Options write a file as `@path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replacement {
    /// These bytes.
    Literal(Bytes),
    /// The contents of this file, which must exist when the rule is created.
    File(PathBuf),
}

impl Replacement {
    /// Parses `@path` or an escaped string.
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        match text.strip_prefix('@') {
            Some(path) => Ok(Self::File(PathBuf::from(path))),
            None => Ok(Self::Literal(unescape(text).into())),
        }
    }

    /// Fails if the file does not exist.
    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            Self::File(path) if !path.is_file() => {
                Err(format!("Invalid file path: {}", path.display()))
            }
            _ => Ok(()),
        }
    }

    /// The bytes to insert; `None` (logged) if the file cannot be read any more.
    pub(crate) async fn read(&self) -> Option<Bytes> {
        match self {
            Self::Literal(bytes) => Some(bytes.clone()),
            Self::File(path) => match tokio::fs::read(path).await {
                Ok(bytes) => Some(bytes.into()),
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "cannot read replacement file");
                    None
                }
            },
        }
    }
}

/// Resolves backslash escapes like Python's `codecs.escape_decode` (mitmproxy
/// `escaped_str_to_bytes`): `\\ \' \" \a \b \f \n \r \t \v`, octal `\ooo`, hex `\xhh` and a
/// line continuation. Unknown escapes, and `\x` without two hex digits, are kept as written
/// (Python rejects the latter).
pub(crate) fn unescape(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        index += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let Some(&escape) = bytes.get(index) else {
            out.push(b'\\');
            break;
        };
        index += 1;
        let simple = match escape {
            b'\\' | b'\'' | b'"' => Some(escape),
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            b'v' => Some(0x0b),
            _ => None,
        };
        if let Some(simple) = simple {
            out.push(simple);
        } else if escape == b'\n' {
            // A line continuation produces nothing.
        } else if escape.is_ascii_digit() && escape < b'8' {
            let digits = octal_digits(&bytes[index..]);
            let value = bytes[index - 1..index + digits]
                .iter()
                .fold(0u16, |value, digit| value * 8 + u16::from(digit - b'0'));
            // Like Python, values above 0o377 wrap to a byte.
            out.push((value & 0xff) as u8);
            index += digits;
        } else if let Some(value) = escape
            .eq(&b'x')
            .then(|| hex_byte(bytes.get(index..index + 2)?))
            .flatten()
        {
            out.push(value);
            index += 2;
        } else {
            out.extend_from_slice(&[b'\\', escape]);
        }
    }
    out
}

/// How many of the (at most two) bytes after an octal escape's first digit are octal digits.
fn octal_digits(rest: &[u8]) -> usize {
    rest.iter()
        .take(2)
        .take_while(|digit| (b'0'..b'8').contains(digit))
        .count()
}

fn hex_byte(digits: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(digits).ok()?;
    u8::from_str_radix(text, 16).ok()
}

/// Turns bytes into a pattern for a `regex::bytes` regex with Unicode disabled, which matches
/// like a Python bytes pattern: valid UTF-8 is used as written, other bytes become `\xHH`.
pub(crate) fn bytes_pattern(bytes: &[u8]) -> String {
    let mut pattern = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        pattern.push_str(chunk.valid());
        for byte in chunk.invalid() {
            pattern.push_str(&format!("\\x{byte:02X}"));
        }
    }
    pattern
}

/// Converts a Python `re.sub` replacement template (`\1`, `\g<1>`, `\g<name>`, `\n` …) into
/// the `regex` crate's syntax (`${1}`, `${name}`, `$$` for a literal `$`), checking group
/// references against `regex` as Python does when it substitutes.
pub(crate) fn python_template(template: &str, regex: &regex::Regex) -> Result<String, String> {
    let groups = regex.captures_len();
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '$' => out.push_str("$$"),
            '\\' => match chars.next() {
                None => return Err("bad escape (end of pattern)".to_owned()),
                Some('g') => {
                    let reference = group_reference(&mut chars)?;
                    let known = match reference.parse::<usize>() {
                        Ok(number) => number < groups,
                        Err(_) => regex
                            .capture_names()
                            .flatten()
                            .any(|name| name == reference),
                    };
                    if !known {
                        return Err(format!("invalid group reference {reference}"));
                    }
                    out.push_str(&format!("${{{reference}}}"));
                }
                Some(digit @ '0'..='9') => {
                    template_number(digit, &mut chars, groups, &mut out)?;
                }
                Some(escape) => out.push_str(&template_escape(escape)?),
            },
            other => out.push(other),
        }
    }
    Ok(out)
}

fn group_reference(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<String, String> {
    if chars.next() != Some('<') {
        return Err("missing <".to_owned());
    }
    let mut reference = String::new();
    for c in chars.by_ref() {
        if c == '>' {
            return match reference.is_empty() {
                true => Err("missing group name".to_owned()),
                false => Ok(reference),
            };
        }
        reference.push(c);
    }
    Err("missing >, unterminated name".to_owned())
}

/// `\0`, `\0oo` and `\ooo` are octal characters; `\N` and `\NN` refer to groups.
fn template_number(
    first: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    groups: usize,
    out: &mut String,
) -> Result<(), String> {
    let is_octal_digit = |c: &char| ('0'..='7').contains(c);
    let mut digits = String::from(first);
    if first == '0' {
        for _ in 0..2 {
            match chars.next_if(is_octal_digit) {
                Some(digit) => digits.push(digit),
                None => break,
            }
        }
    } else if let Some(second) = chars.next_if(char::is_ascii_digit) {
        digits.push(second);
        if is_octal_digit(&first)
            && is_octal_digit(&second)
            && let Some(third) = chars.next_if(is_octal_digit)
        {
            digits.push(third);
        }
    }
    let is_octal = first == '0' || digits.len() == 3;
    if is_octal {
        let value = u32::from_str_radix(&digits, 8).map_err(|error| error.to_string())?;
        let c = char::from_u32(value).ok_or("invalid octal escape")?;
        push_literal(out, c);
        return Ok(());
    }
    let number: usize = digits.parse().map_err(|_| "invalid group reference")?;
    if number >= groups {
        return Err(format!("invalid group reference {number}"));
    }
    out.push_str(&format!("${{{number}}}"));
    Ok(())
}

fn template_escape(escape: char) -> Result<String, String> {
    let c = match escape {
        'a' => '\x07',
        'b' => '\x08',
        'f' => '\x0c',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\x0b',
        '\\' => '\\',
        letter if letter.is_ascii_alphabetic() => return Err(format!("bad escape \\{letter}")),
        // Python keeps other unknown escapes as written.
        other => return Ok(format!("\\{other}")),
    };
    let mut out = String::new();
    push_literal(&mut out, c);
    Ok(out)
}

fn push_literal(out: &mut String, c: char) {
    if c == '$' {
        out.push_str("$$");
    } else {
        out.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_have_two_or_three_parts() {
        let spec = parse_spec("/~q/foo/bar/baz").unwrap();
        assert!(spec.filter.is_some());
        assert_eq!((spec.subject, spec.replacement), ("foo", "bar/baz"));
        let spec = parse_spec(":foo:bar").unwrap();
        assert!(spec.filter.is_none());
        assert_eq!((spec.subject, spec.replacement), ("foo", "bar"));
        assert!(parse_spec("/foo").is_err());
        assert!(parse_spec("").is_err());
        assert!(parse_spec("/~unknown/a/b").is_err());
        let spec = parse_spec("中a中b").unwrap();
        assert_eq!((spec.subject, spec.replacement), ("a", "b"));
    }

    #[test]
    fn unescape_follows_python_escape_decode() {
        assert_eq!(unescape(r"a\nb\t\\"), b"a\nb\t\\");
        assert_eq!(unescape(r"\x41\101\0\1234"), b"AA\0S4");
        assert_eq!(unescape(r"\d\.\w"), br"\d\.\w", "unknown escapes stay");
        assert_eq!(unescape(r"\xZ1"), br"\xZ1");
        assert_eq!(unescape("tail\\"), b"tail\\");
        assert_eq!(unescape("a\\\nb"), b"ab");
        assert_eq!(unescape("中"), "中".as_bytes());
    }

    #[test]
    fn bytes_patterns_escape_invalid_utf8() {
        assert_eq!(bytes_pattern(b"a.b"), "a.b");
        assert_eq!(bytes_pattern(b"\xffx"), r"\xFFx");
        assert_eq!(bytes_pattern("中".as_bytes()), "中");
    }

    #[test]
    fn python_templates_become_regex_templates() {
        let regex = regex::Regex::new(r"(a)(?P<name>b)").unwrap();
        let convert = |template| python_template(template, &regex);
        assert_eq!(convert(r"\1-\g<2>-\g<name>").unwrap(), "${1}-${2}-${name}");
        assert_eq!(convert(r"$5 \n \\").unwrap(), "$$5 \n \\");
        assert_eq!(convert(r"\0\101\&").unwrap(), "\0A\\&");
        assert_eq!(convert(r"\10").unwrap_err(), "invalid group reference 10");
        assert!(convert(r"\g<other>").is_err());
        assert!(convert(r"\q").is_err());
        assert!(convert("\\").is_err());
        assert!(convert(r"\g<1").is_err());
    }
}
