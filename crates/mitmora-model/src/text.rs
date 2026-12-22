//! Text in message bodies.

/// The first `max` bytes of `data`, or up to three fewer so that a UTF-8 character is not cut in
/// half. Data that is not UTF-8 is cut at `max` as well, give or take those bytes.
pub fn utf8_prefix(data: &[u8], max: usize) -> &[u8] {
    if data.len() <= max {
        return data;
    }
    // A cut is clean where the next byte starts a character.
    let clean = |&end: &usize| data[end] & 0b1100_0000 != 0b1000_0000;
    let end = (max.saturating_sub(3)..=max).rev().find(clean);
    &data[..end.unwrap_or(max)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn characters_are_never_cut_in_half() {
        let text = "a中文é😀".as_bytes();
        for max in 0..=text.len() + 1 {
            let prefix = utf8_prefix(text, max);
            assert!(std::str::from_utf8(prefix).is_ok(), "{max}");
            assert!(prefix.len() <= max && prefix.len() + 3 >= max.min(text.len()));
        }
        assert_eq!(utf8_prefix(text, 4), "a中".as_bytes());
        assert_eq!(utf8_prefix(text, 5), "a中".as_bytes());
    }

    #[test]
    fn binary_data_is_cut_where_asked() {
        assert_eq!(utf8_prefix(&[0x80; 10], 6), [0x80; 6]);
        assert_eq!(utf8_prefix(&[0; 10], 6), [0; 6]);
        assert_eq!(utf8_prefix(&[0x80; 3], 6), [0x80; 3]);
    }
}
