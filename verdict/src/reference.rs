//! The reference number on an Akamai denial page.

use std::ops::RangeInclusive;

use crate::ascii::find_ci;

type Field = (&'static [u8], fn(&u8) -> bool, RangeInclusive<usize>);

const FIELDS: [Field; 4] = [
    (b"", u8::is_ascii_digit, 1..=3),
    (b".", u8::is_ascii_hexdigit, 6..=8),
    (b".", u8::is_ascii_digit, 8..=10),
    (b".", u8::is_ascii_hexdigit, 5..=8),
];

/// Whether `body` shows `Reference #18.2d351ab8.1557333295.a4e16ab`: four dot-separated fields of
/// a version, a hex id, a timestamp and a hex id. A bare `Reference #4821` is not Akamai's.
pub(crate) fn has_reference_number(body: &[u8]) -> bool {
    let mut from = 0;
    while let Some(offset) = body
        .get(from..)
        .and_then(|tail| find_ci(tail, b"reference"))
    {
        let after = from + offset + b"reference".len();
        if body.get(after..).is_some_and(is_number) {
            return true;
        }
        from += offset + 1;
    }
    false
}

fn is_number(text: &[u8]) -> bool {
    let Some(rest) = text.trim_ascii_start().strip_prefix(b"#") else {
        return false;
    };
    FIELDS.iter().try_fold(rest, take_field).is_some()
}

fn take_field<'a>(rest: &'a [u8], (separator, accepts, lengths): &Field) -> Option<&'a [u8]> {
    let rest = rest.strip_prefix(*separator)?;
    let run = rest.iter().take_while(|byte| accepts(byte)).count();
    lengths.contains(&run).then(|| rest.get(run..)).flatten()
}

#[cfg(test)]
mod tests {
    use super::has_reference_number;

    #[test]
    fn only_a_four_field_akamai_number_counts() {
        assert!(has_reference_number(
            b"<P>Reference #18.2d351ab8.1557333295.a4e16ab</P>"
        ));
        assert!(has_reference_number(
            b"REFERENCE #0.a1b2c3d.1700000000.1a2b3c4"
        ));
        assert!(!has_reference_number(b"Reference #4821"));
        assert!(!has_reference_number(b"Reference #18.2d351ab8.1557333295"));
        assert!(!has_reference_number(
            b"Reference #18.2d351ab8.15573.a4e16ab"
        ));
        assert!(!has_reference_number(
            b"see reference 18.2d351ab8.1557333295.a4e16ab"
        ));
        assert!(has_reference_number(
            b"reference reference #18.2d351ab8.1557333295.a4e16ab"
        ));
    }
}
