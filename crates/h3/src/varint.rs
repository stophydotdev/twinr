//! QUIC's variable-length integers (RFC 9000 section 16), always in their shortest form.

/// The largest value a variable-length integer holds: 2^62 - 1.
pub const MAX: u64 = (1 << 62) - 1;

/// The bytes `value` takes in its shortest form, or `None` above [`MAX`].
#[must_use]
pub const fn len(value: u64) -> Option<usize> {
    match value {
        0..0x40 => Some(1),
        0x40..0x4000 => Some(2),
        0x4000..0x4000_0000 => Some(4),
        0x4000_0000..=MAX => Some(8),
        _ => None,
    }
}

/// Appends `value` in its shortest form.
///
/// # Errors
///
/// [`TooLarge`] above [`MAX`], with nothing appended.
pub fn put(value: u64, out: &mut Vec<u8>) -> Result<(), TooLarge> {
    let len = len(value).ok_or(TooLarge(value))?;
    let prefix: u8 = match len {
        1 => 0x00,
        2 => 0x40,
        4 => 0x80,
        _ => 0xc0,
    };
    let bytes = value.to_be_bytes();
    let tail = bytes.get(8 - len..).unwrap_or_default();
    out.extend(tail.iter().enumerate().map(
        |(index, byte)| {
            if index == 0 { byte | prefix } else { *byte }
        },
    ));
    Ok(())
}

/// Reads one integer from the front of `input` and advances past it, or returns `None` if
/// `input` ends inside it.
pub fn take(input: &mut &[u8]) -> Option<u64> {
    let first = *input.first()?;
    let len = 1_usize << (first >> 6);
    let (bytes, rest) = input.split_at_checked(len)?;
    let value = (bytes.iter().skip(1)).fold(u64::from(first & 0x3f), |value, byte| {
        value << 8 | u64::from(*byte)
    });
    *input = rest;
    Some(value)
}

/// A value above [`MAX`], which no variable-length integer holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge(pub u64);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} does not fit a QUIC variable-length integer", self.0)
    }
}

impl std::error::Error for TooLarge {}

#[cfg(test)]
mod tests {
    use super::{MAX, TooLarge, put, take};

    #[test]
    fn rfc_9000_examples_round_trip_in_their_shortest_form() {
        for (value, wire) in [
            (151_288_809_941_952_652, "c2197c5eff14e88c"),
            (494_878_333, "9d7f3e7d"),
            (15_293, "7bbd"),
            (37, "25"),
        ] {
            let mut out = Vec::new();
            put(value, &mut out).unwrap();
            assert_eq!(crate::testing::hex(&out), wire);
            let mut input = out.as_slice();
            assert_eq!(take(&mut input), Some(value));
            assert_eq!(input, b"");
        }
    }

    #[test]
    fn refuses_values_above_the_maximum_and_truncated_input() {
        assert_eq!(put(MAX + 1, &mut Vec::new()), Err(TooLarge(MAX + 1)));
        let mut truncated: &[u8] = &[0x9d, 0x7f];
        assert_eq!(take(&mut truncated), None);
        assert_eq!(truncated, [0x9d, 0x7f]);
    }
}
