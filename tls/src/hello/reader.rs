//! Big-endian reading and writing for ClientHello fields.

use crate::hello::ParseError;

const TOO_LONG: &str = "a field is longer than its length prefix allows";

/// A cursor that reads big-endian fields off the front of a byte slice.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], ParseError> {
        let (head, tail) = self
            .bytes
            .split_at_checked(count)
            .ok_or(ParseError::Truncated)?;
        self.bytes = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], ParseError> {
        let (head, tail) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or(ParseError::Truncated)?;
        self.bytes = tail;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, ParseError> {
        self.array().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, ParseError> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u24(&mut self) -> Result<usize, ParseError> {
        let [high, middle, low] = self.array()?;
        usize::try_from(u32::from_be_bytes([0, high, middle, low]))
            .map_err(|_| ParseError::Malformed("a length does not fit in memory"))
    }

    pub(crate) fn vec8(&mut self) -> Result<&'a [u8], ParseError> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    pub(crate) fn vec16(&mut self) -> Result<&'a [u8], ParseError> {
        let length = self.u16()?;
        self.take(usize::from(length))
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.bytes)
    }

    pub(crate) fn finish(self) -> Result<(), ParseError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(ParseError::Malformed("trailing bytes after the last field"))
        }
    }
}

/// Reads a whole field as big-endian 16-bit values.
pub(crate) fn u16_list(bytes: &[u8]) -> Result<Vec<u16>, ParseError> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if rest.is_empty() {
        Ok(pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect())
    } else {
        Err(ParseError::Malformed(
            "odd length in a list of 16-bit values",
        ))
    }
}

/// Appends `bytes` after their length as an `N`-byte big-endian prefix.
pub(crate) fn put_prefixed<const N: usize>(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), ParseError> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| ParseError::Malformed(TOO_LONG))?
        .to_be_bytes();
    let (high, low) = length
        .split_at_checked(length.len().saturating_sub(N))
        .ok_or(ParseError::Malformed(TOO_LONG))?;
    if high.iter().any(|byte| *byte != 0) {
        return Err(ParseError::Malformed(TOO_LONG));
    }
    out.extend_from_slice(low);
    out.extend_from_slice(bytes);
    Ok(())
}
