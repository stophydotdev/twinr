use crate::hello::ParseError;

const TOO_LONG: ParseError =
    ParseError::Malformed("a field is longer than its length prefix allows");

/// A cursor that reads big-endian fields off the front of a byte slice.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], ParseError> {
        let (head, tail) = self
            .0
            .split_at_checked(count)
            .ok_or(ParseError::Truncated)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], ParseError> {
        let (head, tail) = self.0.split_first_chunk().ok_or(ParseError::Truncated)?;
        self.0 = tail;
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
        std::mem::take(&mut self.0)
    }

    /// Reads items with `item` until the bytes run out.
    pub(crate) fn items<T>(
        mut self,
        mut item: impl FnMut(&mut Self) -> Result<T, ParseError>,
    ) -> Result<Vec<T>, ParseError> {
        let mut items = Vec::new();
        while !self.is_empty() {
            items.push(item(&mut self)?);
        }
        Ok(items)
    }

    pub(crate) fn finish(self) -> Result<(), ParseError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ParseError::Malformed("trailing bytes after the last field"))
        }
    }
}

/// Appends `bytes` after their length as an `N`-byte big-endian prefix.
pub(crate) fn put_prefixed<const N: usize>(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), ParseError> {
    let length = bytes.len().to_be_bytes();
    let (high, low) = length
        .split_at_checked(length.len().saturating_sub(N))
        .ok_or(TOO_LONG)?;
    if high.iter().any(|byte| *byte != 0) {
        return Err(TOO_LONG);
    }
    out.extend_from_slice(low);
    out.extend_from_slice(bytes);
    Ok(())
}
