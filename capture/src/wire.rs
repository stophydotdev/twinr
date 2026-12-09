//! Big-endian reading and writing shared by the TLS, HTTP/2 and HPACK parsers.

use crate::Error;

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

    pub(crate) fn peek(&self) -> Result<u8, Error> {
        self.bytes.first().copied().ok_or(Error::Truncated)
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.bytes.split_at_checked(count).ok_or(Error::Truncated)?;
        self.bytes = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, tail) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or(Error::Truncated)?;
        self.bytes = tail;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.array().map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_be_bytes)
    }

    pub(crate) fn u24(&mut self) -> Result<usize, Error> {
        let [high, middle, low] = self.array()?;
        to_usize(u32::from_be_bytes([0, high, middle, low]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_be_bytes)
    }

    pub(crate) fn vec8(&mut self) -> Result<&'a [u8], Error> {
        let length = self.u8()?;
        self.take(usize::from(length))
    }

    pub(crate) fn vec16(&mut self) -> Result<&'a [u8], Error> {
        let length = self.u16()?;
        self.take(usize::from(length))
    }

    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.bytes)
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes after the last field"))
        }
    }
}

pub(crate) fn to_usize(value: u32) -> Result<usize, Error> {
    usize::try_from(value).map_err(|_| Error::Malformed("a length does not fit in memory"))
}

/// Reads a whole field as big-endian 16-bit values.
pub(crate) fn u16_list(bytes: &[u8]) -> Result<Vec<u16>, Error> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if rest.is_empty() {
        Ok(pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect())
    } else {
        Err(Error::Malformed("odd length in a list of 16-bit values"))
    }
}

/// Appends `bytes` after their length as an `N`-byte big-endian prefix.
pub(crate) fn put_prefixed<const N: usize>(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let length = u32::try_from(bytes.len())
        .map_err(|_| Error::Malformed(TOO_LONG))?
        .to_be_bytes();
    let (high, low) = length
        .split_at_checked(length.len().saturating_sub(N))
        .ok_or(Error::Malformed(TOO_LONG))?;
    if high.iter().any(|byte| *byte != 0) {
        return Err(Error::Malformed(TOO_LONG));
    }
    out.extend_from_slice(low);
    out.extend_from_slice(bytes);
    Ok(())
}
