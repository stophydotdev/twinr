//! Reads the TLS records that carry a ClientHello, keeping their exact bytes.

use std::io::Read;

use crate::hello::ParseError;

const HANDSHAKE: u8 = 22;

/// The largest ClientHello handshake message read, header included: 64 KiB of message bytes,
/// however many records carry them.
pub const MAX_MESSAGE_BYTES: usize = 1 << 16;

/// The TLS records that carried a ClientHello, and the handshake message reassembled from them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloRecords {
    /// The records exactly as read: each 5-byte header and its fragment.
    pub bytes: Vec<u8>,
    /// The record-layer version of the first record: `0x0301` from browsers.
    pub record_version: u16,
    /// The handshake message the fragments carry.
    pub message: Vec<u8>,
}

/// Reads handshake records from `source` until they hold one whole handshake message.
///
/// # Errors
///
/// [`ParseError::Io`] if reading fails, [`ParseError::Malformed`] if a record is not a non-empty
/// handshake record or the message passes [`MAX_MESSAGE_BYTES`].
pub fn read_client_hello(source: &mut impl Read) -> Result<HelloRecords, ParseError> {
    let mut records = HelloRecords {
        bytes: Vec::new(),
        record_version: 0,
        message: Vec::new(),
    };
    while !holds_whole_message(&records.message)? {
        let mut header = [0; 5];
        source.read_exact(&mut header)?;
        let [content_type, major, minor, high, low] = header;
        if content_type != HANDSHAKE {
            return Err(ParseError::Malformed(
                "the client's first record is not a handshake record",
            ));
        }
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length == 0 {
            return Err(ParseError::Malformed("an empty handshake record"));
        }
        if records.message.len().saturating_add(length) > MAX_MESSAGE_BYTES {
            return Err(ParseError::Malformed("the ClientHello passes 64 KiB"));
        }
        let mut fragment = vec![0; length];
        source.read_exact(&mut fragment)?;
        if records.bytes.is_empty() {
            records.record_version = u16::from_be_bytes([major, minor]);
        }
        records.bytes.extend_from_slice(&header);
        records.bytes.extend_from_slice(&fragment);
        records.message.extend_from_slice(&fragment);
    }
    Ok(records)
}

fn holds_whole_message(message: &[u8]) -> Result<bool, ParseError> {
    let Some(&[_, high, middle, low]) = message.first_chunk::<4>() else {
        return Ok(false);
    };
    let length = usize::try_from(u32::from_be_bytes([0, high, middle, low]))
        .ok()
        .and_then(|body| body.checked_add(4))
        .filter(|length| *length <= MAX_MESSAGE_BYTES)
        .ok_or(ParseError::Malformed("the ClientHello passes 64 KiB"))?;
    Ok(message.len() >= length)
}

#[cfg(test)]
mod tests {
    use super::{MAX_MESSAGE_BYTES, read_client_hello};
    use crate::hello::ParseError;

    /// A handshake message of `length` bytes, header included, in records of at most 16 KiB.
    fn records(length: usize) -> Vec<u8> {
        let body = u32::try_from(length - 4).unwrap().to_be_bytes();
        let mut message = vec![1, body[1], body[2], body[3]];
        message.resize(length, 0);
        message
            .chunks(1 << 14)
            .flat_map(|fragment| {
                let size = u16::try_from(fragment.len()).unwrap().to_be_bytes();
                [22, 3, 1, size[0], size[1]]
                    .into_iter()
                    .chain(fragment.iter().copied())
            })
            .collect()
    }

    #[test]
    fn a_64_kib_message_split_across_records_is_measured_by_message_bytes() {
        let wire = records(MAX_MESSAGE_BYTES);
        assert!(wire.len() > MAX_MESSAGE_BYTES);
        let read = read_client_hello(&mut wire.as_slice()).unwrap();
        assert_eq!(read.message.len(), MAX_MESSAGE_BYTES);
        assert_eq!(read.bytes, wire);

        let over = records(MAX_MESSAGE_BYTES + 1);
        let refused = read_client_hello(&mut over.as_slice());
        assert!(matches!(refused, Err(ParseError::Malformed(_))));
    }

    #[test]
    fn empty_or_non_handshake_records_are_refused() {
        for wire in [[22, 3, 1, 0, 0], [23, 3, 3, 0, 1]] {
            let refused = read_client_hello(&mut wire.as_slice());
            assert!(matches!(refused, Err(ParseError::Malformed(_))));
        }
    }
}
