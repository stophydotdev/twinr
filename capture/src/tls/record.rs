//! Reads the TLS records that carry a ClientHello, keeping their exact bytes.

use std::io::Read;

use crate::Error;

const HANDSHAKE: u8 = 22;
const MAX_BYTES: usize = 1 << 16;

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
/// The server calls this on the socket before rustls sees any byte; golden tests call it on saved bytes.
///
/// # Errors
///
/// [`Error::Io`] if reading fails, [`Error::Malformed`] if a record is not a handshake record or the message passes 64 KiB.
pub fn read_client_hello(source: &mut impl Read) -> Result<HelloRecords, Error> {
    let mut records = HelloRecords {
        bytes: Vec::new(),
        record_version: 0,
        message: Vec::new(),
    };
    while !holds_whole_message(&records.message) {
        let mut header = [0; 5];
        source.read_exact(&mut header)?;
        let [content_type, major, minor, high, low] = header;
        if content_type != HANDSHAKE {
            return Err(Error::Malformed(
                "the client's first record is not a handshake record",
            ));
        }
        let mut fragment = vec![0; usize::from(u16::from_be_bytes([high, low]))];
        source.read_exact(&mut fragment)?;
        if records.bytes.is_empty() {
            records.record_version = u16::from_be_bytes([major, minor]);
        }
        records.bytes.extend_from_slice(&header);
        records.bytes.extend_from_slice(&fragment);
        records.message.extend_from_slice(&fragment);
        if records.bytes.len() > MAX_BYTES {
            return Err(Error::Malformed("the ClientHello passes 64 KiB"));
        }
    }
    Ok(records)
}

fn holds_whole_message(message: &[u8]) -> bool {
    let Some(&[_, high, middle, low]) = message.first_chunk::<4>() else {
        return false;
    };
    let body = u32::from_be_bytes([0, high, middle, low]);
    usize::try_from(body).is_ok_and(|body| message.len() >= body.saturating_add(4))
}
