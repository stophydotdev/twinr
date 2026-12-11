//! The server's unidirectional streams: its control stream and its QPACK streams.

use super::error::code;
use crate::varint;

/// Bytes of one control frame buffered before the server is cut off.
const MAX_CONTROL_FRAME: usize = 16 * 1024;
const CONTROL: u64 = 0x00;
const PUSH: u64 = 0x01;
const QPACK_ENCODER: u64 = 0x02;
const QPACK_DECODER: u64 = 0x03;
const SETTINGS: u64 = 0x04;
const GOAWAY: u64 = 0x07;

/// What a server stream turned out to be.
#[derive(Debug)]
pub(crate) enum PeerStream {
    /// Its type has not arrived.
    Untyped(Vec<u8>),
    Control(Vec<u8>),
    Encoder,
    Decoder,
    /// A reserved or unknown type, read and dropped.
    Ignored,
}

/// What the server's control stream said.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Control {
    Settings(Vec<(u64, u64)>),
    GoAway(u64),
}

/// Why a server stream breaks HTTP/3: the code to close with and the reason.
pub(crate) type Violation = (u64, &'static str);

impl PeerStream {
    /// Reads the stream type off the front of an untyped stream, returning the stream's kind
    /// and the bytes after the type.
    pub(crate) fn typed(
        buffer: &[u8],
        seen_control: bool,
    ) -> Result<Option<(Self, Vec<u8>)>, Violation> {
        let mut input = buffer;
        let Some(kind) = varint::take(&mut input) else {
            return Ok(None);
        };
        let stream = match kind {
            CONTROL if seen_control => {
                return Err((code::STREAM_CREATION_ERROR, "a second control stream"));
            }
            CONTROL => Self::Control(Vec::new()),
            PUSH => return Err((code::ID_ERROR, "push stream without MAX_PUSH_ID")),
            QPACK_ENCODER => Self::Encoder,
            QPACK_DECODER => Self::Decoder,
            _ => Self::Ignored,
        };
        Ok(Some((stream, input.to_vec())))
    }
}

/// Reads complete frames from the control stream buffer `buffer`; `settled` says whether
/// SETTINGS already arrived.
pub(crate) fn control_frames(
    buffer: &mut Vec<u8>,
    settled: bool,
) -> Result<Vec<Control>, Violation> {
    let mut input = buffer.as_slice();
    let mut out = Vec::new();
    let mut settled = settled;
    loop {
        let mut header = input;
        let (Some(kind), Some(len)) = (varint::take(&mut header), varint::take(&mut header)) else {
            break;
        };
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len > MAX_CONTROL_FRAME {
            return Err((code::EXCESSIVE_LOAD, "control frame too large"));
        }
        let Some(payload) = header.get(..len) else {
            break;
        };
        input = header.get(len..).unwrap_or_default();
        match (kind, settled) {
            (SETTINGS, false) => {
                out.push(Control::Settings(settings(payload)?));
                settled = true;
            }
            (_, false) => {
                return Err((
                    code::MISSING_SETTINGS,
                    "control stream without SETTINGS first",
                ));
            }
            (SETTINGS, true) => return Err((code::FRAME_UNEXPECTED, "a second SETTINGS")),
            (GOAWAY, true) => {
                let mut id = payload;
                let id = varint::take(&mut id).filter(|_| id.is_empty());
                out.push(Control::GoAway(
                    id.ok_or((code::FRAME_ERROR, "malformed GOAWAY"))?,
                ));
            }
            (0x00 | 0x01 | 0x05 | 0x02 | 0x06 | 0x08 | 0x09, true) => {
                return Err((
                    code::FRAME_UNEXPECTED,
                    "request frame on the control stream",
                ));
            }
            _ => {}
        }
    }
    let consumed = buffer.len() - input.len();
    buffer.drain(..consumed);
    if buffer.len() > MAX_CONTROL_FRAME + 16 {
        return Err((code::EXCESSIVE_LOAD, "control frame too large"));
    }
    Ok(out)
}

fn settings(mut payload: &[u8]) -> Result<Vec<(u64, u64)>, Violation> {
    let mut pairs = Vec::new();
    while !payload.is_empty() {
        let pair = varint::take(&mut payload).zip(varint::take(&mut payload));
        let (id, value) = pair.ok_or((code::FRAME_ERROR, "malformed SETTINGS"))?;
        if (0x02..=0x05).contains(&id) {
            return Err((code::SETTINGS_ERROR, "HTTP/2 setting in SETTINGS"));
        }
        if pairs.iter().any(|(seen, _)| *seen == id) {
            return Err((code::SETTINGS_ERROR, "setting repeated"));
        }
        pairs.push((id, value));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::{Control, PeerStream, control_frames};
    use crate::client::error::code;

    #[test]
    fn the_control_stream_must_open_with_one_settings() {
        let (stream, rest) = PeerStream::typed(&[0x00, 0x04, 0x02, 0x01], false)
            .unwrap()
            .unwrap();
        assert!(matches!(stream, PeerStream::Control(_)));
        let mut buffer = rest;
        assert_eq!(control_frames(&mut buffer, false), Ok(vec![]));
        buffer.extend([0x00, 0x07, 0x01, 0x04]);
        let frames = control_frames(&mut buffer, false).unwrap();
        assert_eq!(
            frames,
            [Control::Settings(vec![(1, 0)]), Control::GoAway(4)]
        );
        let mut late = vec![0x07, 0x01, 0x00];
        assert_eq!(
            control_frames(&mut late, false).unwrap_err().0,
            code::MISSING_SETTINGS
        );
        let mut twice = vec![0x04, 0x00, 0x04, 0x00];
        assert_eq!(
            control_frames(&mut twice, false).unwrap_err().0,
            code::FRAME_UNEXPECTED
        );
        assert!(PeerStream::typed(&[0x00], true).is_err());
        let mut huge = vec![0x04, 0x80, 0x01, 0x00, 0x00];
        assert_eq!(
            control_frames(&mut huge, false).unwrap_err().0,
            code::EXCESSIVE_LOAD
        );
    }
}
