//! Every QUIC version 1 frame a client receives (RFC 9000 section 19), read from a decrypted
//! payload. Anything malformed is a `FRAME_ENCODING_ERROR`.

use crate::quic::packet::MAX_CID_LEN;
use crate::varint;

/// ACK ranges kept from one frame; a frame may list more, which are read and dropped.
const MAX_ACK_RANGES: usize = 64;

/// One frame, borrowing the payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Frame<'a> {
    Padding,
    Ping,
    /// Acknowledged packet numbers as inclusive ranges, highest first, and the ACK delay.
    Ack {
        ranges: Vec<(u64, u64)>,
        delay: u64,
    },
    ResetStream {
        id: u64,
        code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        code: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken,
    Stream {
        id: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        bidi: bool,
        max: u64,
    },
    Blocked,
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        id: &'a [u8],
    },
    RetireConnectionId,
    PathChallenge([u8; 8]),
    PathResponse,
    ConnectionClose {
        code: u64,
        application: bool,
        reason: &'a [u8],
    },
    HandshakeDone,
    Datagram,
}

impl Frame<'_> {
    /// Whether the frame makes its packet ack-eliciting (RFC 9000 section 13.2).
    pub(crate) const fn elicits_ack(&self) -> bool {
        !matches!(
            self,
            Self::Padding | Self::Ack { .. } | Self::ConnectionClose { .. }
        )
    }
}

/// Reads every frame in `payload`, or `None` at the first malformed one.
pub(crate) fn read_all(payload: &[u8]) -> Option<Vec<Frame<'_>>> {
    let mut input = payload;
    let mut frames = Vec::new();
    while !input.is_empty() {
        frames.push(read(&mut input)?);
    }
    Some(frames)
}

fn take(input: &mut &[u8]) -> Option<u64> {
    varint::take(input)
}

fn bytes<'a>(input: &mut &'a [u8], len: u64) -> Option<&'a [u8]> {
    let (taken, rest) = input.split_at_checked(usize::try_from(len).ok()?)?;
    *input = rest;
    Some(taken)
}

fn read<'a>(input: &mut &'a [u8]) -> Option<Frame<'a>> {
    let before = input.len();
    let kind = take(input)?;
    if varint::len(kind) != Some(before - input.len()) {
        return None;
    }
    Some(match kind {
        0x00 => {
            let zeros = input.iter().take_while(|&&byte| byte == 0).count();
            *input = input.get(zeros..)?;
            Frame::Padding
        }
        0x01 => Frame::Ping,
        0x02 | 0x03 => read_ack(input, kind == 0x03)?,
        0x04 => Frame::ResetStream {
            id: take(input)?,
            code: take(input)?,
            final_size: take(input)?,
        },
        0x05 => Frame::StopSending {
            id: take(input)?,
            code: take(input)?,
        },
        0x06 => {
            let offset = take(input)?;
            let len = take(input)?;
            offset.checked_add(len).filter(|end| *end <= varint::MAX)?;
            Frame::Crypto {
                offset,
                data: bytes(input, len)?,
            }
        }
        0x07 => {
            let len = take(input)?;
            bytes(input, len).filter(|token| !token.is_empty())?;
            Frame::NewToken
        }
        0x08..=0x0f => read_stream(input, kind)?,
        _ => read_control(input, kind)?,
    })
}

/// The frames past STREAM: flow control, connection IDs, paths and closing.
fn read_control<'a>(input: &mut &'a [u8], kind: u64) -> Option<Frame<'a>> {
    Some(match kind {
        0x10 => Frame::MaxData(take(input)?),
        0x11 => Frame::MaxStreamData {
            id: take(input)?,
            max: take(input)?,
        },
        0x12 | 0x13 => Frame::MaxStreams {
            bidi: kind == 0x12,
            max: take(input).filter(|max| *max <= 1 << 60)?,
        },
        0x14 | 0x16 | 0x17 => {
            take(input)?;
            Frame::Blocked
        }
        0x15 => {
            take(input)?;
            take(input)?;
            Frame::Blocked
        }
        0x18 => read_new_connection_id(input)?,
        0x19 => {
            take(input)?;
            Frame::RetireConnectionId
        }
        0x1a => Frame::PathChallenge(*bytes(input, 8)?.first_chunk()?),
        0x1b => {
            bytes(input, 8)?;
            Frame::PathResponse
        }
        0x1c | 0x1d => {
            let code = take(input)?;
            if kind == 0x1c {
                take(input)?;
            }
            let len = take(input)?;
            Frame::ConnectionClose {
                code,
                application: kind == 0x1d,
                reason: bytes(input, len)?,
            }
        }
        0x1e => Frame::HandshakeDone,
        0x30 => {
            *input = &[];
            Frame::Datagram
        }
        0x31 => {
            let len = take(input)?;
            bytes(input, len)?;
            Frame::Datagram
        }
        _ => return None,
    })
}

fn read_ack<'a>(input: &mut &[u8], with_ecn: bool) -> Option<Frame<'a>> {
    let largest = take(input)?;
    let delay = take(input)?;
    let count = take(input)?;
    let mut high = largest;
    let mut low = high.checked_sub(take(input)?)?;
    let mut ranges = vec![(low, high)];
    for _ in 0..count {
        let gap = take(input)?;
        let len = take(input)?;
        high = low.checked_sub(gap)?.checked_sub(2)?;
        low = high.checked_sub(len)?;
        if ranges.len() < MAX_ACK_RANGES {
            ranges.push((low, high));
        }
    }
    if with_ecn {
        for _ in 0..3 {
            take(input)?;
        }
    }
    Some(Frame::Ack { ranges, delay })
}

fn read_stream<'a>(input: &mut &'a [u8], kind: u64) -> Option<Frame<'a>> {
    let id = take(input)?;
    let offset = if kind & 0x04 != 0 { take(input)? } else { 0 };
    let len = if kind & 0x02 != 0 {
        take(input)?
    } else {
        u64::try_from(input.len()).ok()?
    };
    offset.checked_add(len).filter(|end| *end <= varint::MAX)?;
    Some(Frame::Stream {
        id,
        offset,
        data: bytes(input, len)?,
        fin: kind & 0x01 != 0,
    })
}

fn read_new_connection_id<'a>(input: &mut &'a [u8]) -> Option<Frame<'a>> {
    let sequence = take(input)?;
    let retire_prior_to = take(input).filter(|retire| *retire <= sequence)?;
    let (&len, rest) = input.split_first()?;
    *input = rest;
    let id = bytes(input, u64::from(len)).filter(|_| (1..=MAX_CID_LEN).contains(&len))?;
    bytes(input, 16)?;
    Some(Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        id,
    })
}

#[cfg(test)]
mod tests {
    use super::{Frame, read_all};

    #[test]
    fn frames_read_and_malformed_ones_are_refused() {
        let payload = [
            0x02, 0x0a, 0x00, 0x01, 0x02, 0x01, 0x01, 0x0f, 0x04, 0x00, 0x02, b'h', b'i', 0x1e,
        ];
        let frames = read_all(&payload).unwrap();
        assert_eq!(
            frames[0],
            Frame::Ack {
                ranges: vec![(8, 10), (4, 5)],
                delay: 0
            }
        );
        let stream = Frame::Stream {
            id: 4,
            offset: 0,
            data: b"hi",
            fin: true,
        };
        assert_eq!(frames[1..], [stream, Frame::HandshakeDone]);
        for bad in [
            &[0x40, 0x01][..],
            &[0x02, 0x01, 0x00, 0x00, 0x02],
            &[0x1f],
            &[0x12, 0xd0, 0, 0, 0, 0, 0, 0, 1],
            &[0x01, 0x40],
            &[0x40, 0x01],
            &[0x02, 0x05, 0x00, 0x00, 0x06],
            &[0x02, 0x05, 0x00, 0x01, 0x01, 0x02, 0x01],
            &[
                0x06, 0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00,
            ],
        ] {
            assert_eq!(read_all(bad), None, "{bad:02x?}");
        }
        assert!(read_all(&[0x02, 0x05, 0x00, 0x01, 0x01, 0x01, 0x01]).is_some());
    }
}
