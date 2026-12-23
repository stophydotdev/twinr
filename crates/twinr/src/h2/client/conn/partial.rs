use super::Conn;
use crate::h2::frame::{MAX_31_BIT, StreamId};

/// The DATA flag saying a pad length byte starts the payload and that many bytes of padding
/// end it (RFC 9113 section 6.1).
const PADDED: u8 = 0x8;

impl Conn {
    /// Notes, for the stream a DATA frame still incomplete in `buf` belongs to, that more of
    /// its payload arrived since the last read, so a large frame trickling in counts as
    /// progress before it is whole. Padding is not progress: a peer trickling a padded frame
    /// with no payload still meets the idle timeout.
    pub(super) fn on_partial(&mut self, buf: &[u8]) {
        let Some((id, payload)) = partial_payload(buf) else {
            self.partial_data = None;
            return;
        };
        let grew = self
            .partial_data
            .is_none_or(|(at, had)| at != id || had < payload);
        self.partial_data = Some((id, payload));
        if !grew || payload == 0 {
            return;
        }
        if let Some(stream) = StreamId::new(id).and_then(|id| self.streams.get(&id)) {
            stream.touch();
        }
    }
}

/// The stream of the DATA frame still incomplete in `buf`, and how many bytes of its payload,
/// its padding and pad length left out, arrived so far.
fn partial_payload(buf: &[u8]) -> Option<(u32, usize)> {
    let [l0, l1, l2, kind, flags, a, b, c, d]: [u8; 9] = buf.get(..9)?.try_into().ok()?;
    if kind != 0 {
        return None;
    }
    let declared = usize::try_from(u32::from_be_bytes([0, l0, l1, l2])).ok()?;
    let arrived = buf.get(9..).unwrap_or_default();
    let (pad_len_byte, padding) = if flags & PADDED == 0 {
        (0, 0)
    } else {
        (1, usize::from(*arrived.first()?))
    };
    let payload_len = declared.saturating_sub(pad_len_byte + padding);
    let payload = arrived.len().saturating_sub(pad_len_byte).min(payload_len);
    Some((u32::from_be_bytes([a, b, c, d]) & MAX_31_BIT, payload))
}
