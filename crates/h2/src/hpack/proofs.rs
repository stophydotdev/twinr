use bytes::Bytes;

use super::{HpackError, decode_int, encode_int};

const CONTINUATION_BYTES: usize = 5;
const MAX_CONTINUATION: usize = (1 << (7 * CONTINUATION_BYTES)) - 1;

fn any_prefix() -> (u32, usize) {
    let prefix_bits: u32 = kani::any_where(|bits| (1..=8).contains(bits));
    (prefix_bits, (1 << prefix_bits) - 1)
}

#[kani::proof]
#[kani::unwind(8)]
fn every_integer_the_decoder_accepts_round_trips_under_any_prefix() {
    let (prefix_bits, max_prefix) = any_prefix();
    let value: usize = kani::any_where(|value| *value <= max_prefix + MAX_CONTINUATION);
    let flags = kani::any::<u8>() & !u8::try_from(max_prefix).unwrap_or(u8::MAX);
    let mut wire = [0; 1 + CONTINUATION_BYTES];
    let mut room = &mut wire[..];
    encode_int(value, prefix_bits, flags, &mut room);
    let written = 1 + CONTINUATION_BYTES - room.len();
    assert_eq!(wire[0] & flags, flags);
    let mut src = Bytes::copy_from_slice(&wire);
    assert_eq!(decode_int(&mut src, prefix_bits), Ok(value));
    assert_eq!(src.len(), wire.len() - written);
}

#[kani::proof]
#[kani::unwind(8)]
fn decoding_stops_at_five_continuation_bytes_and_never_wraps() {
    let (prefix_bits, max_prefix) = any_prefix();
    let bytes: [u8; 2 + CONTINUATION_BYTES] = kani::any();
    let mut src = Bytes::copy_from_slice(&bytes);
    let decoded = decode_int(&mut src, prefix_bits);
    let consumed = bytes.len() - src.len();
    assert!(consumed <= 1 + CONTINUATION_BYTES);
    let full_prefix = usize::from(bytes[0]) & max_prefix == max_prefix;
    let runs_on = bytes[1..=CONTINUATION_BYTES]
        .iter()
        .all(|byte| byte & 0x80 != 0);
    match decoded {
        Ok(value) => {
            assert!(value <= max_prefix + MAX_CONTINUATION);
        }
        Err(error) => {
            assert_eq!(error, HpackError::IntegerOverflow);
            assert!(full_prefix && runs_on);
        }
    }
    if full_prefix && runs_on {
        assert_eq!(decoded, Err(HpackError::IntegerOverflow));
    }
}
