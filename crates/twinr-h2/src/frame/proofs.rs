use super::decode::{HEAD_LEN, padded_content};
use super::{ErrorCode, FrameHead, MAX_31_BIT, Setting, SettingId, StreamId, WindowIncrement};

#[kani::proof]
fn a_frame_head_round_trips_with_the_reserved_bit_cleared() {
    let bytes: [u8; HEAD_LEN] = kani::any();
    let head = FrameHead::from_bytes(bytes);
    assert!(head.length < 1 << 24 && head.stream_id <= MAX_31_BIT);
    let mut expected = bytes;
    expected[5] &= 0x7f;
    assert_eq!(head.to_bytes(), expected);
    assert_eq!(FrameHead::from_bytes(head.to_bytes()), head);
}

#[kani::proof]
#[kani::unwind(10)]
fn padding_never_takes_more_than_the_payload() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any_where(|len| *len <= bytes.len());
    let payload = &bytes[..len];
    match padded_content(payload) {
        Ok((pad_len, content)) => {
            assert_eq!(Some(&pad_len), payload.first());
            assert!(content.start == 1 && content.end <= len);
            assert_eq!(content.len() + usize::from(pad_len) + 1, len);
        }
        Err(error) if len == 0 => assert_eq!(error.code, ErrorCode::FRAME_SIZE_ERROR),
        Err(error) => {
            assert!(usize::from(bytes[0]) >= len);
            assert_eq!(error.code, ErrorCode::PROTOCOL_ERROR);
        }
    }
}

#[kani::proof]
fn settings_values_follow_rfc_9113_section_6_5_2() {
    let (id, value): (u16, u32) = kani::any();
    let expected = match id {
        0x2 | 0x8 | 0x9 if value > 1 => Err(ErrorCode::PROTOCOL_ERROR),
        0x4 if value > 0x7fff_ffff => Err(ErrorCode::FLOW_CONTROL_ERROR),
        0x5 if !(1 << 14..=(1 << 24) - 1).contains(&value) => Err(ErrorCode::PROTOCOL_ERROR),
        _ => Ok((SettingId(id), value)),
    };
    let setting = Setting::new(SettingId(id), value);
    assert_eq!(
        setting.map(|setting| (setting.id(), setting.value())),
        expected
    );
}

#[kani::proof]
fn stream_ids_and_window_increments_hold_31_bits_and_never_zero() {
    let raw: u32 = kani::any();
    let fits = raw != 0 && raw <= 0x7fff_ffff;
    assert_eq!(StreamId::new(raw).map(StreamId::get), fits.then_some(raw));
    assert_eq!(
        WindowIncrement::new(raw).map(WindowIncrement::get),
        fits.then_some(raw)
    );
}
