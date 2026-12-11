use super::{Kind, Plain, full_number, number_len, parse, retry_is_authentic, seal, unprotect};
use crate::initial::secrets;
use crate::quic::keys::Keys;
use crate::testing::unhex;

#[test]
fn rfc_9001_appendix_a4_retry_parses_and_authenticates() {
    let retry = unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let header = parse(&retry, 0, 0).unwrap();
    assert_eq!(header.kind, Kind::Retry);
    assert_eq!(retry[header.scid.clone()], unhex("f067a5502a4262b5"));
    assert_eq!(&retry[header.token], b"token");
    let original = unhex("8394c8f03e515708");
    assert!(retry_is_authentic(&retry, &original));
    assert!(!retry_is_authentic(&retry, &unhex("8394c8f03e515709")));
}

#[test]
fn sealed_long_and_short_packets_open_again() {
    let (client, _) = secrets(&[1; 8]).unwrap();
    let mut keys = Keys::new(0x1301, &client).unwrap();
    let mut long = vec![0xe0 | 1, 0, 0, 0, 1, 8];
    long.extend([9; 8]);
    long.extend([0, 0, 0, 0x01, 0x2c]);
    let mut datagram = Vec::new();
    let long_plain = Plain {
        header: long,
        number: 300,
        number_len: 2,
        payload: vec![0x01],
    };
    seal(long_plain, &mut keys, &mut datagram).unwrap();
    let short = vec![0x40 | 1, 0x01, 0x2d];
    let short_plain = Plain {
        header: short,
        number: 301,
        number_len: 2,
        payload: vec![0x01; 30],
    };
    seal(short_plain, &mut keys, &mut datagram).unwrap();
    let first = parse(&datagram, 0, 0).unwrap();
    assert_eq!(first.kind, Kind::Handshake);
    let (long_number, long_at, _) = unprotect(
        &mut datagram[..first.end],
        first.number_at,
        &keys,
        Some(299),
    )
    .unwrap();
    assert_eq!(long_number, 300);
    let (long_header, long_sealed) = datagram[..first.end].split_at_mut(long_at);
    assert_eq!(keys.open(long_number, long_header, long_sealed).unwrap(), 2);
    let second = parse(&datagram, first.end, 0).unwrap();
    assert_eq!((second.kind, second.end), (Kind::Short, datagram.len()));
    let packet = &mut datagram[first.end..];
    let at = second.number_at - first.end;
    let (short_number, short_at, byte) = unprotect(packet, at, &keys, Some(300)).unwrap();
    assert_eq!((short_number, byte & 0x04), (301, 0));
    let (short_header, short_sealed) = packet.split_at_mut(short_at);
    assert_eq!(
        keys.open(short_number, short_header, short_sealed).unwrap(),
        30
    );
}

#[test]
fn packet_numbers_follow_rfc_9000_appendix_a() {
    assert_eq!(full_number(0x9b32, 2, Some(0xa82f_30ea)), 0xa82f_9b32);
    assert_eq!(number_len(0x00ac_5c02, Some(0x00ab_e8b3), 1), 2);
    assert_eq!(number_len(0x00ac_e8fe, Some(0x00ab_e8b3), 1), 3);
    assert_eq!(number_len(1, None, 2), 2);
}
