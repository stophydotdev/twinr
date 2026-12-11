use super::{DataError, RecvBuf, SendBuf};

#[test]
fn lost_bytes_go_out_again_before_new_ones_and_acks_free_them() {
    let mut send = SendBuf::new(10);
    send.write(b"0123456789ab");
    send.finish();
    assert_eq!(send.next(4, 100), Some((0, b"0123".to_vec(), false, 4)));
    assert_eq!(send.next(100, 100), Some((4, b"456789".to_vec(), false, 6)));
    assert_eq!(send.next(100, 100), None, "stream limit");
    send.on_lost(0, 4, false);
    send.on_ack(4, 6, false);
    assert_eq!(send.next(100, 100), Some((0, b"0123".to_vec(), false, 0)));
    send.max = 12;
    assert_eq!(send.next(100, 1), Some((10, b"a".to_vec(), false, 1)));
    assert_eq!(send.next(100, 5), Some((11, b"b".to_vec(), true, 1)));
    send.on_lost(11, 1, true);
    assert_eq!(send.next(100, 0), Some((11, b"b".to_vec(), true, 0)));
    send.on_ack(0, 12, true);
    assert!(send.is_done());
}

#[test]
fn received_pieces_come_out_in_order_once() {
    let mut recv = RecvBuf::new(100);
    recv.insert(6, b"world", true).unwrap();
    assert!(!recv.has_data());
    recv.insert(0, b"hello wor", false).unwrap();
    assert_eq!(recv.read(), b"hello world");
    assert!(recv.is_finished());
    assert_eq!(recv.insert(8, b"xyzw", false), Err(DataError::FinalSize));
    let mut small = RecvBuf::new(4);
    assert_eq!(small.insert(2, b"abc", false), Err(DataError::FlowControl));
}

#[test]
fn many_gaps_cut_the_peer_off() {
    let mut recv = RecvBuf::new(1 << 20);
    let mut result = Ok(0);
    for at in 0..2_000 {
        result = recv.insert(at * 2 + 1, b"x", false);
    }
    assert_eq!(result, Err(DataError::Fragmented));
}
