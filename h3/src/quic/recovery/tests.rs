use std::time::{Duration, Instant};

use super::{Ack, Flight, Recovery, Sent, SentPacket};

fn packet(time: Instant, offset: u64) -> SentPacket {
    SentPacket {
        time,
        size: 1_200,
        eliciting: true,
        frames: vec![Sent::Crypto { offset, len: 10 }],
    }
}

#[test]
fn an_ack_samples_rtt_and_three_later_packets_make_an_earlier_one_lost() {
    let start = Instant::now();
    let mut recovery = Recovery::default();
    let mut flight = Flight::default();
    for number in 0..5 {
        recovery.on_sent(&mut flight, number, packet(start, number * 10));
    }
    let later = start + Duration::from_millis(50);
    let ack = Ack {
        ranges: &[(4, 4)],
        delay: Duration::ZERO,
    };
    let settled = recovery.on_ack(&mut flight, &ack, later);
    assert_eq!(recovery.smoothed(), Duration::from_millis(50));
    assert_eq!(
        settled.acked,
        [Sent::Crypto {
            offset: 40,
            len: 10
        }]
    );
    let first_two = [
        Sent::Crypto { offset: 0, len: 10 },
        Sent::Crypto {
            offset: 10,
            len: 10,
        },
    ];
    assert_eq!(settled.lost, first_two);
    let timer = recovery.timer(&flight, false).unwrap();
    assert!(timer > later, "packets 2 and 3 wait for the time threshold");
    assert_eq!(recovery.detect_lost(&mut flight, timer).len(), 2);
    assert!(flight.sent.is_empty());
}

#[test]
fn the_probe_timer_backs_off() {
    let start = Instant::now();
    let mut recovery = Recovery::default();
    let mut flight = Flight::default();
    recovery.on_sent(&mut flight, 0, packet(start, 0));
    let first = recovery.timer(&flight, false).unwrap();
    recovery.pto_count = 2;
    let third = recovery.timer(&flight, false).unwrap();
    assert_eq!(third - start, (first - start) * 4);
}
