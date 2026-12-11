use std::time::Instant;

use twinr_tls::{Roots, TlsConnector};

use super::{Connection, Dial};
use crate::quic::ConnectionError;
use crate::testing::{Seeded, chrome_spec, unhex};

fn connect(ipv6: bool) -> (Connection, Vec<Vec<u8>>, Instant) {
    let spec = chrome_spec();
    let tls = TlsConnector::new(&spec.quic_tls, &Roots::System).unwrap();
    let dial = Dial {
        tls: &tls,
        spec: &spec.quic,
        host: "example.com",
        ipv6,
    };
    let now = Instant::now();
    let (conn, flight) = Connection::connect(dial, &mut Seeded(7), now).unwrap();
    (conn, flight, now)
}

#[test]
fn junk_and_forged_packets_change_nothing() {
    let (mut conn, flight, now) = connect(true);
    assert!(flight.iter().all(|datagram| datagram.len() == 1_230));
    let mut forged_retry =
        unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let mut echoed = flight[0].clone();
    for junk in [
        &mut vec![0x40; 1_200],
        &mut vec![0xc0; 3],
        &mut forged_retry,
        &mut echoed,
    ] {
        conn.receive(now, junk);
    }
    assert!(!conn.is_closed());
    assert!(conn.poll_event().is_none());
}

#[test]
fn version_negotiation_before_any_answer_ends_the_connection() {
    let (mut conn, _, now) = connect(false);
    let mut negotiation = vec![
        0x80, 0, 0, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0xaa, 0xaa, 0xaa, 0xaa,
    ];
    conn.receive(now, &mut negotiation);
    assert!(matches!(
        conn.error(),
        Some(ConnectionError::VersionNegotiation)
    ));
}

#[test]
fn connect_sends_the_padded_first_flight_then_waits_for_the_server() {
    let (mut conn, flight, now) = connect(false);
    let size = usize::from(chrome_spec().quic.initial_datagram_size);
    assert_ne!(flight.len(), 0);
    assert!(flight.iter().all(|datagram| datagram.len() == size));
    assert_eq!(conn.transmit(now), None);
    assert!(conn.timeout().is_some_and(|at| at > now));
}

#[test]
fn an_unanswered_first_flight_is_probed_then_times_out() {
    let (mut conn, flight, now) = connect(false);
    let probe_at = conn.timeout().unwrap();
    conn.on_timeout(probe_at);
    let probe = conn.transmit(probe_at).unwrap();
    assert_eq!(
        probe.len(),
        flight[0].len(),
        "a probe Initial is padded too"
    );
    let mut at = probe_at;
    while let Some(next) = conn.timeout() {
        at = next;
        conn.on_timeout(at);
        while conn.transmit(at).is_some() {}
    }
    assert!(matches!(conn.error(), Some(ConnectionError::IdleTimeout)));
    assert!(at.duration_since(now).as_secs() >= 30);
}
