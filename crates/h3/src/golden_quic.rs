//! Golden tests: Chrome 159's first flight and transport parameters against our encoders.

use twinr_tls::hello::ClientHello;

use crate::chaos::lay_out;
use crate::flight::InitialPacket;
use crate::frame::FlightFrame;
use crate::quic::frame::{Frame, read_all};
use crate::quic::keys::Keys;
use crate::quic::packet::{Kind, parse, unprotect};
use crate::testing::{Scripted, Seeded, chrome_capture, chrome_spec, unhex};
use crate::transport::encode;
use crate::{ConnectionIds, CryptoLayout, decode_transport_parameters as decode, first_flight};

const QUIC_TRANSPORT_PARAMETERS: u16 = 0x39;
const VERSION_INFORMATION: u64 = 0x11;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const GOOGLE_CONNECTION_OPTIONS: u64 = 0x3128;

fn chrome_datagrams() -> Vec<Vec<u8>> {
    let capture = chrome_capture();
    assert!(
        capture
            .browser
            .starts_with("Google Chrome for Testing 159.")
    );
    capture
        .first_flight
        .iter()
        .map(|text| unhex(text))
        .collect()
}

/// The Initial packet that fills `datagram`, opened with the client's `keys`.
fn open(datagram: &[u8], keys: &mut Keys) -> InitialPacket {
    let mut packet = datagram.to_vec();
    let header = parse(&packet, 0, 0).unwrap();
    assert_eq!(header.kind, Kind::Initial);
    assert_eq!(header.end, packet.len(), "one packet per datagram");
    let (packet_number, payload_at, first) =
        unprotect(&mut packet, header.number_at, keys, None).unwrap();
    assert_eq!(first & 0x0c, 0, "reserved bits");
    let (protected, sealed) = packet.split_at_mut(payload_at);
    let len = keys.open(packet_number, protected, sealed).unwrap();
    let payload = sealed[..len].to_vec();
    let dcid_len = usize::from(packet[5]);
    InitialPacket {
        version: u32::from_be_bytes(packet[1..5].try_into().unwrap()),
        dcid: packet[6..6 + dcid_len].to_vec(),
        scid: packet[header.scid].to_vec(),
        token: packet[header.token].to_vec(),
        packet_number,
        packet_number_len: payload_at - header.number_at,
        payload,
    }
}

fn open_all(datagrams: &[Vec<u8>], dcid: &[u8]) -> Vec<InitialPacket> {
    let (mut keys, _) = Keys::initial(dcid).unwrap();
    let open_one = |datagram: &Vec<u8>| open(datagram, &mut keys);
    datagrams.iter().map(open_one).collect()
}

fn chrome_flight() -> Vec<InitialPacket> {
    let datagrams = chrome_datagrams();
    open_all(&datagrams, &datagrams[0][6..14])
}

fn crypto(packet: &InitialPacket) -> Vec<(usize, &[u8])> {
    let frames = read_all(&packet.payload).unwrap();
    let data = frames.into_iter().filter_map(|frame| {
        let Frame::Crypto { offset, data } = frame else {
            return None;
        };
        Some((usize::try_from(offset).unwrap(), data))
    });
    data.collect()
}

/// The ClientHello ranges a packet carries, adjacent CRYPTO frames joined.
fn ranges(packet: &InitialPacket) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = (crypto(packet).into_iter())
        .map(|(offset, data)| (offset, offset + data.len()))
        .collect();
    ranges.sort_unstable();
    let mut joined: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        match joined.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            Some(_) | None => joined.push((start, end)),
        }
    }
    joined
}

fn client_hello(flight: &[InitialPacket]) -> Vec<u8> {
    let mut pieces: Vec<(usize, &[u8])> = flight.iter().flat_map(crypto).collect();
    pieces.sort_unstable();
    let mut hello = Vec::new();
    for (offset, data) in pieces {
        assert_eq!(offset, hello.len());
        hello.extend(data);
    }
    hello
}

#[test]
fn chrome_initial_headers_match_the_spec() {
    let spec = chrome_spec().quic;
    let datagrams = chrome_datagrams();
    assert_eq!(datagrams.len(), 2);
    let flight = chrome_flight();
    for (index, (datagram, packet)) in datagrams.iter().zip(&flight).enumerate() {
        assert_eq!(datagram.len(), usize::from(spec.initial_datagram_size));
        assert_eq!(packet.version, spec.version);
        assert_eq!(packet.dcid.len(), usize::from(spec.destination_cid_len));
        assert_eq!(packet.scid.len(), usize::from(spec.source_cid_len));
        assert_eq!(packet.token, b"");
        let offset = u64::try_from(index).unwrap();
        assert_eq!(packet.packet_number, spec.first_packet_number + offset);
        let len = usize::from(spec.packet_number_lengths[index]);
        assert_eq!(packet.packet_number_len, len);
    }
}

#[test]
fn our_first_flight_has_chromes_headers_byte_for_byte() {
    let spec = chrome_spec().quic;
    let chrome = chrome_datagrams();
    let chrome_packets = chrome_flight();
    let ids = ConnectionIds {
        destination: chrome_packets[0].dcid.clone(),
        source: Vec::new(),
    };
    let hello = client_hello(&chrome_packets);
    let ours = first_flight(&spec, &ids, &hello, &mut Seeded(7)).unwrap();
    assert_eq!(ours.len(), chrome.len());
    let our_packets = open_all(&ours, &ids.destination);
    for ((datagram, packet), (chrome_datagram, chrome_packet)) in
        (ours.iter().zip(&our_packets)).zip(chrome.iter().zip(&chrome_packets))
    {
        assert_eq!(datagram.len(), chrome_datagram.len());
        assert_eq!(packet.packet_number, chrome_packet.packet_number);
        assert_eq!(packet.packet_number_len, chrome_packet.packet_number_len);
        let header_len = packet.header_len() - packet.packet_number_len;
        assert_eq!(datagram[1..header_len], chrome_datagram[1..header_len]);
        assert_eq!(datagram[0] & 0xf0, chrome_datagram[0] & 0xf0);
    }
    assert_eq!(client_hello(&our_packets), hello);
}

#[test]
fn our_first_packet_split_is_chromes_given_its_draw() {
    let flight = chrome_flight();
    let hello_len = client_hello(&flight).len();
    let [(0, head), (tail, end)] = ranges(&flight[0])[..] else {
        panic!("Chrome's first packet holds the head and the tail of the ClientHello");
    };
    assert_eq!(end, hello_len);
    assert_eq!(ranges(&flight[1]), [(head, tail)]);
    let spec = chrome_spec().quic;
    let CryptoLayout::Chaos(chaos) = spec.crypto else {
        panic!("Chrome's spec uses chaos protection");
    };
    let drawn = u64::try_from(head).unwrap() - u64::from(chaos.first_frame_min);
    assert!(drawn < u64::from(chaos.first_frame_random));
    let mut script = Scripted::default();
    script.words.push_back(drawn);
    script.words.extend(std::iter::repeat_n(0, 512));
    let capacity = flight[0].payload.len();
    let ours = lay_out(hello_len, &[capacity], spec.crypto, &mut script);
    let tail_frame = FlightFrame::Crypto {
        offset: tail,
        len: end - tail,
    };
    assert!(ours[0].contains(&tail_frame), "{:?}", ours[0]);
}

fn assert_within_chaos_bounds(flight: &[InitialPacket]) {
    let CryptoLayout::Chaos(chaos) = chrome_spec().quic.crypto else {
        panic!("Chrome's spec uses chaos protection");
    };
    let pings = usize::from(chaos.pings[0])..=usize::from(chaos.pings[1]);
    let most_crypto = 2 + usize::from(chaos.crypto_splits[1]);
    for packet in flight {
        let frames = read_all(&packet.payload).unwrap();
        let ping_count = frames.iter().filter(|frame| **frame == Frame::Ping).count();
        let crypto_count = crypto(packet).len();
        assert!(pings.contains(&ping_count), "{ping_count} PINGs");
        assert!(
            (2..=most_crypto).contains(&crypto_count),
            "{crypto_count} CRYPTO frames"
        );
    }
}

#[test]
fn chrome_and_our_chaos_protection_stay_within_the_spec_bounds() {
    assert_within_chaos_bounds(&chrome_flight());
    let spec = chrome_spec().quic;
    let hello = client_hello(&chrome_flight());
    for seed in 0..64 {
        let ids = ConnectionIds::random(&spec, &mut Seeded(seed));
        let ours = first_flight(&spec, &ids, &hello, &mut Seeded(seed)).unwrap();
        let packets = open_all(&ours, &ids.destination);
        assert_within_chaos_bounds(&packets);
        assert_eq!(client_hello(&packets), hello);
        assert_eq!(ranges(&packets[1]).len(), 1);
    }
}

fn is_grease(id: u64) -> bool {
    id % 31 == 27
}

fn is_reserved_version(label: &[u8]) -> bool {
    label.iter().all(|byte| byte & 0x0f == 0x0a)
}

/// Parameters by ID without GREASE, the reserved version dropped from `version_information`.
fn comparable(parameters: &[(u64, Vec<u8>)]) -> Vec<(u64, Vec<u8>)> {
    let fixed = |(id, value): &(u64, Vec<u8>)| {
        if *id != VERSION_INFORMATION {
            return (*id, value.clone());
        }
        let labels = value.chunks(4).filter(|label| !is_reserved_version(label));
        (*id, labels.flatten().copied().collect())
    };
    let kept = parameters.iter().filter(|(id, _)| !is_grease(*id));
    let mut kept: Vec<_> = kept.map(fixed).collect();
    kept.sort();
    kept
}

/// What Chrome sends real sites beside what the loopback capture holds: it leaves out
/// `active_connection_id_limit` (5) and the `NOIP` connection option for a loopback server, as
/// its net-log of real sites shows (`golden_netlog`).
fn as_sent_to_real_sites(mut loopback: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
    loopback.push((ACTIVE_CONNECTION_ID_LIMIT, vec![5]));
    for (id, value) in &mut loopback {
        if *id == GOOGLE_CONNECTION_OPTIONS {
            value.extend(b"NOIP");
        }
    }
    loopback.sort();
    loopback
}

#[test]
fn our_transport_parameters_carry_chromes_values() {
    let spec = chrome_spec().quic;
    let hello = ClientHello::parse(&client_hello(&chrome_flight())).unwrap();
    let chrome = decode(hello.extension(QUIC_TRANSPORT_PARAMETERS).unwrap()).unwrap();
    let encoded = encode(
        &spec.transport_parameters,
        spec.version,
        &[],
        &mut Seeded(1),
    );
    let ours = decode(&encoded).unwrap();
    assert_eq!(
        comparable(&ours),
        as_sent_to_real_sites(comparable(&chrome))
    );
    for parameters in [&chrome, &ours] {
        let grease: Vec<_> = parameters.iter().filter(|(id, _)| is_grease(*id)).collect();
        assert_eq!(grease.len(), 1);
        assert!(grease[0].1.len() < 16);
        let versions = &parameters
            .iter()
            .find(|(id, _)| *id == VERSION_INFORMATION)
            .unwrap()
            .1;
        assert_eq!(versions.len(), 12);
        let ours_first = versions[4..8] == [0, 0, 0, 1];
        let reserved = if ours_first {
            &versions[8..]
        } else {
            &versions[4..8]
        };
        assert!(
            reserved.iter().all(|byte| byte & 0x0f == 0x0a),
            "{reserved:?}"
        );
    }
}

#[test]
fn a_tiny_payload_is_padded_for_its_sample_and_opens() {
    let (mut keys, _) = Keys::initial(&[7; 8]).unwrap();
    let packet = InitialPacket {
        version: 1,
        dcid: vec![7; 8],
        scid: Vec::new(),
        token: Vec::new(),
        packet_number: 0,
        packet_number_len: 1,
        payload: vec![0x01],
    };
    let sealed = packet.seal(&mut keys).unwrap();
    let opened = open(&sealed, &mut keys);
    assert_eq!(read_all(&opened.payload).unwrap()[0], Frame::Ping);
}
