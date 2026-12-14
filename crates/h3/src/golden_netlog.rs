//! Golden test: the transport parameters Chrome 159 sent to real sites, from its net-log.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::decode_transport_parameters as decode;
use crate::testing::{Seeded, chrome_spec};
use crate::transport::encode;

#[derive(Deserialize)]
struct Netlog {
    sessions: Vec<Session>,
}

#[derive(Deserialize)]
struct Session {
    host: String,
    transport_parameters_sent: String,
}

/// The net-log's `name value` pairs after the version information.
fn logged(text: &str) -> BTreeMap<String, String> {
    let body = text.split("] ").nth(1).unwrap().trim_end_matches(']');
    let words: Vec<&str> = body.split(' ').collect();
    words
        .chunks(2)
        .map(|pair| (pair[0].to_owned(), pair[1].to_owned()))
        .collect()
}

fn name(id: u64) -> &'static str {
    match id {
        0x01 => "max_idle_timeout",
        0x03 => "max_udp_payload_size",
        0x04 => "initial_max_data",
        0x05 => "initial_max_stream_data_bidi_local",
        0x06 => "initial_max_stream_data_bidi_remote",
        0x07 => "initial_max_stream_data_uni",
        0x08 => "initial_max_streams_bidi",
        0x09 => "initial_max_streams_uni",
        0x0e => "active_connection_id_limit",
        0x0f => "initial_source_connection_id",
        0x20 => "max_datagram_frame_size",
        0x3128 => "google_connection_options",
        _ => "",
    }
}

/// Our parameters as the net-log prints them, GREASE and version information left out.
fn ours() -> BTreeMap<String, String> {
    let spec = chrome_spec().quic;
    let encoded = encode(&spec.transport_parameters, 1, &[], &mut Seeded(3));
    let printed = decode(&encoded)
        .unwrap()
        .into_iter()
        .filter_map(|(id, value)| {
            let value = match id {
                0x0f if value.is_empty() => "0".to_owned(),
                0x3128 => {
                    let tags = value
                        .chunks(4)
                        .map(|tag| String::from_utf8_lossy(tag).into_owned());
                    tags.collect::<Vec<_>>().join(",")
                }
                _ => crate::varint::take(&mut value.as_slice())
                    .unwrap()
                    .to_string(),
            };
            Some((name(id), value)).filter(|(name, _)| !name.is_empty())
        });
    printed
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

#[test]
fn our_transport_parameters_are_what_chrome_sends_real_sites() {
    let netlog: Netlog =
        serde_json::from_str(include_str!("../testdata/chrome159.netlog.json")).unwrap();
    let ours = ours();
    for session in netlog
        .sessions
        .iter()
        .filter(|session| session.host != "www.google.com")
    {
        assert_eq!(
            ours,
            logged(&session.transport_parameters_sent),
            "{}",
            session.host
        );
    }
}
