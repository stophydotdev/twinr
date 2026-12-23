use crate::h2::Field;
use bytes::Bytes;
use url::Url;

use super::origins::MAX_HINTS;
use super::{AcceptCh, MAX_ORIGINS, frame_hints, key, send_late};
use crate::tests::chromium;

const SETTINGS: u8 = 0x4;

fn frame(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut frame = length.get(1..).unwrap().to_vec();
    frame.extend([kind, 0]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

fn entry(origin: &str, value: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    for text in [origin, value] {
        entry.extend(u16::try_from(text.len()).unwrap().to_be_bytes());
        entry.extend(text.as_bytes());
    }
    entry
}

/// ALPS settings as Google's servers send them: an empty SETTINGS frame, then an `ACCEPT_CH`
/// frame with one entry per origin.
pub(crate) fn alps(entries: &[(&str, &str)]) -> Vec<u8> {
    let payload: Vec<u8> = entries
        .iter()
        .flat_map(|(origin, value)| entry(origin, value))
        .collect();
    let mut settings = frame(SETTINGS, 0, &[]);
    settings.extend(frame(super::ACCEPT_CH_FRAME, 0, &payload));
    settings
}

fn url() -> Url {
    Url::parse("https://example.com/page").unwrap()
}

fn names(fields: &[Field]) -> Vec<String> {
    let names = fields
        .iter()
        .map(|field| String::from_utf8_lossy(&field.name));
    names.map(String::from).collect()
}

#[test]
fn an_accept_ch_frame_gives_the_hints_of_the_entry_for_the_origin() {
    let settings = alps(&[
        ("https://other.example", "sec-ch-ua-model"),
        (
            "https://example.com:443",
            " Sec-CH-UA-Arch,sec-ch-ua-bitness ,",
        ),
        ("https://example.com", "sec-ch-ua-wow64"),
    ]);
    let hints = frame_hints(&settings, &url());
    assert_eq!(hints.unwrap(), ["sec-ch-ua-arch", "sec-ch-ua-bitness"]);
    let mut unknown_first = frame(0xfa, 0, b"skipped");
    unknown_first.extend(&settings);
    assert!(frame_hints(&unknown_first, &url()).is_some());
    let elsewhere = Url::parse("https://example.com:8443/").unwrap();
    assert_eq!(frame_hints(&settings, &elsewhere), None);
    assert_eq!(frame_hints(&frame(SETTINGS, 0, &[]), &url()), None);
}

#[test]
fn malformed_alps_settings_ask_for_nothing() {
    let whole = alps(&[("https://example.com", "sec-ch-ua-arch")]);
    let (_, cut) = whole.split_last().unwrap();
    let mut long = entry("https://example.com", "sec-ch-ua-arch");
    long.truncate(long.len() - 3);
    let short_entry = frame(super::ACCEPT_CH_FRAME, 0, &long);
    let off_stream = frame(
        super::ACCEPT_CH_FRAME,
        1,
        &entry("https://example.com", "sec-ch-ua-arch"),
    );
    for settings in [cut, &short_entry, &off_stream, &[0, 0]] {
        assert_eq!(frame_hints(settings, &url()), None, "{settings:?}");
    }
}

#[test]
fn a_frame_asks_only_for_its_connection_and_only_for_hints_the_persona_has() {
    let asked = AcceptCh::default();
    let mut persona = chromium();
    persona
        .headers
        .client_hints
        .retain(|(name, _)| name.as_str() != "sec-ch-ua-arch");
    let settings = alps(&[(
        "https://example.com",
        "sec-ch-ua-arch, sec-ch-ua-bitness, dpr",
    )]);
    asked.connected(&url(), Some(&settings));
    let sent = [Field::new("sec-ch-ua-bitness", "\"64\"")];
    assert_eq!(names(&asked.frame_fields(&url(), &persona, &sent)), [""; 0]);
    let fields = asked.frame_fields(&url(), &chromium(), &[]);
    assert_eq!(names(&fields), ["sec-ch-ua-arch", "sec-ch-ua-bitness"]);
    asked.connected(&url(), None);
    assert_eq!(
        names(&asked.frame_fields(&url(), &chromium(), &[])),
        [""; 0]
    );
}

#[test]
fn only_an_accepted_valued_unsent_critical_hint_is_missing() {
    let asked = AcceptCh::default();
    let response = [
        Field::new("accept-ch", "sec-ch-ua-arch, sec-ch-ua-model"),
        Field::new(
            "critical-ch",
            "Sec-CH-UA-Arch, sec-ch-ua-model, sec-ch-ua-bitness",
        ),
    ];
    asked.remember(&url(), &response);
    let sent = [Bytes::from("sec-ch-ua-model")];
    let unsent = |hint: &str| !sent.iter().any(|name| name == hint);
    let missing = asked.missing_critical(&url(), &response, unsent);
    assert_eq!(missing, ["sec-ch-ua-arch"]);
    let plain = [Field::new("accept-ch", "sec-ch-ua-arch")];
    assert_eq!(asked.missing_critical(&url(), &plain, |_| true), [""; 0]);
}

#[test]
fn late_hints_go_just_before_the_fetch_metadata() {
    let headers = [
        "sec-ch-ua",
        "sec-ch-ua-arch",
        "user-agent",
        "accept",
        "sec-fetch-site",
        "priority",
    ];
    let headers: Vec<Field> = headers.iter().map(|name| Field::new(*name, "")).collect();
    let arch = send_late(headers.clone(), |field| field.name == "sec-ch-ua-arch");
    let expected = [
        "sec-ch-ua",
        "user-agent",
        "accept",
        "sec-ch-ua-arch",
        "sec-fetch-site",
        "priority",
    ];
    assert_eq!(names(&arch), expected);
    let every = send_late(headers, super::is_client_hint);
    let every_expected = [
        "user-agent",
        "accept",
        "sec-ch-ua",
        "sec-ch-ua-arch",
        "sec-fetch-site",
        "priority",
    ];
    assert_eq!(names(&every), every_expected);
}

#[test]
fn the_origin_that_asked_first_is_forgotten_past_the_cap_and_asks_stay_short() {
    let hints = AcceptCh::default();
    let persona = chromium();
    let asking = |host: usize| Url::parse(&format!("https://site{host}.example/")).unwrap();
    let many = vec!["sec-ch-ua-arch"; 1_000].join(",");
    let header = [Field::new("accept-ch", many)];
    for host in 0..=MAX_ORIGINS {
        hints.remember(&asking(host), &header);
    }
    assert_eq!(hints.fields(&asking(0), &persona), []);
    assert_eq!(names(&hints.fields(&asking(1), &persona)).len(), MAX_HINTS);
    assert_eq!(hints.lock().header.len(), MAX_ORIGINS);
    hints.remember(&asking(MAX_ORIGINS + 1), &[Field::new("accept-ch", "")]);
    assert_eq!(names(&hints.fields(&asking(1), &persona)).len(), MAX_HINTS);
    let unknown = vec!["x"; 100].join(",");
    let critical = [Field::new(
        "critical-ch",
        format!("{unknown},sec-ch-ua-arch"),
    )];
    let missing = hints.missing_critical(&asking(1), &critical, |_| true);
    assert_eq!(missing, ["sec-ch-ua-arch"]);
}

#[test]
fn an_origin_key_is_the_origin_serialized() {
    for url in [
        "https://example.com/a?b#c",
        "https://EXAMPLE.com:443/",
        "https://example.com:8443/",
        "http://example.com:80/",
        "http://example.com:443/",
        "https://user:secret@example.com/",
        "https://user@example.com:8443/",
        "https://[::1]:8443/",
        "https://127.0.0.1/",
        "https://bücher.example/",
        "https://example.com./",
        "ftp://example.com/",
        "data:text/plain,hi",
    ] {
        let url = Url::parse(url).unwrap();
        assert_eq!(key(&url), url.origin().ascii_serialization(), "{url}");
    }
}
