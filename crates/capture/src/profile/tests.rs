use serde_json::Value;

use super::Profile;
use crate::http2::{Body, HeaderField, Representation};
use crate::{Capture, Error};

pub(super) const CHROME_156: &str = include_str!("../../../../profiles/chrome/156.json");
const CHROME_100: &str = include_str!("../../../../profiles/chrome/100.json");
pub(super) const OS_VALUES: &str = include_str!("../../../../profiles/chrome/os.json");
pub(super) const CAPTURED_156: [&str; 2] = [
    include_str!("../../../../profiles/chrome/156.capture.json"),
    include_str!("../../../../profiles/chrome/156.capture-2.json"),
];
const CAPTURED_100: &str = include_str!("../../../../profiles/chrome/100.capture.json");

pub(super) fn capture(text: &str) -> Capture {
    Capture::from_json(text).unwrap()
}

fn linux(value: &str) -> String {
    let os_values: Value = serde_json::from_str(OS_VALUES).unwrap();
    let placeholder = value.trim_start_matches('{').trim_end_matches('}');
    os_values["linux"][placeholder]
        .as_str()
        .map_or_else(|| value.to_owned(), str::to_owned)
}

pub(super) fn asked_for_hints(navigation: &Capture, profile: &str) -> Capture {
    let profile: Value = serde_json::from_str(profile).unwrap();
    let headers = &profile["headers"];
    let hint = |name: &str| {
        let hints = headers["client_hints"].as_array().unwrap();
        let pair = hints.iter().find(|pair| pair[0] == name)?;
        pair[1].as_str().map(linux)
    };
    let mut repeated = navigation.clone();
    let http2 = repeated.http2.as_mut().unwrap();
    let block = http2
        .frames
        .iter_mut()
        .find_map(|frame| match &mut frame.body {
            Body::Headers(block) => Some(block),
            Body::Settings(_) | Body::Increment(_) | Body::Priority(_) | Body::Payload(_) => None,
        });
    let fields = &mut block.unwrap().fields;
    let is_hint = |field: &HeaderField| field.name.starts_with("sec-ch-ua");
    let first = fields.iter().position(is_hint).unwrap();
    let sent: Vec<HeaderField> = fields
        .iter()
        .filter(|field| is_hint(field))
        .cloned()
        .collect();
    fields.retain(|field| !is_hint(field));
    let slots = headers["navigation"].as_array().unwrap().iter();
    let names = slots
        .filter_map(|slot| slot[0].as_str())
        .filter(|name| name.starts_with("sec-ch-ua"));
    let hinted = names.map(|name| {
        let low_entropy = sent.iter().find(|field| field.name == name).cloned();
        low_entropy.unwrap_or_else(|| HeaderField {
            name: name.to_owned(),
            value: hint(name).unwrap(),
            hpack: Representation::IncrementalIndexing,
            index: None,
            name_huffman: Some(true),
            value_huffman: Some(false),
        })
    });
    let hinted: Vec<HeaderField> = hinted.collect();
    fields.splice(first..first, hinted);
    repeated
}

fn without_http1(profile: &str) -> Value {
    let mut profile: Value = serde_json::from_str(profile).unwrap();
    let headers = profile["headers"].as_object_mut().unwrap();
    for template in ["http1", "http1_insecure"] {
        headers.remove(template).unwrap();
    }
    profile
}

#[test]
fn the_156_profile_is_what_its_two_connections_and_a_hinted_repeat_make() {
    let [first, second] = CAPTURED_156.map(capture);
    let hinted = asked_for_hints(&first, CHROME_156);
    let captures = [first, second, hinted];
    let made = Profile::new(CHROME_156, OS_VALUES, "linux", &captures).unwrap();
    assert_eq!(made.golden, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&made.json).unwrap(),
        without_http1(CHROME_156)
    );
    assert_eq!(made.notes.len(), 1, "{:?}", made.notes);
    assert!(made.notes[0].starts_with("http/1.1:"), "{:?}", made.notes);
    let unknown = Profile::new(CHROME_156, OS_VALUES, "plan9", &captures);
    assert!(made.golden < captures.len());
    assert!(matches!(unknown, Err(Error::Profile(_))), "{unknown:?}");
}

#[test]
fn a_build_that_never_repeats_its_navigation_takes_the_base_hints_with_its_versions() {
    let unasked = CAPTURED_156.map(capture);
    let made = Profile::new(CHROME_156, OS_VALUES, "linux", &unasked).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&made.json).unwrap(),
        without_http1(CHROME_156)
    );
    assert_eq!(made.notes.len(), 2, "{:?}", made.notes);
}

#[test]
fn a_build_that_neither_shuffles_nor_drops_padding_lists_and_pads() {
    let navigation = capture(CAPTURED_100);
    let hinted = asked_for_hints(&navigation, CHROME_100);
    let made = Profile::new(CHROME_156, OS_VALUES, "linux", &[hinted, navigation]).unwrap();
    assert_eq!(made.golden, 1);
    let profile: Value = serde_json::from_str(&made.json).unwrap();
    assert_eq!(profile, without_http1(CHROME_100));
    assert_eq!(profile["tls"]["extension_order"], "listed");
    assert_eq!(profile["tls"]["padding"], "to512");
}

#[test]
fn the_159_http1_templates_are_what_its_http1_and_plain_navigations_make() {
    let chrome_159 = include_str!("../../../../profiles/chrome/159.json");
    let captures = [
        include_str!("../../../../profiles/chrome/159.capture.json"),
        include_str!("../../../../profiles/chrome/159.http1.capture.json"),
        include_str!("../../../../profiles/chrome/159.plain.capture.json"),
    ]
    .map(capture);
    let made = Profile::new(chrome_159, OS_VALUES, "linux", &captures).unwrap();
    assert_eq!((made.http1_golden, made.plain_golden), (Some(1), Some(2)));
    let made: Value = serde_json::from_str(&made.json).unwrap();
    let saved: Value = serde_json::from_str(chrome_159).unwrap();
    for template in ["http1", "http1_insecure"] {
        assert_eq!(made["headers"][template], saved["headers"][template]);
    }
    let without_http1 = Profile::new(chrome_159, OS_VALUES, "linux", &captures[..1]).unwrap();
    assert_eq!(without_http1.http1_golden, None);
    assert!(!without_http1.json.contains("http1"));
}

#[test]
fn firefox_profiles_are_what_their_captures_make_from_the_153_base() {
    let base = include_str!("../../../../profiles/firefox/153.json");
    let os_values = include_str!("../../../../profiles/firefox/os.json");
    let captures = [
        include_str!("../../../../profiles/firefox/153.capture.json"),
        include_str!("../../../../profiles/firefox/153.http1.capture.json"),
        include_str!("../../../../profiles/firefox/153.plain.capture.json"),
    ]
    .map(capture);
    let made = Profile::new(base, os_values, "linux", &captures).unwrap();
    let made: Value = serde_json::from_str(&made.json).unwrap();
    assert_eq!(made, serde_json::from_str::<Value>(base).unwrap());
    assert_eq!(made["browser"], "firefox");
    assert_eq!(made["version"], "153.0");
    assert_eq!(made["h2"]["first_stream_id"], 3);
    assert_eq!(made["headers"]["client_hints"], Value::Array(Vec::new()));
}
