use serde_json::Value;
use twinr_h2::hpack::huffman_len;

use super::OsProfile;
use crate::http2::Body;
use crate::profile::tests::{CAPTURED_156, CHROME_156, OS_VALUES, asked_for_hints, capture};
use crate::{Capture, Error};

fn captures_156() -> Vec<Capture> {
    let [first, second] = CAPTURED_156.map(capture);
    let hinted = asked_for_hints(&first, CHROME_156);
    vec![first, second, hinted]
}

fn rewrite(captures: &mut [Capture], name: &str, from: &str, to: &str) {
    let frames = captures
        .iter_mut()
        .filter_map(|capture| capture.http2.as_mut())
        .flat_map(|http2| http2.frames.iter_mut());
    for frame in frames {
        let Body::Headers(block) = &mut frame.body else {
            continue;
        };
        for field in block.fields.iter_mut().filter(|field| field.name == name) {
            field.value = field.value.replace(from, to);
            field.value_huffman = Some(huffman_len(field.value.as_bytes()) < field.value.len());
        }
    }
}

#[test]
fn linux_captures_give_the_linux_values() {
    let made = OsProfile::new(CHROME_156, "linux", &captures_156()).unwrap();
    assert_eq!(made.golden, 0);
    let made: Value = serde_json::from_str(&made.json).unwrap();
    let listed: Value = serde_json::from_str(OS_VALUES).unwrap();
    assert_eq!(made, listed);
}

#[test]
fn another_os_gives_its_own_values_the_user_agent_first_then_in_profile_order() {
    let mut captures = captures_156();
    let windows = "Windows NT 10.0; Win64; x64";
    rewrite(&mut captures, "user-agent", "X11; Linux x86_64", windows);
    rewrite(&mut captures, "sec-ch-ua-platform", "Linux", "Windows");
    rewrite(
        &mut captures,
        "sec-ch-ua-platform-version",
        "\"\"",
        "\"10.0.0\"",
    );
    let made = OsProfile::new(CHROME_156, "windows", &captures).unwrap();
    let expected = r#"{
  "windows": {
    "user_agent_platform": "Windows NT 10.0; Win64; x64",
    "sec-ch-ua-platform": "\"Windows\"",
    "sec-ch-ua-arch": "\"x86\"",
    "sec-ch-ua-platform-version": "\"10.0.0\"",
    "sec-ch-ua-bitness": "\"64\""
  }
}
"#;
    assert_eq!(made.json, expected);
}

#[test]
fn a_build_that_differs_beyond_the_os_values_is_refused_by_name() {
    let mut captures = captures_156();
    rewrite(&mut captures, "accept-language", "en-US", "en-GB");
    let refused = OsProfile::new(CHROME_156, "linux", &captures);
    let Err(Error::Profile(reason)) = refused else {
        panic!("{refused:?}");
    };
    assert!(
        reason.ends_with("differs in headers.navigation"),
        "{reason}"
    );
    let unasked = CAPTURED_156.map(capture);
    let unhinted = OsProfile::new(CHROME_156, "linux", &unasked);
    assert!(matches!(unhinted, Err(Error::Profile(_))), "{unhinted:?}");
}
