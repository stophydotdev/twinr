use twinr_h2::hpack::huffman_len;

use super::OsProfile;
use crate::http2::Body;
use crate::profile::tests::{
    CAPTURED_156, CHROME_156, OS_VALUES, RESUMED_156, asked_for_hints, capture, json,
};
use crate::{Capture, Error};

fn captures_156() -> Vec<Capture> {
    let [first, second] = CAPTURED_156.map(capture);
    let hinted = asked_for_hints(&first, CHROME_156);
    let [http1, plain] = [
        include_str!("../../../../twinr/profiles/chrome/156.http1.capture.json"),
        include_str!("../../../../twinr/profiles/chrome/156.plain.capture.json"),
    ]
    .map(capture);
    vec![first, second, hinted, http1, plain, capture(RESUMED_156)]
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
    let requests = captures
        .iter_mut()
        .filter_map(|capture| capture.http1.as_mut());
    for request in requests.flatten() {
        let lines = request.head.split_inclusive("\r\n");
        request.head = lines
            .map(|line| rewrite_line(line, name, from, to))
            .collect();
    }
}

fn rewrite_line(line: &str, name: &str, from: &str, to: &str) -> String {
    if line.to_ascii_lowercase().starts_with(&format!("{name}:")) {
        line.replace(from, to)
    } else {
        line.to_owned()
    }
}

#[test]
fn linux_captures_give_the_linux_values() {
    let made = OsProfile::new(CHROME_156, "linux", &captures_156()).unwrap();
    assert_eq!(made.golden, 0);
    let made = json(&made.json);
    let listed = json(OS_VALUES);
    assert_eq!(made, listed);
}

#[test]
fn another_os_gives_its_own_values_the_user_agent_first_then_in_profile_order() {
    let mut captures = captures_156();
    for (name, linux, windows) in [
        (
            "user-agent",
            "X11; Linux x86_64",
            "Windows NT 10.0; Win64; x64",
        ),
        ("sec-ch-ua-platform", "Linux", "Windows"),
        ("sec-ch-ua-platform-version", "\"\"", "\"10.0.0\""),
    ] {
        rewrite(&mut captures, name, linux, windows);
    }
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
fn another_patch_of_the_release_is_named_and_not_a_difference() {
    let build = "156.0.8078.79";
    let mut captures = captures_156();
    for name in ["sec-ch-ua-full-version", "sec-ch-ua-full-version-list"] {
        rewrite(&mut captures, name, build, "156.0.8078.80");
    }
    let made = json(&OsProfile::new(CHROME_156, "linux", &captures).unwrap().json);
    let named = made.pointer("/linux/full_version");
    assert_eq!(named, Some(&"156.0.8078.80".into()));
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
        reason.ends_with("differs in headers.http1, headers.http1_insecure, headers.navigation"),
        "{reason}"
    );
    let unasked = CAPTURED_156.map(capture);
    let unhinted = OsProfile::new(CHROME_156, "linux", &unasked);
    assert!(matches!(unhinted, Err(Error::Profile(_))), "{unhinted:?}");
}

#[test]
fn firefox_on_another_os_gives_the_platform_without_its_rv_token() {
    let firefox = include_str!("../../../../twinr/profiles/firefox/162.json");
    let mut captures = [
        include_str!("../../../../twinr/profiles/firefox/162.capture.json"),
        include_str!("../../../../twinr/profiles/firefox/162.http1.capture.json"),
        include_str!("../../../../twinr/profiles/firefox/162.plain.capture.json"),
    ]
    .map(capture);
    let macos = "Macintosh; Intel Mac OS X 10.15";
    rewrite(&mut captures, "user-agent", "X11; Linux x86_64", macos);
    let made = OsProfile::new(firefox, "macos", &captures).unwrap();
    let made = json(&made.json);
    assert_eq!(made["macos"]["user_agent_platform"], macos);
}
