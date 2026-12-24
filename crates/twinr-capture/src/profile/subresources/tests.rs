use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::{KEY, SubresourceCapture, Subresources};
use crate::http1::Http1Request;
use crate::http2::Http2Capture;
use crate::tls::Hex;
use crate::{Capture, Error};

const MAJOR: &str = "159";

fn read(name: &str) -> String {
    let profiles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../twinr/profiles/chrome");
    fs::read_to_string(profiles.join(name)).unwrap()
}

fn captures() -> BTreeMap<String, Vec<Capture>> {
    let read = |mode: &str| {
        let golden = read(&format!("{MAJOR}.{mode}.subresources.json"));
        let golden: SubresourceCapture = serde_json::from_str(&golden).unwrap();
        let browser = Some(golden.browser);
        let http2 = golden.http2.into_values().map(|raw| Capture {
            http1: None,
            http2: Some(Http2Capture::decode(raw.0).0),
            ..Capture::plain(Vec::new(), None)
        });
        let http1 = golden.http1.into_values().map(|head| {
            let body = Hex::default();
            Capture::plain(vec![Http1Request { head, body }], None)
        });
        let captures = http2.chain(http1).map(|capture| Capture {
            browser: browser.clone(),
            ..capture
        });
        (mode.to_owned(), captures.collect())
    };
    Subresources::MODES.map(read).into()
}

#[test]
fn the_goldens_make_the_profile_they_came_with_whether_or_not_it_had_them() {
    let profile = read(&format!("{MAJOR}.json"));
    let (without, _) = profile.split_once(KEY).unwrap();
    for base in [profile.clone(), format!("{without}\n}}\n")] {
        let made = Subresources::new(&base, &captures()).unwrap();
        assert_eq!(made.json, profile);
        assert_eq!(made.goldens.len(), Subresources::MODES.len());
    }
}

#[test]
fn a_page_captured_in_part_or_in_two_orders_makes_no_profile() {
    let profile = read(&format!("{MAJOR}.json"));
    let refused = |captures| match Subresources::new(&profile, &captures) {
        Err(Error::Profile(reason)) => reason,
        made => panic!("{made:?}"),
    };
    let mut partial = captures();
    let h2 = partial.get_mut("h2").unwrap();
    h2.retain(|capture| capture.header(":path") != Some("/async-script"));
    assert!(refused(partial).contains("/async-script was not captured"));
    let mut reordered = captures();
    for capture in reordered.get_mut("http1").unwrap() {
        let request = &mut capture.http1.as_mut().unwrap()[0];
        if request.target() == "/get" {
            request.head = request
                .head
                .replace("Referer: ", "Cookie: a=1\r\nReferer: ");
        }
    }
    assert!(refused(reordered).contains("/get orders its headers unlike"));
}
