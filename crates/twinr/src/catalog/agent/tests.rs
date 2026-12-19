use std::collections::BTreeMap;

use serde_json::Value;

use super::{Hints, Unmatched, persona};
use crate::tests::profiles::{byte_captured, captured, golden_os};
use crate::{Browser, Error, Os};

const SEEN: [(Os, &str); 2] = [
    (
        Os::Windows,
        include_str!("../../../profiles/chrome/third-party.windows.json"),
    ),
    (
        Os::MacOs,
        include_str!("../../../profiles/chrome/third-party.macos.json"),
    ),
];

fn bundled() -> impl Iterator<Item = (Browser, Os, u16)> {
    let pairs = Browser::ALL
        .iter()
        .flat_map(|&browser| Os::ALL.iter().map(move |&os| (browser, os)));
    pairs.flat_map(|(browser, os)| {
        browser
            .versions_for(os)
            .map(move |major| (browser, os, major))
    })
}

fn headers(pairs: &[(&str, &str)]) -> Hints {
    let mut hints = Hints::default();
    for (name, value) in pairs {
        hints.header(name, value).unwrap();
    }
    hints
}

fn refused(agent: &str, hints: &[Hints]) -> Unmatched {
    match persona(agent, hints) {
        Err(Error::UserAgent(why)) => why,
        other => panic!("{agent}: {other:?}"),
    }
}

#[test]
fn every_bundled_persona_is_picked_by_its_own_user_agent_and_hints() {
    let mut picked = 0;
    for (browser, os, major) in bundled() {
        let expected = super::super::persona(browser, os, Some(major)).unwrap();
        let agent = expected.navigation_header("user-agent").unwrap();
        let alone = persona(agent, &[]).unwrap();
        if browser == Browser::Brave {
            assert_eq!(alone.name, expected.name.replace("brave", "chrome"));
        } else {
            assert_eq!(alone, expected, "{}", expected.name);
        }
        let sent = ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"]
            .map(|name| (name, expected.navigation_header(name).unwrap_or_default()));
        let hinted: Vec<(&str, &str)> = sent.into_iter().filter(|(_, v)| !v.is_empty()).collect();
        let picked_with_hints = persona(agent, &[headers(&hinted)]).unwrap();
        assert_eq!(picked_with_hints, expected, "{} with hints", expected.name);
        picked += 1;
    }
    assert!(picked > 10, "{picked}");
}

#[test]
fn real_browsers_user_agents_pick_the_persona_captured_from_them() {
    for (os, text) in SEEN {
        let seen: BTreeMap<u16, Value> = serde_json::from_str(text).unwrap();
        for (major, capture) in seen {
            let agent = capture["user-agent"].as_str().unwrap();
            let platform = capture["sec-ch-ua-platform"].as_str().unwrap();
            let hints = headers(&[("sec-ch-ua-platform", platform), ("sec-ch-ua-mobile", "?0")]);
            let picked = persona(agent, &[hints]).unwrap();
            assert_eq!(picked.name, format!("chrome-{major}-{os}"));
        }
    }
    for (browser, major) in byte_captured() {
        let capture = captured(browser, major);
        let agent = capture.header("user-agent").unwrap();
        let name = format!("{browser}-{major}-{}", golden_os(browser));
        if agent.contains("HeadlessChrome/") {
            let headless = Unmatched::Derived {
                product: "HeadlessChrome".to_owned(),
                base: Browser::Chrome,
            };
            assert_eq!(refused(agent, &[]), headless, "{name}");
        }
        let headful = agent.replace("HeadlessChrome/", "Chrome/");
        let brands = capture
            .header("sec-ch-ua")
            .map(|brands| [("sec-ch-ua", brands)]);
        let hints: Vec<Hints> = brands.iter().map(|pairs| headers(pairs)).collect();
        assert_eq!(persona(&headful, &hints).unwrap().name, name);
    }
}

#[test]
fn chrome_on_windows_11_and_apple_silicon_reports_the_frozen_platform() {
    let windows_11 = r#"{"brands":[{"brand":"Google Chrome","version":"157"},{"brand":"Chromium","version":"157"},{"brand":"Not/A)Brand","version":"24"}],"mobile":false,"platform":"Windows","platformVersion":"19.0.0","architecture":"x86"}"#;
    let windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";
    let reported = Hints::from_user_agent_data(windows_11).unwrap();
    assert_eq!(
        persona(windows, &[reported]).unwrap().name,
        "chrome-157-windows"
    );
    let apple_silicon = r#"{"brands":[{"brand":"Chromium","version":"158"},{"brand":"Google Chrome","version":"158"}],"mobile":false,"platform":"macOS","architecture":"arm"}"#;
    let macos = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
    let arm = Hints::from_user_agent_data(apple_silicon).unwrap();
    assert_eq!(persona(macos, &[arm]).unwrap().name, "chrome-158-macos");
}

#[test]
fn browsers_twinr_does_not_bundle_are_refused_with_their_reason() {
    let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36";
    let derived = |product: &str| Unmatched::Derived {
        product: product.to_owned(),
        base: Browser::Chrome,
    };
    let cases = [
        (format!("{chrome} Edg/157.0.0.0"), derived("Edg")),
        (format!("{chrome} OPR/112.0.0.0"), derived("OPR")),
        (chrome.replace("Chrome/", "HeadlessChrome/"), derived("HeadlessChrome")),
        (
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Mobile Safari/537.36".to_owned(),
            Unmatched::Mobile,
        ),
        (
            "Mozilla/5.0 (Android 14; Mobile; rv:150.0) Gecko/150.0 Firefox/150.0".to_owned(),
            Unmatched::Mobile,
        ),
        (
            "curl/8.7.1".to_owned(),
            Unmatched::UnknownBrowser,
        ),
        (
            chrome.replace("Windows NT 10.0; Win64; x64", "X11; CrOS x86_64 14541.0.0"),
            Unmatched::UnknownOs { base: Browser::Chrome },
        ),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0".to_owned(),
            Unmatched::UnknownOs { base: Browser::Firefox },
        ),
    ];
    for (agent, reason) in cases {
        assert_eq!(refused(&agent, &[]), reason, "{agent}");
    }
    let chrome_155 = super::super::persona(Browser::Chrome, Os::Linux, Some(155)).unwrap();
    let sent = chrome_155.navigation_header("user-agent").unwrap();
    let other_build = sent.replace("Chrome/155.0.0.0", "Chrome/155.0.8059.84");
    let differs = Unmatched::Differs {
        persona: "chrome-155-linux".to_owned(),
        expected: sent.to_owned(),
    };
    assert_eq!(refused(&other_build, &[]), differs);
}

#[test]
fn a_major_twinr_does_not_bundle_names_the_range_on_that_os() {
    let linux = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.0.0 Safari/537.36";
    let windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
    let newest = Browser::Chrome.versions_for(Os::Windows).max().unwrap();
    for (agent, expected, os, version, oldest) in [
        (linux, Browser::Chrome, Os::Linux, 99, 155),
        (windows, Browser::Chrome, Os::Windows, 120, 155),
        (safari, Browser::Safari, Os::MacOs, 18, 27),
    ] {
        let missing = persona(agent, &[]).unwrap_err();
        let Error::NoProfile {
            browser,
            os: on,
            version: asked,
            oldest: first,
            newest: last,
        } = missing
        else {
            panic!("{agent}: {missing:?}");
        };
        assert_eq!((browser, on, asked, first), (expected, os, version, oldest));
        assert!(os != Os::Windows || last == newest);
    }
}

#[test]
fn hints_that_contradict_the_persona_are_refused() {
    let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
    let firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0";
    let real = r#""Google Chrome";v="159", "Chromium";v="159", "Not/A)Brand";v="24""#;
    persona(
        chrome,
        &[headers(&[
            ("sec-ch-ua", real),
            ("sec-ch-ua-platform", "\"Linux\""),
        ])],
    )
    .unwrap();
    let mobile = headers(&[("sec-ch-ua-mobile", "?1")]);
    assert_eq!(refused(chrome, &[mobile]), Unmatched::Mobile);
    for (agent, name, value) in [
        (chrome, "sec-ch-ua-platform", "\"Windows\""),
        (
            chrome,
            "sec-ch-ua",
            r#""Chromium";v="158", "Not/A)Brand";v="8""#,
        ),
        (chrome, "sec-ch-ua", r#""Microsoft Edge";v="159""#),
        (firefox, "sec-ch-ua", real),
        (firefox, "sec-ch-ua-platform", "\"Linux\""),
    ] {
        let why = refused(agent, &[headers(&[(name, value)])]);
        assert!(
            matches!(why, Unmatched::Hints(_)),
            "{name}: {value}: {why:?}"
        );
    }
    for (name, value) in [("sec-ch-ua", "Chromium;v=159"), ("sec-ch-ua-mobile", "1")] {
        let failed = Hints::default().header(name, value);
        assert!(
            matches!(failed, Err(Error::UserAgent(Unmatched::Hints(_)))),
            "{failed:?}"
        );
    }
    let failed = Hints::from_user_agent_data("{\"mobile\": \"no\"}");
    assert!(
        matches!(failed, Err(Error::UserAgent(Unmatched::Hints(_)))),
        "{failed:?}"
    );
}

#[test]
fn an_iphones_user_agent_picks_safari_on_ios_and_an_unbundled_phone_stays_refused() {
    let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1";
    assert_eq!(persona(iphone, &[]).unwrap().name, "safari-ios-27-ios");
    let android = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36";
    assert_eq!(refused(android, &[]), Unmatched::Mobile);
}
