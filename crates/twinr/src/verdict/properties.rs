//! Properties of the hollow verdict: a page that only asks for JavaScript, as x.com's shell
//! does, is hollow whatever scripts and styles surround it, and stops being hollow once it shows
//! any text or a form, or once the request sits past its first 16 KiB.

use std::time::UNIX_EPOCH;

use proptest::prelude::*;
use twinr_h2::Field;

use super::{Verdict, classify};

const PHRASE: &str = "javascript is not available";

/// What a shell holds besides its phrase: scripts and styles of any text but their closing tag.
fn hidden() -> impl Strategy<Value = String> {
    let content =
        proptest::collection::vec(prop_oneof![b'a'..=b'z', Just(b' '), Just(b';')], 0..400);
    let content = content.prop_map(|bytes| String::from_utf8(bytes).unwrap());
    let tag = prop_oneof![Just("script"), Just("style"), Just("template")];
    let one = (tag, content).prop_map(|(tag, content)| format!("<{tag}>{content}</{tag}>"));
    proptest::collection::vec(one, 0..6).prop_map(|parts| parts.concat())
}

/// A shell: `head`, a logo or not, then the phrase in a `<noscript>`, shouted or not, as
/// `(logo, shout)` choose, then `extra`.
fn shell(head: &str, (logo, shout): (bool, bool), extra: &str) -> Vec<u8> {
    let phrase = if shout {
        PHRASE.to_ascii_uppercase()
    } else {
        PHRASE.to_owned()
    };
    let logo = if logo {
        "<svg viewBox=\"0 0 1 1\"><path d=\"M0\"/></svg>"
    } else {
        ""
    };
    let page = format!(
        "<!doctype html><html><head>{head}</head><body>{logo}<noscript>{phrase}</noscript>{extra}</body></html>"
    );
    page.into_bytes()
}

fn judged(body: &[u8]) -> Verdict {
    let headers = [Field::new("content-type", "text/html; charset=utf-8")];
    classify(200, &headers, body, UNIX_EPOCH)
}

fn word() -> impl Strategy<Value = String> {
    let letter = prop_oneof![
        proptest::char::range('a', 'z'),
        proptest::char::range('а', 'я')
    ];
    proptest::collection::vec(letter, 1..12).prop_map(String::from_iter)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_shell_is_hollow_until_it_shows_text_or_a_form(
        head in hidden(),
        logo in any::<bool>(),
        shout in any::<bool>(),
        word in word(),
        wrapper in prop_oneof![Just(("<p>", "</p>")), Just(("<div><span>", "</span></div>")), Just(("", ""))],
    ) {
        prop_assert_eq!(judged(&shell(&head, (logo, shout), "")), Verdict::Hollow);
        let text = format!("{}{word}{}", wrapper.0, wrapper.1);
        prop_assert_eq!(judged(&shell(&head, (logo, shout), &text)), Verdict::Ok);
        let form = "<form action=\"/login\"><input name=\"q\"></form>";
        prop_assert_eq!(judged(&shell(&head, (true, shout), form)), Verdict::Ok);
    }

    #[test]
    fn the_request_counts_only_in_the_first_16_kib(
        head in hidden(),
        past in 0..20_000_usize,
    ) {
        let padding = format!("<script>{}</script>", "x".repeat(16 * 1024 + past));
        let late = shell(&format!("{head}{padding}"), (true, false), "");
        prop_assert_eq!(judged(&late), Verdict::Ok);
    }
}
