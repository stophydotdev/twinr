//! Properties of decoding a page's text: text in a legacy encoding, declared by `content-type`
//! or `<meta charset>`, decodes back to itself; a byte order mark overrides both; and any bytes
//! with any `content-type` decode without failing.

use encoding_rs::{
    EUC_KR, Encoding, GBK, ISO_2022_JP, SHIFT_JIS, UTF_8, WINDOWS_1251, WINDOWS_1252,
};
use proptest::prelude::*;

use super::decode;

const ENCODINGS: [&Encoding; 7] = [
    SHIFT_JIS,
    GBK,
    WINDOWS_1251,
    WINDOWS_1252,
    EUC_KR,
    ISO_2022_JP,
    UTF_8,
];

fn encoding() -> impl Strategy<Value = &'static Encoding> {
    proptest::sample::select(&ENCODINGS[..])
}

/// Text mixing ASCII with the scripts the legacy encodings carry.
fn text() -> impl Strategy<Value = String> {
    let letter = prop_oneof![
        proptest::char::range('a', 'z'),
        Just(' '),
        proptest::char::range('à', 'ÿ'),
        proptest::char::range('а', 'я'),
        proptest::char::range('あ', 'ん'),
        proptest::char::range('一', '龥'),
        proptest::char::range('가', '힣'),
    ];
    proptest::collection::vec(letter, 0..200).prop_map(String::from_iter)
}

/// `label` in upper case or as it is, then in quotes or not, as `(shout, quote)` choose.
fn spelled(label: &str, (shout, quote): (bool, bool)) -> String {
    let label = if shout {
        label.to_ascii_uppercase()
    } else {
        label.to_owned()
    };
    if quote { format!("\"{label}\"") } else { label }
}

/// `text` encoded with `encoding`, unless it holds a character the encoding cannot carry.
fn encoded(encoding: &'static Encoding, text: &str) -> Option<Vec<u8>> {
    let (bytes, _, unmappable) = encoding.encode(text);
    (!unmappable).then(|| bytes.into_owned())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn text_declared_by_content_type_decodes_back_to_itself(
        encoding in encoding(),
        text in text(),
        shout in any::<bool>(),
        quote in any::<bool>(),
    ) {
        let Some(bytes) = encoded(encoding, &text) else { return Ok(()) };
        let content_type = format!("text/html; charset={}", spelled(encoding.name(), (shout, quote)));
        prop_assert_eq!(decode(Some(&content_type), &bytes), text);
    }

    #[test]
    fn text_declared_by_meta_charset_decodes_back_to_itself(
        encoding in encoding(),
        text in text(),
        shout in any::<bool>(),
        quote in any::<bool>(),
        before in 0..900_usize,
    ) {
        let Some(bytes) = encoded(encoding, &text) else { return Ok(()) };
        let meta = format!("<meta charset={}>", spelled(encoding.name(), (shout, quote)));
        let page_text = format!("<!-- {} -->{meta}", " ".repeat(before));
        let mut page = page_text.clone().into_bytes();
        page.extend_from_slice(&bytes);
        prop_assert_eq!(decode(Some("text/html"), &page), format!("{page_text}{text}"));
    }

    #[test]
    fn a_byte_order_mark_overrides_every_declaration(
        declared in encoding(),
        text in text(),
    ) {
        let mut page = b"\xEF\xBB\xBF".to_vec();
        page.extend_from_slice(text.as_bytes());
        let content_type = format!("text/html; charset={}", declared.name());
        prop_assert_eq!(decode(Some(&content_type), &page), text);
    }

    #[test]
    fn any_bytes_with_any_content_type_decode(
        content_type in proptest::option::of(".{0,64}"),
        body in proptest::collection::vec(any::<u8>(), 0..2_048),
    ) {
        let text = decode(content_type.as_deref(), &body);
        prop_assert!(text.len() <= body.len() * 3 + 16);
    }
}
