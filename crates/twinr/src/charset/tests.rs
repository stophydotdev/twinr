use super::decode;

#[test]
fn the_content_type_charset_decodes_the_page() {
    let shift_jis = b"\x93\xfa\x96\x7b\x8c\xea";
    let decoded = decode(Some("text/html; charset=Shift_JIS"), shift_jis);
    assert_eq!(decoded, "日本語");
    let quoted = decode(
        Some("text/html; Charset=\"windows-1251\""),
        b"\xcf\xf0\xe8\xe2\xe5\xf2",
    );
    assert_eq!(quoted, "Привет");
}

#[test]
fn without_one_a_meta_charset_in_the_first_kilobyte_decides() {
    let cp1251 = b"<meta charset=\"windows-1251\"><p>\xcf\xf0\xe8\xe2\xe5\xf2</p>";
    assert_eq!(
        decode(Some("text/html"), cp1251),
        "<meta charset=\"windows-1251\"><p>Привет</p>"
    );
    let http_equiv =
        b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=gbk\">\xc4\xe3\xba\xc3";
    assert!(decode(None, http_equiv).ends_with("你好"));
    let mut late = vec![b' '; 1024];
    late.extend_from_slice(b"<meta charset=windows-1251>\xcf");
    assert!(decode(None, &late).ends_with('\u{fffd}'));
    let utf16 = "<meta charset=utf-16><p>über</p>";
    assert_eq!(decode(None, utf16.as_bytes()), utf16);
    let overridden = "<meta charset=iso-8859-1><p>über</p>";
    assert_eq!(
        decode(Some("text/html; charset=\"UTF-8\""), overridden.as_bytes()),
        overridden
    );
}

#[test]
fn a_byte_order_mark_wins_and_utf8_is_the_default() {
    let bom = b"\xef\xbb\xbf\xc3\xbcber";
    assert_eq!(decode(Some("text/html; charset=iso-8859-1"), bom), "über");
    assert_eq!(decode(None, "über".as_bytes()), "über");
    assert_eq!(decode(None, b"a\xffb"), "a\u{fffd}b");
}
