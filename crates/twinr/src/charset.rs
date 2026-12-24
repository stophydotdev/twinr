use std::borrow::Cow;

use encoding_rs::{Encoding, UTF_8};

use crate::verdict::html::{attributes, tag_end};
use crate::verdict::text::find_ci;

/// How far into a page the `<meta charset>` prescan looks, as the HTML standard's.
const PRESCAN_BYTES: usize = 1024;

/// `body`, served with `content_type`, decoded as Chrome decodes a page: by its byte order mark,
/// then the `charset` of `content_type`, then a `<meta charset>` or `<meta http-equiv>` in its
/// first 1,024 bytes, else as UTF-8. Bytes the encoding cannot map become U+FFFD.
pub(crate) fn decode<'a>(content_type: Option<&str>, body: &'a [u8]) -> Cow<'a, str> {
    let (text, _, _) = encoding(content_type, body).decode(body);
    text
}

/// The encoding [`decode`] reads `body` with, before a byte order mark overrides it.
pub(crate) fn encoding(content_type: Option<&str>, body: &[u8]) -> &'static Encoding {
    let declared = content_type
        .and_then(charset)
        .or_else(|| meta_charset(body));
    let encoding = declared.and_then(|label| Encoding::for_label(label.as_bytes()));
    let sniffed = Encoding::for_bom(body).map(|(bom, _)| bom);
    sniffed.or(encoding).unwrap_or(UTF_8)
}

/// The `charset` parameter of a `content-type`.
fn charset(content_type: &str) -> Option<String> {
    let parameters = content_type.split(';').skip(1);
    let mut pairs = parameters.filter_map(|parameter| parameter.split_once('='));
    let (_, value) = pairs.find(|(name, _)| name.trim().eq_ignore_ascii_case("charset"))?;
    Some(value.trim().trim_matches(['"', '\'']).to_owned())
}

/// The charset a `<meta charset>`, or a `<meta http-equiv=content-type>`'s `content`, declares
/// in the first 1,024 bytes. A UTF-16 one means UTF-8, as the HTML standard's prescan says.
fn meta_charset(body: &[u8]) -> Option<String> {
    let mut rest = body.get(..PRESCAN_BYTES).unwrap_or(body);
    while let Some(at) = find_ci(rest, b"<meta") {
        let (attrs, after) = tag_end(rest.get(at + 5..).unwrap_or_default());
        rest = after;
        if let Some(found) = declared(attrs) {
            return Some(found);
        }
    }
    None
}

fn declared(attrs: &[u8]) -> Option<String> {
    let found = attributes(attrs).find_map(|(name, value)| {
        let value = String::from_utf8_lossy(value);
        if name.eq_ignore_ascii_case(b"charset") {
            Some(value.into_owned())
        } else if name.eq_ignore_ascii_case(b"content") {
            charset(&value)
        } else {
            None
        }
    })?;
    let utf16 = found.to_ascii_lowercase().starts_with("utf-16");
    Some(if utf16 { "utf-8".to_owned() } else { found })
}

#[cfg(test)]
mod properties;
#[cfg(test)]
mod tests;
