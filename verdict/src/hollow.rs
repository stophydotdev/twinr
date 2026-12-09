//! Hollow pages: a 200 HTML document with nothing a reader could see.

use crate::ascii::find_ci;
use crate::response::Response;

const MAX_HOLLOW_BYTES: usize = 64 * 1024;
const OK: u16 = 200;
const HIDDEN: [&[u8]; 5] = [b"script", b"style", b"noscript", b"template", b"title"];
const EMBEDDED: [&[u8]; 5] = [b"iframe", b"video", b"audio", b"object", b"embed"];

pub(crate) fn is_hollow(response: &Response<'_>) -> bool {
    response.status == OK
        && response.body.len() <= MAX_HOLLOW_BYTES
        && response.looks_like_html()
        && !has_content(response.body)
}

fn has_content(mut rest: &[u8]) -> bool {
    while let Some(start) = rest.iter().position(|&byte| byte == b'<') {
        let (text, markup) = rest.split_at(start);
        if has_text(text) {
            return true;
        }
        match after_markup(markup) {
            Some(after) => rest = after,
            None => return true,
        }
    }
    has_text(rest)
}

fn has_text(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| !byte.is_ascii_whitespace())
}

/// The bytes after the markup that starts `markup`, or `None` when the markup is itself content:
/// an embedded frame or media element, or a `<` that opens no tag and is plain text.
fn after_markup(markup: &[u8]) -> Option<&[u8]> {
    let inner = markup.get(1..)?;
    if let Some(comment) = inner.strip_prefix(b"!--") {
        return Some(after_first(comment, b"-->"));
    }
    match inner.first()? {
        b'!' | b'?' | b'/' => Some(after_tag(inner)),
        byte if byte.is_ascii_alphabetic() => after_element(inner),
        _ => None,
    }
}

fn after_element(inner: &[u8]) -> Option<&[u8]> {
    let name_end = inner
        .iter()
        .position(|byte| !byte.is_ascii_alphanumeric())
        .unwrap_or(inner.len());
    let name = inner.get(..name_end)?;
    if EMBEDDED.iter().any(|tag| name.eq_ignore_ascii_case(tag)) {
        return None;
    }
    let rest = after_tag(inner);
    if HIDDEN.iter().any(|tag| name.eq_ignore_ascii_case(tag)) {
        return Some(after_closing_tag(rest, name));
    }
    Some(rest)
}

fn after_first<'a>(bytes: &'a [u8], marker: &[u8]) -> &'a [u8] {
    find_ci(bytes, marker)
        .and_then(|at| bytes.get(at + marker.len()..))
        .unwrap_or_default()
}

fn after_closing_tag<'a>(mut rest: &'a [u8], name: &[u8]) -> &'a [u8] {
    while let Some(at) = find_ci(rest, b"</") {
        rest = rest.get(at + 2..).unwrap_or_default();
        if rest
            .get(..name.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(name))
        {
            return after_tag(rest);
        }
    }
    &[]
}

/// The bytes after the `>` that ends the tag `bytes` is inside, skipping `>` in quoted values.
fn after_tag(bytes: &[u8]) -> &[u8] {
    let mut open_quote = None;
    for (index, &byte) in bytes.iter().enumerate() {
        match (open_quote, byte) {
            (None, b'>') => return bytes.get(index + 1..).unwrap_or_default(),
            (None, b'"' | b'\'') => open_quote = Some(byte),
            (Some(quote), _) if quote == byte => open_quote = None,
            _ => {}
        }
    }
    &[]
}
