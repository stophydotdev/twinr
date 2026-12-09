//! What a reader would see in an HTML page, found in one pass without allocating.

use crate::ascii::{find_ci, starts_with_ci};

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";
const BLANKS: [&[u8]; 4] = [b"&nbsp;", b"&#160;", b"&#xa0;", b"\xC2\xA0"];
const RAW_TEXT: [&[u8]; 6] = [
    b"script",
    b"style",
    b"noscript",
    b"template",
    b"title",
    b"svg",
];
const MEDIA: [&[u8]; 8] = [
    b"iframe", b"video", b"audio", b"object", b"embed", b"img", b"picture", b"svg",
];
const VOID: [&[u8]; 14] = [
    b"area", b"base", b"br", b"col", b"embed", b"hr", b"img", b"input", b"link", b"meta", b"param",
    b"source", b"track", b"wbr",
];

pub(crate) fn without_byte_order_mark(body: &[u8]) -> &[u8] {
    body.strip_prefix(BYTE_ORDER_MARK).unwrap_or(body)
}

/// The element a hidden subtree opened with, and how many of its kind are open inside it.
struct Hidden<'a> {
    name: &'a [u8],
    depth: usize,
}

/// What one page shows. Markup inside a hidden element, a script, a style or a comment shows nothing.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Visible {
    /// Bytes of text, not counting white space or non-breaking spaces.
    pub(crate) text: usize,
    /// An image, frame or media element, which shows itself without text.
    pub(crate) media: bool,
    /// A form is present.
    pub(crate) form: bool,
}

impl Visible {
    pub(crate) fn of(body: &[u8]) -> Self {
        let mut scan = Scan {
            page: Self::default(),
            hidden: None,
        };
        let mut rest = without_byte_order_mark(body);
        while !rest.is_empty() {
            let at = rest
                .iter()
                .position(|&byte| byte == b'<')
                .unwrap_or(rest.len());
            let (text, markup) = rest.split_at(at);
            scan.text(text);
            rest = scan.markup(markup);
        }
        scan.page
    }

    pub(crate) fn shows_nothing(&self) -> bool {
        self.text == 0 && !self.media
    }
}

struct Scan<'a> {
    page: Visible,
    hidden: Option<Hidden<'a>>,
}

impl<'a> Scan<'a> {
    fn text(&mut self, text: &[u8]) {
        if self.hidden.is_none() {
            self.page.text += visible_bytes(text);
        }
    }

    /// Reads the markup that starts `markup` and returns the bytes after it. A `<` that opens no
    /// tag is plain text.
    fn markup(&mut self, markup: &'a [u8]) -> &'a [u8] {
        let Some(inner) = markup.get(1..) else {
            return markup;
        };
        if let Some(comment) = inner.strip_prefix(b"!--") {
            return find_ci(comment, b"-->")
                .and_then(|at| comment.get(at + 3..))
                .unwrap_or_default();
        }
        match inner.first() {
            Some(b'!' | b'?') => tag_end(inner).1,
            Some(b'/') => {
                let (tag, rest) = tag_end(inner.get(1..).unwrap_or_default());
                self.close(tag_name(tag));
                rest
            }
            Some(byte) if byte.is_ascii_alphabetic() => {
                let name = tag_name(inner);
                let (attrs, rest) = tag_end(inner.get(name.len()..).unwrap_or_default());
                self.open(name, attrs, rest)
            }
            _ => {
                self.text(b"<");
                inner
            }
        }
    }

    fn open(&mut self, name: &'a [u8], attrs: &[u8], rest: &'a [u8]) -> &'a [u8] {
        let is = |tags: &[&[u8]]| tags.iter().any(|tag| name.eq_ignore_ascii_case(tag));
        self.page.form |= name.eq_ignore_ascii_case(b"form");
        let raw = is(&RAW_TEXT);
        let closes = !(raw || is(&VOID) || attrs.last() == Some(&b'/'));
        if let Some(open) = self.hidden.as_mut() {
            open.depth += usize::from(closes && open.name.eq_ignore_ascii_case(name));
        } else if hides(attrs) {
            self.hidden = closes.then_some(Hidden { name, depth: 1 });
        } else {
            self.page.media |= is(&MEDIA);
        }
        if raw {
            after_closing_tag(rest, name)
        } else {
            rest
        }
    }

    fn close(&mut self, name: &[u8]) {
        if let Some(open) = self
            .hidden
            .as_mut()
            .filter(|open| open.name.eq_ignore_ascii_case(name))
        {
            open.depth -= 1;
        }
        if self.hidden.as_ref().is_some_and(|open| open.depth == 0) {
            self.hidden = None;
        }
    }
}

fn visible_bytes(mut text: &[u8]) -> usize {
    let mut count = 0;
    while let Some((&byte, tail)) = text.split_first() {
        let blank = matches!(byte, b'&' | 0xC2)
            .then(|| BLANKS.iter().find(|blank| starts_with_ci(text, blank)))
            .flatten();
        if let Some(blank) = blank {
            text = text.get(blank.len()..).unwrap_or_default();
        } else {
            count += usize::from(!byte.is_ascii_whitespace());
            text = tail;
        }
    }
    count
}

fn tag_name(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'_')))
        .unwrap_or(bytes.len());
    bytes.get(..end).unwrap_or_default()
}

/// Splits `bytes`, which start inside a tag, at the `>` that ends it, skipping `>` in quoted values.
fn tag_end(bytes: &[u8]) -> (&[u8], &[u8]) {
    let mut open_quote = None;
    for (index, &byte) in bytes.iter().enumerate() {
        match (open_quote, byte) {
            (None, b'>') => {
                return (
                    bytes.get(..index).unwrap_or_default(),
                    bytes.get(index + 1..).unwrap_or_default(),
                );
            }
            (None, b'"' | b'\'') => open_quote = Some(byte),
            (Some(quote), _) if quote == byte => open_quote = None,
            _ => {}
        }
    }
    (bytes, &[])
}

/// The bytes after the closing tag of `name`. `</scripture>` does not close a `<script>`.
fn after_closing_tag<'a>(mut rest: &'a [u8], name: &[u8]) -> &'a [u8] {
    while let Some(at) = find_ci(rest, b"</") {
        rest = rest.get(at + 2..).unwrap_or_default();
        if tag_name(rest).eq_ignore_ascii_case(name) {
            return tag_end(rest).1;
        }
    }
    &[]
}

fn hides(attrs: &[u8]) -> bool {
    attributes(attrs).any(|(name, value)| {
        name.eq_ignore_ascii_case(b"hidden")
            || (name.eq_ignore_ascii_case(b"style")
                && (declares(value, b"display", b"none")
                    || declares(value, b"visibility", b"hidden")))
    })
}

fn declares(style: &[u8], property: &[u8], value: &[u8]) -> bool {
    style.split(|&byte| byte == b';').any(|declaration| {
        let Some(colon) = declaration.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let (name, setting) = declaration.split_at(colon);
        let setting = setting.get(1..).unwrap_or_default().trim_ascii();
        name.trim_ascii().eq_ignore_ascii_case(property) && starts_with_ci(setting, value)
    })
}

/// The name and value of each attribute in a tag; a value-less attribute has an empty value.
fn attributes(mut attrs: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    std::iter::from_fn(move || -> Option<(&[u8], &[u8])> {
        attrs = attrs.trim_ascii_start();
        if attrs.is_empty() {
            return None;
        }
        let name_end = attrs
            .iter()
            .position(|&byte| byte.is_ascii_whitespace() || matches!(byte, b'=' | b'/'))
            .unwrap_or(attrs.len())
            .max(1);
        let (name, rest) = attrs.split_at(name_end);
        let Some(value) = rest.trim_ascii_start().strip_prefix(b"=") else {
            attrs = rest;
            return Some((name, &[]));
        };
        let value = value.trim_ascii_start();
        let (value, after) = match value.first() {
            Some(&quote @ (b'"' | b'\'')) => {
                let quoted = value.get(1..).unwrap_or_default();
                let end = quoted.iter().position(|&byte| byte == quote);
                (
                    quoted
                        .get(..end.unwrap_or(quoted.len()))
                        .unwrap_or_default(),
                    end.and_then(|end| quoted.get(end + 1..))
                        .unwrap_or_default(),
                )
            }
            _ => value.split_at(
                value
                    .iter()
                    .position(u8::is_ascii_whitespace)
                    .unwrap_or(value.len()),
            ),
        };
        attrs = after;
        Some((name, value))
    })
}

#[cfg(test)]
mod tests {
    use super::{Visible, attributes, declares};

    #[test]
    fn attributes_are_read_with_quotes_bare_values_and_no_values() {
        let found: Vec<_> = attributes(br#" id=a class = "b c" hidden data-x='1>2' /"#).collect();
        let expected: [(&[u8], &[u8]); 5] = [
            (b"id", b"a"),
            (b"class", b"b c"),
            (b"hidden", b""),
            (b"data-x", b"1>2"),
            (b"/", b""),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn a_declaration_must_name_the_property_and_start_with_the_value() {
        assert!(declares(
            b"color: red; Display : NONE !important",
            b"display",
            b"none"
        ));
        assert!(!declares(b"display: block", b"display", b"none"));
        assert!(!declares(b"x-display: none", b"display", b"none"));
    }

    #[test]
    fn text_forms_and_media_are_counted_outside_hidden_markup() {
        let page = Visible::of(b"<form><p>a b</p><div hidden>cd</div><img src=x></form>1 < 2");
        assert_eq!((page.text, page.media, page.form), (5, true, true));
        assert!(Visible::of(b"<p hidden>never closed <b>x").shows_nothing());
    }
}
