use encoding_rs::{Encoding, UTF_8};
use url::Url;

use crate::verdict::html::{after_closing_tag, attributes, tag_end, tag_name};
use crate::verdict::text::find_ci;

/// How far into a page the `<meta charset>` prescan looks, as the HTML standard's.
const PRESCAN_BYTES: usize = 1024;
const HIDDEN_TEXT: [&[u8]; 6] = [
    b"script",
    b"style",
    b"noscript",
    b"template",
    b"title",
    b"svg",
];

/// What a crawl takes from an HTML page.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Document {
    /// Each `<a href>` without `rel=nofollow`, resolved against the first `<base href>` or the
    /// page's URL, in page order; none when the page's robots directives say `nofollow`.
    pub(crate) links: Vec<Url>,
    /// The `<link rel=canonical>` target.
    pub(crate) canonical: Option<Url>,
    /// Whether a `<meta name=robots>` said `nofollow` or `none`.
    pub(crate) nofollow: bool,
    /// The visible text, words joined by single spaces.
    pub(crate) text: String,
}

impl Document {
    /// Reads `body`, served from `url` with `content_type`, decoded by its byte order mark, then
    /// the `charset` of `content_type`, then a `<meta charset>` or `<meta http-equiv>` in its
    /// first 1,024 bytes, else as UTF-8.
    pub(crate) fn read(url: &Url, content_type: Option<&str>, body: &[u8]) -> Self {
        let declared = content_type
            .and_then(charset)
            .or_else(|| meta_charset(body));
        let encoding = declared.and_then(|label| Encoding::for_label(label.as_bytes()));
        let (text, _, _) = encoding.unwrap_or(UTF_8).decode(body);
        let mut scan = Scan::default();
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            let at = rest
                .iter()
                .position(|&byte| byte == b'<')
                .unwrap_or(rest.len());
            let (words, markup) = rest.split_at(at);
            scan.words.push(' ');
            scan.words
                .push_str(&unescape(&String::from_utf8_lossy(words)));
            rest = scan.markup(markup);
        }
        let base = scan.base.and_then(|base| url.join(&base).ok());
        let base = base.as_ref().unwrap_or(url);
        let links = scan.hrefs.iter().filter(|_| !scan.nofollow);
        Self {
            links: links
                .filter_map(|href| base.join(href.trim()).ok())
                .collect(),
            canonical: scan.canonical.and_then(|href| base.join(href.trim()).ok()),
            nofollow: scan.nofollow,
            text: scan.words.split_whitespace().collect::<Vec<_>>().join(" "),
        }
    }
}

/// Whether a robots directive list, from `<meta name=robots>` or an `X-Robots-Tag` without a
/// user agent before it, says `nofollow` or `none`.
pub(crate) fn says_nofollow(directives: &str) -> bool {
    let mut each = directives.split(',').map(str::trim);
    each.any(|directive| {
        directive.eq_ignore_ascii_case("nofollow") || directive.eq_ignore_ascii_case("none")
    })
}

#[derive(Default)]
struct Scan {
    words: String,
    hrefs: Vec<String>,
    base: Option<String>,
    canonical: Option<String>,
    nofollow: bool,
}

impl Scan {
    fn markup<'a>(&mut self, markup: &'a [u8]) -> &'a [u8] {
        let Some(inner) = markup.get(1..) else {
            return markup;
        };
        if let Some(comment) = inner.strip_prefix(b"!--") {
            return find_ci(comment, b"-->")
                .and_then(|at| comment.get(at + 3..))
                .unwrap_or_default();
        }
        match inner.first() {
            Some(b'!' | b'?' | b'/') => tag_end(inner).1,
            Some(byte) if byte.is_ascii_alphabetic() => self.element(inner),
            _ => {
                self.words.push('<');
                inner
            }
        }
    }

    /// Reads the element `inner` opens and returns what follows it, past the closing tag of an
    /// element whose text is not shown.
    fn element<'a>(&mut self, inner: &'a [u8]) -> &'a [u8] {
        let name = tag_name(inner);
        let (attrs, rest) = tag_end(inner.get(name.len()..).unwrap_or_default());
        self.open(name, attrs);
        if HIDDEN_TEXT.iter().any(|tag| name.eq_ignore_ascii_case(tag)) {
            after_closing_tag(rest, name)
        } else {
            rest
        }
    }

    fn open(&mut self, name: &[u8], attrs: &[u8]) {
        let value = |wanted: &[u8]| {
            let mut all = attributes(attrs);
            let found = all.find(|(key, _)| key.eq_ignore_ascii_case(wanted));
            found.map(|(_, value)| unescape(&String::from_utf8_lossy(value)))
        };
        let rel = value(b"rel").unwrap_or_default().to_ascii_lowercase();
        let rel = |kind: &str| rel.split_ascii_whitespace().any(|token| token == kind);
        let is = |tag: &[u8]| name.eq_ignore_ascii_case(tag);
        if is(b"a") && !rel("nofollow") {
            self.hrefs.extend(value(b"href"));
        } else if is(b"base") && self.base.is_none() {
            self.base = value(b"href");
        } else if is(b"link") && rel("canonical") && self.canonical.is_none() {
            self.canonical = value(b"href");
        } else if is(b"meta")
            && value(b"name").is_some_and(|meta| meta.eq_ignore_ascii_case("robots"))
        {
            self.nofollow |= value(b"content").is_some_and(|content| says_nofollow(&content));
        }
    }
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

/// `text` with the XML entities and numeric character references decoded, and HTML's `&nbsp;`.
pub(crate) fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let reference = after.split_once(';').filter(|(name, _)| name.len() <= 10);
        let decoded = reference.and_then(|(name, tail)| Some((entity(name)?, tail)));
        let (char, tail) = decoded.unwrap_or(('&', after));
        out.push(char);
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn entity(name: &str) -> Option<char> {
    let code = |digits: &str, radix| {
        u32::from_str_radix(digits, radix)
            .ok()
            .and_then(char::from_u32)
    };
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{A0}'),
        _ => {
            let digits = name.strip_prefix('#')?;
            digits
                .strip_prefix(['x', 'X'])
                .map_or_else(|| code(digits, 10), |hex| code(hex, 16))
        }
    }
}

#[cfg(test)]
mod tests;
