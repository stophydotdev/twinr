//! A response as the wall rules read it, and the tests a rule is made of.

use std::cell::OnceCell;

use super::Vendor;
use super::html::{Visible, without_byte_order_mark};
use super::text::{BigramIndex, contains_phrase_ci, find_ci, has_reference_number, starts_with_ci};
use crate::response::Response;

/// The most body bytes the rules read.
pub(super) const MAX_BODY_BYTES: usize = 256 * 1024;
const SMALL_PAGE_BYTES: usize = 16 * 1024;

/// A named signal that a vendor's wall answered. It fires when every test holds; tests run in
/// order and stop at the first that fails, so cheap ones go first.
pub(super) type Rule = (Vendor, &'static str, &'static [Test]);

/// One condition on a response. A test holds when any one of the values it lists matches.
#[derive(Clone, Copy, Debug)]
pub(super) enum Test {
    /// The status code is one of these.
    Status(&'static [u16]),
    /// A header with this name contains this text. Empty text matches any value.
    Header(&'static str, &'static str),
    /// Some header name starts with this prefix.
    HeaderPrefix(&'static str),
    /// A cookie the response sets has a name starting with one of these prefixes.
    Cookie(&'static [&'static str]),
    /// The body contains one of these markers. A 200 is searched only when it is a small HTML page.
    Body(&'static [&'static str]),
    /// The body contains one of these markers, each a vendor URL or element id that ordinary
    /// content does not hold. An HTML 200 is searched through its first 16 KiB however large it is.
    Strong(&'static [&'static str]),
    /// The body has these words in order, apart from white space and tags. Searched like `Body`.
    Phrase(&'static [&'static str]),
    /// The body shows an Akamai reference number. Searched like `Body`.
    Reference,
    /// The body is at most this many bytes.
    BodyAtMost(usize),
    /// The page shows at most this many bytes of text, not counting white space.
    TextAtMost(usize),
    /// The page has no form.
    NoForm,
}

pub(super) struct Page<'r> {
    response: &'r Response,
    bigrams: OnceCell<BigramIndex>,
    visible: OnceCell<Visible>,
}

impl<'r> Page<'r> {
    pub(super) const fn new(response: &'r Response) -> Self {
        Self {
            response,
            bigrams: OnceCell::new(),
            visible: OnceCell::new(),
        }
    }

    pub(super) fn passes(&self, tests: &[Test]) -> bool {
        tests.iter().all(|test| self.holds(*test))
    }

    fn holds(&self, test: Test) -> bool {
        let response = self.response;
        match test {
            Test::Status(codes) => codes.contains(&response.status),
            Test::Header(name, needle) => response
                .values(name)
                .any(|value| find_ci(value.as_bytes(), needle.as_bytes()).is_some()),
            Test::HeaderPrefix(prefix) => response
                .headers
                .iter()
                .any(|field| field.name.starts_with(prefix.as_bytes())),
            Test::Cookie(prefixes) => response.values("set-cookie").any(|cookie| {
                let name = cookie.split('=').next().unwrap_or_default().trim();
                prefixes
                    .iter()
                    .any(|prefix| starts_with_ci(name.as_bytes(), prefix))
            }),
            Test::Body(markers) => self.has_any(self.loose_body(), markers),
            Test::Strong(markers) => self.has_any(self.strong_body(), markers),
            Test::Phrase(words) => contains_phrase_ci(self.loose_body(), words),
            Test::Reference => has_reference_number(self.loose_body()),
            Test::BodyAtMost(limit) => response.body.len() <= limit,
            Test::TextAtMost(limit) => self.visible().text <= limit,
            Test::NoForm => !self.visible().form,
        }
    }

    fn has_any(&self, body: &[u8], markers: &[&str]) -> bool {
        let bigrams = || BigramIndex::new(self.scanned_body());
        !body.is_empty()
            && markers.iter().any(|marker| {
                self.bigrams
                    .get_or_init(bigrams)
                    .may_contain(marker.as_bytes())
                    && find_ci(body, marker.as_bytes()).is_some()
            })
    }

    pub(super) fn visible(&self) -> &Visible {
        self.visible
            .get_or_init(|| Visible::of(self.scanned_body()))
    }

    fn scanned_body(&self) -> &'r [u8] {
        let body: &'r [u8] = &self.response.body;
        body.get(..MAX_BODY_BYTES).unwrap_or(body)
    }

    pub(super) fn looks_like_html(&self) -> bool {
        if let Some(kind) = self.response.header("content-type") {
            return find_ci(kind.as_bytes(), b"html").is_some();
        }
        let body = without_byte_order_mark(&self.response.body);
        body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'<')
    }

    /// A failed response or a 202 is searched whatever it holds.
    fn refused(&self) -> bool {
        self.response.status >= 400 || self.response.status == 202
    }

    /// Where loose markers are searched: a 200 only when it is a small HTML page, since
    /// interstitials are tiny and a real page that mentions a vendor is not a wall.
    fn loose_body(&self) -> &'r [u8] {
        let small_page = self.response.body.len() <= SMALL_PAGE_BYTES && self.looks_like_html();
        if self.refused() || small_page {
            self.scanned_body()
        } else {
            &[]
        }
    }

    /// Where strong markers are searched: as for loose ones, but any HTML page through its first
    /// 16 KiB.
    fn strong_body(&self) -> &'r [u8] {
        let body: &'r [u8] = &self.response.body;
        if self.refused() {
            self.scanned_body()
        } else if self.looks_like_html() {
            body.get(..SMALL_PAGE_BYTES).unwrap_or(body)
        } else {
            &[]
        }
    }
}
