//! Rules as data: a rule fires when every one of its tests holds.

use std::cell::OnceCell;

use crate::ascii::{contains_ci, contains_phrase_ci, starts_with_ci};
use crate::bigrams::BigramIndex;
use crate::html::Visible;
use crate::reference::has_reference_number;
use crate::response::Response;
use crate::types::Vendor;

/// One condition on a response. A test holds when any one of the values it lists matches.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Test {
    /// The status code is one of these.
    Status(&'static [u16]),
    /// A header with this exact name contains this text. Empty text matches any value.
    Header(&'static str, &'static str),
    /// Some header name starts with this prefix.
    HeaderPrefix(&'static str),
    /// A cookie name starts with one of these prefixes.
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

/// A response plus what the rules have worked out about it so far.
struct Page<'a, 'r> {
    response: &'r Response<'a>,
    bigrams: OnceCell<BigramIndex>,
    visible: OnceCell<Visible>,
}

impl Page<'_, '_> {
    fn has_any(&self, body: &[u8], markers: &[&str]) -> bool {
        !body.is_empty()
            && markers.iter().any(|marker| {
                self.bigrams
                    .get_or_init(|| BigramIndex::new(self.response.scanned_body()))
                    .may_contain(marker.as_bytes())
                    && contains_ci(body, marker.as_bytes())
            })
    }

    fn visible(&self) -> &Visible {
        self.visible
            .get_or_init(|| Visible::of(self.response.scanned_body()))
    }
}

impl Test {
    fn holds(self, page: &Page<'_, '_>) -> bool {
        let response = page.response;
        match self {
            Self::Status(codes) => codes.contains(&response.status),
            Self::Header(name, text) => response.headers.iter().any(|(sent, value)| {
                sent.eq_ignore_ascii_case(name) && contains_ci(value.as_bytes(), text.as_bytes())
            }),
            Self::HeaderPrefix(prefix) => response.has_header_prefix(prefix),
            Self::Cookie(prefixes) => response
                .cookies
                .iter()
                .any(|cookie| prefixes.iter().any(|prefix| starts_with_ci(cookie, prefix))),
            Self::Body(markers) => page.has_any(response.loose_body(), markers),
            Self::Strong(markers) => page.has_any(response.strong_body(), markers),
            Self::Phrase(words) => contains_phrase_ci(response.loose_body(), words),
            Self::Reference => has_reference_number(response.loose_body()),
            Self::BodyAtMost(limit) => response.body.len() <= limit,
            Self::TextAtMost(limit) => page.visible().text <= limit,
            Self::NoForm => !page.visible().form,
        }
    }
}

/// A named signal that a vendor's wall answered. Tests run in order and stop at the first that
/// fails, so cheap header, cookie and status tests go before body tests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rule {
    pub(crate) vendor: Vendor,
    pub(crate) signal: &'static str,
    all: &'static [Test],
}

impl Rule {
    pub(crate) const fn new(vendor: Vendor, signal: &'static str, all: &'static [Test]) -> Self {
        Self {
            vendor,
            signal,
            all,
        }
    }

    fn fires(&self, page: &Page<'_, '_>) -> bool {
        self.all.iter().all(|test| test.holds(page))
    }
}

pub(crate) fn first_match<'r>(rules: &'r [Rule], response: &Response<'_>) -> Option<&'r Rule> {
    let page = Page {
        response,
        bigrams: OnceCell::new(),
        visible: OnceCell::new(),
    };
    rules.iter().find(|rule| rule.fires(&page))
}
