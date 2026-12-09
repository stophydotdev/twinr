//! Rules as data: a rule fires when every one of its tests holds.

use std::cell::OnceCell;

use crate::ascii::{contains_ci, starts_with_ci};
use crate::bigrams::BigramIndex;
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
    /// The body contains one of these markers. Never holds for a 200 that is not a small HTML page.
    Body(&'static [&'static str]),
    /// The body is at most this many bytes.
    BodyAtMost(usize),
}

/// A response plus what the rules have worked out about it so far.
struct Page<'a, 'r> {
    response: &'r Response<'a>,
    bigrams: OnceCell<BigramIndex>,
}

impl Page<'_, '_> {
    fn body_has(&self, marker: &str) -> bool {
        let body = self.response.scanned_body();
        self.bigrams
            .get_or_init(|| BigramIndex::new(body))
            .may_contain(marker.as_bytes())
            && contains_ci(body, marker.as_bytes())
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
            Self::Body(markers) => {
                response.body_may_be_a_wall() && markers.iter().any(|marker| page.body_has(marker))
            }
            Self::BodyAtMost(limit) => response.body.len() <= limit,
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
    };
    rules.iter().find(|rule| rule.fires(&page))
}
