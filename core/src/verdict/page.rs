use std::cell::OnceCell;

use super::Vendor;
use super::html::{Visible, without_byte_order_mark};
use super::text::{BigramIndex, contains_phrase_ci, find_ci, has_reference_number, starts_with_ci};
use twinr_h2::Field;

pub(super) const MAX_BODY_BYTES: usize = 256 * 1024;
const SMALL_PAGE_BYTES: usize = 16 * 1024;

pub(super) struct Rule {
    pub(super) vendor: Vendor,
    pub(super) signal: &'static str,
    pub(super) requires: &'static [Test],
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Test {
    Status(&'static [u16]),
    HeaderPresent(&'static str),
    HeaderContains(&'static str, &'static str),
    HeaderNamePrefix(&'static str),
    Cookie(&'static [&'static str]),
    BlockPageMarker(&'static [&'static str]),
    AnyPageMarker(&'static [&'static str]),
    BlockPagePhrase(&'static [&'static str]),
    BlockPageReference,
    BodyAtMost(usize),
    TextAtMost(usize),
    NoForm,
}

pub(super) struct Page<'r> {
    status: u16,
    headers: &'r [Field],
    body: &'r [u8],
    html: OnceCell<bool>,
    bigrams: OnceCell<BigramIndex>,
    visible: OnceCell<Visible>,
}

impl<'r> Page<'r> {
    pub(super) const fn new(status: u16, headers: &'r [Field], body: &'r [u8]) -> Self {
        Self {
            status,
            headers,
            body,
            html: OnceCell::new(),
            bigrams: OnceCell::new(),
            visible: OnceCell::new(),
        }
    }

    pub(super) fn passes(&self, tests: &[Test]) -> bool {
        tests.iter().all(|test| self.holds(*test))
    }

    fn holds(&self, test: Test) -> bool {
        match test {
            Test::Status(codes) => codes.contains(&self.status),
            Test::HeaderPresent(name) => self.values(name).next().is_some(),
            Test::HeaderContains(name, needle) => self
                .values(name)
                .any(|value| find_ci(value, needle.as_bytes()).is_some()),
            Test::HeaderNamePrefix(prefix) => self
                .headers
                .iter()
                .any(|field| starts_with_ci(&field.name, prefix)),
            Test::Cookie(prefixes) => self.values("set-cookie").any(|cookie| {
                let name = cookie
                    .split(|&byte| byte == b'=')
                    .next()
                    .unwrap_or_default();
                prefixes
                    .iter()
                    .any(|prefix| starts_with_ci(name.trim_ascii(), prefix))
            }),
            Test::BlockPageMarker(markers) => self.has_any(self.block_page_body(), markers),
            Test::AnyPageMarker(markers) => self.has_any(self.any_page_body(), markers),
            Test::BlockPagePhrase(words) => {
                let body = self.block_page_body();
                let possible = || words.iter().all(|word| self.may_contain(word));
                (body.is_empty() || possible()) && contains_phrase_ci(body, words)
            }
            Test::BlockPageReference => has_reference_number(self.block_page_body()),
            Test::BodyAtMost(limit) => self.body.len() <= limit,
            Test::TextAtMost(limit) => self.visible().text <= limit,
            Test::NoForm => !self.visible().form,
        }
    }

    /// The values of the header `name`, matched without regard to case.
    pub(super) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'r [u8]> + 'a {
        let named = |field: &&'r Field| field.name.eq_ignore_ascii_case(name.as_bytes());
        self.headers.iter().filter(named).map(|field| &*field.value)
    }

    fn has_any(&self, body: &[u8], markers: &[&str]) -> bool {
        !body.is_empty()
            && markers.iter().any(|marker| {
                self.may_contain(marker) && find_ci(body, marker.as_bytes()).is_some()
            })
    }

    fn may_contain(&self, marker: &str) -> bool {
        let bigrams = || BigramIndex::new(self.scanned_body());
        self.bigrams
            .get_or_init(bigrams)
            .may_contain(marker.as_bytes())
    }

    pub(super) fn visible(&self) -> &Visible {
        self.visible
            .get_or_init(|| Visible::of(self.scanned_body()))
    }

    /// Whether the page shows no text and no media; without a full scan done already, it reads
    /// only up to the first of either.
    pub(super) fn shows_nothing(&self) -> bool {
        self.visible.get().map_or_else(
            || Visible::nothing_in(self.scanned_body()),
            Visible::shows_nothing,
        )
    }

    fn scanned_body(&self) -> &'r [u8] {
        self.body.get(..MAX_BODY_BYTES).unwrap_or(self.body)
    }

    pub(super) fn looks_like_html(&self) -> bool {
        *self.html.get_or_init(|| self.sniff_html())
    }

    fn sniff_html(&self) -> bool {
        if let Some(kind) = self.values("content-type").next() {
            return find_ci(kind, b"html").is_some();
        }
        let body = without_byte_order_mark(self.scanned_body());
        body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'<')
    }

    fn refused(&self) -> bool {
        self.status >= 400 || self.status == 202
    }

    fn block_page_body(&self) -> &'r [u8] {
        let small_page = self.body.len() <= SMALL_PAGE_BYTES && self.looks_like_html();
        if self.refused() || small_page {
            self.scanned_body()
        } else {
            &[]
        }
    }

    fn any_page_body(&self) -> &'r [u8] {
        let body = self.body;
        if self.refused() {
            self.scanned_body()
        } else if self.looks_like_html() {
            body.get(..SMALL_PAGE_BYTES).unwrap_or(body)
        } else {
            &[]
        }
    }
}
