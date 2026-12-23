use std::cell::OnceCell;

use super::Vendor;
use super::html::{Visible, without_byte_order_mark};
use super::markers::{Found, WALLS, Wall};
use super::text::{contains_phrase_ci, find_ci, has_edge_id, has_reference_number, starts_with_ci};
use crate::h2::Field;

pub(super) const MAX_BODY_BYTES: usize = 256 * 1024;
const SMALL_PAGE_BYTES: usize = 16 * 1024;
/// What a page that only asks for JavaScript says in place of its content.
const NO_SCRIPT_SHELLS: [&[u8]; 1] = [b"javascript is not available"];

pub(super) struct Rule {
    pub(super) vendor: Vendor,
    pub(super) signal: &'static str,
    pub(super) requires: &'static [Test],
}

/// `rule!(Vendor, "signal" => tests...)`: the [`Rule`] naming the vendor and signal when every
/// test holds.
macro_rules! rule {
    ($vendor:ident, $signal:literal => $($test:expr),+ $(,)?) => {
        Rule { vendor: $vendor, signal: $signal, requires: &[$($test),+] }
    };
}
pub(super) use rule;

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
    /// An Akamai edge id in the first 16 KiB of a block page: Akamai's denials are a few KiB.
    BlockPageEdgeId,
    BodyAtMost(usize),
    TextAtMost(usize),
    NoForm,
}

pub(super) struct Page<'r> {
    status: u16,
    headers: &'r [Field],
    body: &'r [u8],
    html: OnceCell<bool>,
    found: OnceCell<Found>,
    visible: OnceCell<Visible>,
}

impl<'r> Page<'r> {
    pub(super) const fn new(status: u16, headers: &'r [Field], body: &'r [u8]) -> Self {
        Self {
            status,
            headers,
            body,
            html: OnceCell::new(),
            found: OnceCell::new(),
            visible: OnceCell::new(),
        }
    }

    /// The first of `walls` this page is.
    pub(super) fn wall<'w>(&self, walls: &'w [Wall]) -> Option<&'w Wall> {
        let scanned = self.refused() || self.looks_like_html();
        let found = if scanned { self.found().anywhere } else { 0 };
        let mut possible = walls
            .iter()
            .filter(|wall| wall.needs == 0 || wall.needs & found != 0);
        possible.find(|wall| self.passes(wall))
    }

    pub(super) fn passes(&self, wall: &Wall) -> bool {
        let searches = wall.searches.iter();
        let mut tests = wall.rule.requires.iter().zip(searches);
        tests.all(|(test, strings)| self.holds(*test, *strings))
    }

    /// Whether `test` holds; `strings` has the bit of each string the test searches for.
    fn holds(&self, test: Test, strings: u128) -> bool {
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
            Test::BlockPageMarker(_) => {
                !self.block_page_body().is_empty() && self.found().anywhere & strings != 0
            }
            Test::AnyPageMarker(_) => self.found_on_any_page() & strings != 0,
            Test::BlockPagePhrase(words) => {
                let body = self.block_page_body();
                let possible = || self.found().anywhere & strings == strings;
                (body.is_empty() || possible()) && contains_phrase_ci(body, words)
            }
            Test::BlockPageReference => {
                let body = self.block_page_body();
                !body.is_empty()
                    && self.found().anywhere & strings != 0
                    && has_reference_number(body)
            }
            Test::BlockPageEdgeId => {
                let body = self.block_page_body();
                has_edge_id(body.get(..SMALL_PAGE_BYTES).unwrap_or(body))
            }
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

    /// The strings the wall rules search for that the read part of the body holds: all of a
    /// refused page's, and the first 16 KiB of any other, the only part its rules look at.
    fn found(&self) -> Found {
        let body = self.marker_body();
        let search = || {
            let held = self.refused() || WALLS.may_hold(body);
            held.then(|| WALLS.find(body, SMALL_PAGE_BYTES))
        };
        *self.found.get_or_init(|| search().unwrap_or_default())
    }

    pub(super) fn marker_body(&self) -> &'r [u8] {
        let body = self.scanned_body();
        let early = body.get(..SMALL_PAGE_BYTES).unwrap_or(body);
        if self.refused() { body } else { early }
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

    /// Whether the page shows nothing but a request to turn JavaScript on: one of
    /// [`NO_SCRIPT_SHELLS`] in its first 16 KiB, and no visible text and no form, as x.com
    /// answers before its script renders anything, its words in a `<noscript>` beside a logo.
    /// A page that shows any text of its own is not a shell, whatever its `<noscript>` says.
    pub(super) fn only_asks_for_javascript(&self) -> bool {
        let body = self.scanned_body();
        let early = body.get(..SMALL_PAGE_BYTES).unwrap_or(body);
        let mut phrases = NO_SCRIPT_SHELLS.iter();
        phrases.any(|phrase| find_ci(early, phrase).is_some())
            && self.visible().text == 0
            && !self.visible().form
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

    pub(super) fn refused(&self) -> bool {
        self.status >= 400 || self.status == 202
    }

    /// The strings found in the part of the body any page is searched in: all of a refused
    /// page's, the first 16 KiB of an HTML page's, and none of any other.
    fn found_on_any_page(&self) -> u128 {
        if self.refused() {
            self.found().anywhere
        } else if self.looks_like_html() {
            self.found().early
        } else {
            0
        }
    }

    fn block_page_body(&self) -> &'r [u8] {
        let small_page = self.body.len() <= SMALL_PAGE_BYTES && self.looks_like_html();
        if self.refused() || small_page {
            self.scanned_body()
        } else {
            &[]
        }
    }
}
