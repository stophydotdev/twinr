//! The response fields the classifier reads.

use crate::ascii::{contains_ci, starts_with_ci};

/// The most body bytes the classifier reads. Anything past it is ignored.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

const SMALL_PAGE_BYTES: usize = 16 * 1024;
const ACCEPTED: u16 = 202;
const FIRST_ERROR: u16 = 400;

/// One response, as far as the classifier needs to see it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Response<'a> {
    /// The HTTP status code.
    pub status: u16,
    /// Header name and value pairs in wire order. Names match case-insensitively.
    pub headers: &'a [(&'a str, &'a str)],
    /// The names of the cookies this response set, without values.
    pub cookies: &'a [&'a str],
    /// The first bytes of the body, up to [`MAX_BODY_BYTES`]. It may end inside a UTF-8 character.
    pub body: &'a [u8],
}

impl<'a> Response<'a> {
    pub(crate) fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|(sent, _)| sent.eq_ignore_ascii_case(name))
            .map(|&(_, value)| value)
    }

    pub(crate) fn has_header_prefix(&self, prefix: &str) -> bool {
        self.headers
            .iter()
            .any(|(sent, _)| starts_with_ci(sent, prefix))
    }

    pub(crate) fn scanned_body(&self) -> &'a [u8] {
        self.body.get(..MAX_BODY_BYTES).unwrap_or(self.body)
    }

    pub(crate) fn looks_like_html(&self) -> bool {
        match self.header("content-type") {
            Some(kind) => contains_ci(kind.as_bytes(), b"html"),
            None => self.body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'<'),
        }
    }

    /// A failed response is searched whatever it holds. A 200 is searched only when it is a small
    /// HTML page: interstitials are tiny, and a real page that mentions a vendor is not a wall.
    pub(crate) fn body_may_be_a_wall(&self) -> bool {
        self.status >= FIRST_ERROR
            || self.status == ACCEPTED
            || (self.body.len() <= SMALL_PAGE_BYTES && self.looks_like_html())
    }
}
