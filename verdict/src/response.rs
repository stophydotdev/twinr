//! The response fields the classifier reads.

use crate::ascii::{contains_ci, starts_with_ci};
use crate::html::without_byte_order_mark;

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
    /// The first bytes of the decoded body, up to [`MAX_BODY_BYTES`]. It may end inside a UTF-8
    /// character. The classifier does not inflate: the caller removes any `Content-Encoding`
    /// first, because a body still compressed holds no marker to find.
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
            None => {
                without_byte_order_mark(self.body)
                    .iter()
                    .find(|byte| !byte.is_ascii_whitespace())
                    == Some(&b'<')
            }
        }
    }

    fn refused(&self) -> bool {
        self.status >= FIRST_ERROR || self.status == ACCEPTED
    }

    /// Where loose markers are searched. A failed response or a 202 is searched whatever it holds.
    /// A 200 is searched only when it is a small HTML page: interstitials are tiny, and a real
    /// page that mentions a vendor is not a wall.
    pub(crate) fn loose_body(&self) -> &'a [u8] {
        let small_page = self.body.len() <= SMALL_PAGE_BYTES && self.looks_like_html();
        if self.refused() || small_page {
            self.scanned_body()
        } else {
            &[]
        }
    }

    /// Where strong markers are searched: as for loose markers, but an HTML page of any size is
    /// searched through its first 16 KiB.
    pub(crate) fn strong_body(&self) -> &'a [u8] {
        if self.refused() {
            self.scanned_body()
        } else if self.looks_like_html() {
            self.body.get(..SMALL_PAGE_BYTES).unwrap_or(self.body)
        } else {
            &[]
        }
    }
}
