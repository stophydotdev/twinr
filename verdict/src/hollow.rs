//! Hollow pages: a 200 HTML document with nothing a reader could see.

use crate::html::Visible;
use crate::response::Response;

const MAX_HOLLOW_BYTES: usize = 64 * 1024;
const OK: u16 = 200;

pub(crate) fn is_hollow(response: &Response<'_>) -> bool {
    response.status == OK
        && response.body.len() <= MAX_HOLLOW_BYTES
        && response.looks_like_html()
        && Visible::of(response.body).shows_nothing()
}
