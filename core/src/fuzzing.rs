//! Entry points for the fuzz targets in `fuzz/`, built only with the `fuzzing` feature. They
//! reach parsers a hostile server feeds, which the public API keeps behind a session.

use std::time::SystemTime;

use bytes::Bytes;
use url::Url;

use crate::cookies::{Context, Jar};
use crate::{Cookie, Error, Field};

/// Undoes `content_encoding` on `body`, refusing any layer that decodes past `limit` bytes.
///
/// # Errors
///
/// When a layer is malformed or decodes past `limit`.
pub fn decode(body: Bytes, content_encoding: &str, limit: usize) -> Result<Bytes, Error> {
    crate::decode::decode(body, content_encoding, limit)
}

/// What a jar made of the `set-cookie` lines a response from `url` carried.
#[derive(Debug)]
pub struct Remembered {
    /// The `cookie` header a same-site navigation back to `url` would send.
    pub header: Option<String>,
    /// Every unexpired cookie the jar kept.
    pub cookies: Vec<Cookie>,
}

/// Feeds `set_cookie` lines from a response from `url` into an empty jar.
#[must_use]
pub fn remember(url: &Url, set_cookie: &[&[u8]]) -> Remembered {
    let now = SystemTime::now();
    let jar = Jar::default();
    let headers: Vec<Field> = set_cookie
        .iter()
        .map(|line| Field::new("set-cookie", Bytes::copy_from_slice(line)))
        .collect();
    jar.remember(url, &headers, now);
    let context = Context {
        same_site: true,
        safe: true,
    };
    Remembered {
        header: jar.header(url, context, now),
        cookies: jar.export(),
    }
}

/// Imports `cookies` into an empty jar, as [`crate::Session::import_cookies`] does, and exports
/// what it kept.
///
/// # Errors
///
/// When a cookie breaks a rule the jar enforces.
pub fn import(cookies: Vec<Cookie>) -> Result<Vec<Cookie>, Error> {
    let jar = Jar::default();
    jar.import(cookies)?;
    Ok(jar.export())
}
