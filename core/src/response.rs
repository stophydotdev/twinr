//! [`Response`]: the final response of a navigation, decoded and classified.

use std::borrow::Cow;
use std::io;
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use twinr_h2::{Body, Field};
use url::Url;

use crate::decode::decode;
use crate::error::Error;
use crate::verdict::{self, Verdict};

/// A body up to this many bytes with no content coding is classified on the async worker; any
/// other on a blocking thread, since its decoded size is unknown and a big decode would stall
/// other connections.
const INLINE: usize = 64 * 1024;

/// The response a navigation ended on, after every redirect.
#[derive(Clone, Debug)]
pub struct Response {
    /// The URL that answered: the request's, or the last redirect's.
    pub url: Url,
    /// The status code.
    pub status: u16,
    /// Header fields in the order received.
    pub headers: Vec<Field>,
    /// The body with its content codings undone.
    pub body: Bytes,
    /// Whether the response is a wall, a throttle or an empty shell. It reports; what to do next
    /// is the caller's call.
    pub verdict: Verdict,
}

impl Response {
    /// Reads `head`'s body, from `url`, failing as soon as it passes `limit` bytes, then decodes
    /// and classifies it. Dropping the body on failure resets the stream.
    pub(crate) async fn read(
        url: Url,
        head: twinr_h2::Response,
        limit: usize,
    ) -> Result<Self, Error> {
        let twinr_h2::Response {
            status,
            headers,
            mut body,
        } = head;
        let mut response = Self {
            url,
            status,
            headers,
            body: read_body(&mut body, limit).await?,
            verdict: Verdict::Ok,
        };
        let codings = response
            .values("content-encoding")
            .collect::<Vec<_>>()
            .join(",");
        let inline = response.body.len() <= INLINE && codings.trim().is_empty();
        let finish = move || {
            response.body = decode(std::mem::take(&mut response.body), &codings, limit)?;
            response.verdict = verdict::classify(&response, SystemTime::now());
            Ok(response)
        };
        if inline {
            return finish();
        }
        tokio::task::spawn_blocking(finish)
            .await
            .map_err(|failed| Error::Io(io::Error::other(failed)))?
    }

    /// The first value of the header `name`, given in lowercase, if it is UTF-8.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut named = self.headers.iter().filter(|field| field.name == name);
        named.find_map(|field| std::str::from_utf8(&field.value).ok())
    }

    /// The body as text, with invalid UTF-8 replaced.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// Every UTF-8 value of the header `name`, in order.
    pub(crate) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |field| field.name == name)
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
    }
}

/// Reads `body` to its end, failing as soon as it passes `limit` bytes.
async fn read_body(body: &mut Body, limit: usize) -> Result<Bytes, Error> {
    let mut all = BytesMut::new();
    while let Some(chunk) = body.chunk().await {
        let chunk = chunk.map_err(Error::H2)?;
        if chunk.len() > limit.saturating_sub(all.len()) {
            return Err(Error::BodyTooLarge { limit });
        }
        all.extend_from_slice(&chunk);
    }
    Ok(all.freeze())
}
