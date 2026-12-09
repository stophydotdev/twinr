//! [`Response`]: the final response of a navigation, decoded and classified.

use std::borrow::Cow;
use std::io;
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use twinr_h2::{Body, Field};
use twinr_verdict::Verdict;
use url::Url;

use crate::decode::decode;
use crate::error::Error;

/// A body without a content coding up to this many bytes is classified on the async worker; a
/// larger one, or any with a coding to undo, whose decoded size is unknown until it is decoded,
/// on a blocking thread, so a big decode never stalls other connections.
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
    /// Reads `head`'s body, from `url`, up to `limit` bytes, then decodes and classifies it.
    pub(crate) async fn read(
        url: Url,
        head: twinr_h2::Response,
        limit: usize,
    ) -> Result<Self, Error> {
        let twinr_h2::Response {
            status,
            headers,
            body: mut stream,
        } = head;
        let raw = read_body(&mut stream, limit).await?;
        let codings = values(&headers, "content-encoding")
            .collect::<Vec<_>>()
            .join(",");
        let inline = raw.len() <= INLINE && codings.trim().is_empty();
        let finish = move || {
            let body = decode(raw, &codings, limit)?;
            let verdict = classify(status, &headers, &body);
            Ok(Self {
                url,
                status,
                headers,
                body,
                verdict,
            })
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
        self.headers
            .iter()
            .filter(|field| field.name == name)
            .find_map(|field| std::str::from_utf8(&field.value).ok())
    }

    /// The body as text, with invalid UTF-8 replaced.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

/// Reads `body` to its end, failing as soon as it passes `limit` bytes; dropping the body then
/// resets the stream.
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

fn values<'a>(headers: &'a [Field], name: &'a str) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |field| field.name == name)
        .filter_map(|field| std::str::from_utf8(&field.value).ok())
}

fn classify(status: u16, headers: &[Field], body: &[u8]) -> Verdict {
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .filter_map(|field| {
            let name = std::str::from_utf8(&field.name).ok()?;
            Some((name, std::str::from_utf8(&field.value).ok()?))
        })
        .collect();
    let cookies: Vec<&str> = values(headers, "set-cookie")
        .filter_map(|cookie| cookie.split('=').next())
        .map(str::trim)
        .collect();
    let response = twinr_verdict::Response {
        status,
        headers: &pairs,
        cookies: &cookies,
        body,
    };
    twinr_verdict::classify(&response, SystemTime::now())
}
