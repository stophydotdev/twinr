use std::borrow::Cow;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use twinr_h2::Field;
use url::Url;

use crate::budget::{Charged, Reservation};
use crate::decode::decode_charged;
use crate::error::Error;
use crate::http1;
use crate::retry::Attempt;
use crate::verdict::{self, Verdict};

const MAX_BODY_ON_ASYNC_WORKER: usize = 64 * 1024;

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
    /// Whether the response is a wall, a refusal, a throttle or an empty shell.
    pub verdict: Verdict,
    /// Every try the navigation made, redirects and repeats included, this response's last.
    pub attempts: Vec<Attempt>,
}

impl Response {
    pub(crate) async fn read(
        url: Url,
        answer: Answer,
        limit: usize,
        charged: Option<Charged>,
    ) -> Result<(Self, usize), Error> {
        let Answer {
            status,
            headers,
            mut body,
        } = answer;
        let (read, reservation) = read_body(&mut body, limit, charged.as_ref()).await?;
        let mut response = Self {
            url,
            status,
            headers,
            body: read,
            verdict: Verdict::Ok,
            attempts: Vec::new(),
        };
        let codings = response
            .values("content-encoding")
            .collect::<Vec<_>>()
            .join(",");
        let encoded_len = response.body.len();
        let on_async_worker = encoded_len <= MAX_BODY_ON_ASYNC_WORKER && codings.trim().is_empty();
        let finish = move || {
            let mut reservation = reservation;
            let mut charge = |decoded: usize| match reservation.as_mut() {
                Some(held) if decoded > held.held() => held.grow_to(decoded),
                _ => Ok(()),
            };
            let encoded = std::mem::take(&mut response.body);
            let decoded = decode_charged(encoded, &codings, limit, &mut charge)?;
            response.body = match reservation {
                Some(kept) => kept.retain(decoded)?,
                None => decoded,
            };
            let now = SystemTime::now();
            response.verdict =
                verdict::classify(response.status, &response.headers, &response.body, now);
            Ok((response, encoded_len))
        };
        if on_async_worker {
            return finish();
        }
        let pending = Arc::new(Mutex::new(Some(finish)));
        let queued = Arc::downgrade(&pending);
        tokio::task::spawn_blocking(move || {
            let job = queued.upgrade().ok_or(Error::Timeout)?;
            let run = job.lock().unwrap_or_else(PoisonError::into_inner).take();
            run.ok_or(Error::Timeout)?()
        })
        .await
        .map_err(|failed| Error::Io(io::Error::other(failed)))?
    }

    /// The first value of the header `name`, given in lowercase, if it is UTF-8.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut named = self.headers.iter().filter(|field| field.name == name);
        named.find_map(|field| std::str::from_utf8(&field.value).ok())
    }

    /// The body as text, decoded as Chrome decodes a page: by its byte order mark, then the
    /// `charset` of `content-type`, then a `<meta charset>` in its first 1,024 bytes, else as
    /// UTF-8. Bytes the encoding cannot map become U+FFFD.
    #[must_use]
    pub fn text(&self) -> Cow<'_, str> {
        crate::charset::decode(self.header("content-type"), &self.body)
    }

    /// The WHATWG name of the encoding [`text`](Self::text) decodes the body with, such as
    /// `UTF-8` or `Shift_JIS`.
    #[must_use]
    pub fn charset(&self) -> &'static str {
        crate::charset::encoding(self.header("content-type"), &self.body).name()
    }

    pub(crate) fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |field| field.name == name)
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
    }
}

/// A response head and its body still to read, over either protocol.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Vec<Field>,
    pub(crate) body: Body,
}

/// A body still on its connection.
pub(crate) enum Body {
    H2(twinr_h2::Body),
    H1(http1::Body),
}

impl From<twinr_h2::Response> for Answer {
    fn from(response: twinr_h2::Response) -> Self {
        Self {
            status: response.status,
            headers: response.headers,
            body: Body::H2(response.body),
        }
    }
}

/// Reads `body` and the reservation charged for it: an HTTP/2 body's grew by each payload as
/// the connection received it; an HTTP/1.1 body's is grown here by what its framing says is
/// coming, then by each chunk past that, so a `HEAD`, 204 or 304 is charged nothing.
async fn read_body(
    body: &mut Body,
    limit: usize,
    charged: Option<&Charged>,
) -> Result<(Bytes, Option<Reservation>), Error> {
    let body = match body {
        Body::H2(body) => {
            let read = body.read_all().await;
            let (reservation, refused) = charged.map_or_else(Default::default, Charged::take);
            if let Some(refused) = refused {
                return Err(refused);
            }
            if let Err(twinr_h2::Error::BodyTooLarge(_)) = read {
                return Err(Error::BodyTooLarge { limit });
            }
            return Ok((read.map_err(Error::H2)?, reservation));
        }
        Body::H1(body) => body,
    };
    let mut reservation = charged.and_then(|charged| charged.take().0);
    let mut hold = |bytes: usize| match reservation.as_mut() {
        Some(charge) if bytes > charge.held() => charge.grow_to(bytes),
        _ => Ok(()),
    };
    let left = body
        .length_left()
        .map(|left| usize::try_from(left).unwrap_or(usize::MAX));
    if left.is_some_and(|left| left > limit) {
        return Err(Error::BodyTooLarge { limit });
    }
    hold(left.unwrap_or_default())?;
    let mut all = BytesMut::new();
    while let Some(chunk) = body.chunk().await {
        let chunk = chunk.map_err(Error::H1)?;
        if chunk.len() > limit.saturating_sub(all.len()) {
            return Err(Error::BodyTooLarge { limit });
        }
        hold(all.len() + chunk.len())?;
        all.extend_from_slice(&chunk);
    }
    Ok((all.freeze(), reservation))
}
