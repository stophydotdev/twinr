use std::borrow::Cow;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::time::Instant;
use twinr_h2::Field;
use url::Url;

use crate::budget::{Charged, Reservation};
use crate::cache::{Cached, Storing};
use crate::decode::decode_charged;
use crate::error::Error;
use crate::http1;
use crate::retry::Attempt;

/// How much of a redirect's body is read, and for how long, to keep its connection: Chrome's
/// `HttpResponseBodyDrainer` limits.
const MAX_DRAIN: usize = 16 * 1024;
/// The most a body's buffer is sized ahead of what arrived, from its `content-length`: the peer
/// chooses that number, so past this the buffer grows only as bytes arrive.
const MAX_PRESIZE: usize = 1 << 20;
const DRAIN_WAIT: Duration = Duration::from_secs(5);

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
    /// Every try the navigation made, redirects and repeats included, this response's last.
    pub attempts: Vec<Attempt>,
    /// How the session's [`cache`](crate::SessionBuilder::cache) served it; `None` when the server
    /// sent it whole.
    pub cached: Option<Cached>,
}

impl Response {
    pub(crate) async fn read(
        url: Url,
        answer: Answer,
        (limit, idle): (usize, Duration),
        (charged, storing): (Option<Charged>, Option<Storing>),
    ) -> Result<(Self, usize), Error> {
        let Answer {
            status,
            headers,
            mut body,
        } = answer;
        let (read, reservation) = read_body(&mut body, (limit, idle), charged.as_ref()).await?;
        let mut response = Self {
            url,
            status,
            headers,
            body: read,
            attempts: Vec::new(),
            cached: None,
        };
        let codings = content_encoding(&response.headers);
        let encoded_len = response.body.len();
        let on_async_worker = codings.trim().is_empty();
        let abandoned = Abandoned::default();
        let given_up = Arc::clone(&abandoned.0);
        let finish = move || {
            let mut reservation = reservation;
            let mut charge = |decoded| hold_decoded(&given_up, reservation.as_mut(), decoded);
            let encoded = std::mem::take(&mut response.body);
            let decoded = decode_charged(encoded.clone(), &codings, limit, &mut charge)?;
            if let Some(storing) = storing {
                storing.whole(&encoded);
            }
            response.body = match reservation {
                Some(kept) => kept.retain(decoded)?,
                None => decoded,
            };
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
        values(&self.headers, name).next()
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
        values(&self.headers, name)
    }
}

/// The values of the header `name`, given in lowercase, that are UTF-8.
pub(crate) fn values<'a>(headers: &'a [Field], name: &str) -> impl Iterator<Item = &'a str> {
    let named = headers.iter().filter(move |field| field.name == name);
    named.filter_map(|field| std::str::from_utf8(&field.value).ok())
}

/// The content codings a response names, as one list.
fn content_encoding(headers: &[Field]) -> String {
    let named: Vec<&str> = values(headers, "content-encoding").collect();
    named.join(",")
}

/// Grows `reservation` to `decoded` bytes, unless the request gave up waiting: then it stops
/// the decoder.
fn hold_decoded(
    given_up: &AtomicBool,
    reservation: Option<&mut Reservation>,
    decoded: usize,
) -> Result<(), Error> {
    if given_up.load(Relaxed) {
        return Err(Error::Timeout);
    }
    match reservation {
        Some(held) if decoded > held.held() => held.grow_to(decoded),
        _ => Ok(()),
    }
}

/// Set once the request stops waiting for its body to decode, as it does when dropped at its
/// timeout: the decoder, on a blocking thread, then stops at its next step and gives back its
/// reservation instead of finishing a body nobody reads.
#[derive(Default)]
struct Abandoned(Arc<AtomicBool>);

impl Drop for Abandoned {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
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
    /// Whole, from the session's cache.
    Kept(Bytes),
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

impl Answer {
    /// Reads a redirect's body to its end when it is 16 KiB or less, as Chrome's drains one, so
    /// an HTTP/1.1 connection returns to the pool for the next hop and an HTTP/2 stream ends
    /// without a reset; it gives up after 5 seconds or at `deadline`. Any other body is dropped.
    pub(crate) async fn drain(self, deadline: Option<Instant>) {
        let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        let wait = left.map_or(DRAIN_WAIT, |left| left.min(DRAIN_WAIT));
        match self.body {
            Body::H1(body) => drop(tokio::time::timeout(wait, body.drain(MAX_DRAIN)).await),
            Body::H2(mut body) if self.declared_len().is_some_and(|len| len <= MAX_DRAIN) => {
                drop(tokio::time::timeout(wait, body.read_all()).await);
            }
            Body::H2(_) | Body::Kept(_) => {}
        }
    }

    fn declared_len(&self) -> Option<usize> {
        let field = self
            .headers
            .iter()
            .find(|field| field.name == "content-length")?;
        std::str::from_utf8(&field.value).ok()?.trim().parse().ok()
    }
}

/// Reads `body` and the reservation charged for it: an HTTP/2 body's grew by each payload as
/// the connection received it; an HTTP/1.1 body's is grown here by each chunk as it arrives,
/// never by what its framing promises, so a peer that announces 20 MiB and stalls holds none
/// of the budget. It fails once `idle` passes without a byte of the body arriving.
async fn read_body(
    body: &mut Body,
    (limit, idle): (usize, Duration),
    charged: Option<&Charged>,
) -> Result<(Bytes, Option<Reservation>), Error> {
    let body = match body {
        Body::H2(body) => {
            let read = h2_body(body, idle).await?;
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
        Body::Kept(kept) => return kept_body(std::mem::take(kept), limit, charged),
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
    let mut first: Option<Bytes> = None;
    let mut all = BytesMut::new();
    while let Some(chunk) = next_within(idle, body.chunk()).await? {
        let chunk = chunk.map_err(Error::H1)?;
        let read = first.as_ref().map_or(all.len(), Bytes::len);
        if chunk.len() > limit.saturating_sub(read) {
            return Err(Error::BodyTooLarge { limit });
        }
        hold(read + chunk.len())?;
        if first.is_none() && all.is_empty() {
            first = Some(chunk);
            continue;
        }
        if let Some(earlier) = first.take() {
            all.reserve(presize(left, earlier.len() + chunk.len()));
            all.extend_from_slice(&earlier);
        }
        all.extend_from_slice(&chunk);
    }
    Ok((first.unwrap_or_else(|| all.freeze()), reservation))
}

/// A body from the cache and what the budget is charged for it.
fn kept_body(
    kept: Bytes,
    limit: usize,
    charged: Option<&Charged>,
) -> Result<(Bytes, Option<Reservation>), Error> {
    if kept.len() > limit {
        return Err(Error::BodyTooLarge { limit });
    }
    let mut reservation = charged.and_then(|charged| charged.take().0);
    if let Some(charge) = &mut reservation {
        charge.grow_to(kept.len())?;
    }
    Ok((kept, reservation))
}

/// A buffered HTTP/2 body whole, unless `idle` passes without a byte of it arriving.
async fn h2_body(
    body: &mut twinr_h2::Body,
    idle: Duration,
) -> Result<Result<Bytes, twinr_h2::Error>, Error> {
    body.read_all_within(idle)
        .await
        .ok_or(Error::BodyIdleTimeout(idle))
}

async fn next_within<T>(idle: Duration, next: impl Future<Output = T>) -> Result<T, Error> {
    let waited = tokio::time::timeout(idle, next).await;
    waited.map_err(|_| Error::BodyIdleTimeout(idle))
}

/// The buffer a body that came in pieces starts with once `held` bytes arrived: its declared
/// length when it has one, but never more than [`MAX_PRESIZE`] past what is held.
fn presize(known: Option<usize>, held: usize) -> usize {
    known
        .unwrap_or_default()
        .min(held.saturating_add(MAX_PRESIZE))
        .max(held)
}

mod events;
mod outcome;
mod stream;
#[cfg(feature = "fuzzing")]
pub(crate) use events::Parser as EventParser;
pub use events::{EventStream, ServerEvent};
pub(crate) use stream::Limits as StreamLimits;
pub use stream::ResponseStream;

#[cfg(test)]
mod tests {
    use super::{MAX_PRESIZE, presize};

    #[test]
    fn a_declared_length_sizes_the_buffer_at_most_a_mebibyte_ahead() {
        assert_eq!(presize(Some(4 << 30), 2), 2 + MAX_PRESIZE);
        assert_eq!(presize(Some(500), 2), 500);
        assert_eq!(presize(None, 2), 2);
        assert_eq!(presize(Some(1), 2), 2);
    }
}
