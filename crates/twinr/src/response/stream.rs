use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::events::EventStream;
use super::{Answer, Body, MAX_DRAIN, content_encoding, next_within, values};
use crate::budget::{BodyBudget, Charged};
use crate::cache::{Cached, Filling, Storing};
use crate::decode::{Piece, Pieces, codings};
use crate::error::Error;
use crate::limiter::Slot;
use crate::network::{NetworkEvent, Track};
use crate::retry::Attempt;

/// How long a zstd body may be quiet before what its decoder holds back is asked for: long enough
/// that a download in full flow never pays for it, too short to notice in a live stream.
const QUIET: Duration = Duration::from_millis(20);

/// A response whose body is still arriving, from
/// [`RequestBuilder::stream`](crate::RequestBuilder::stream).
///
/// Nothing is read ahead of the caller but what flow control lets the server send: an HTTP/2
/// stream's window, or the socket's buffers over HTTP/1.1. A caller that stops reading stops the
/// server. Dropping the stream before its end cancels it: an HTTP/2 stream is reset with `CANCEL`
/// and its connection carries on, an HTTP/1.1 connection closes.
///
/// A session with a [`cache`](crate::SessionBuilder::cache) keeps the response once
/// [`chunk`](Self::chunk) returns `None`, and keeps nothing of one that is not read that far.
pub struct ResponseStream {
    /// The URL that answered: the request's, or the last redirect's.
    pub url: Url,
    /// The status code.
    pub status: u16,
    /// Header fields in the order received.
    pub headers: Vec<Field>,
    /// Every try the request made, redirects and repeats included, this response's last. Its
    /// `elapsed` ends at the response head and its `encoded_body_len` is `None`.
    pub attempts: Vec<Attempt>,
    /// How the session's [`cache`](crate::SessionBuilder::cache) served it; `None` when the server
    /// is sending it.
    pub cached: Option<Cached>,
    open: Option<Open>,
    track: Option<Track>,
    limits: Limits,
    arrived: usize,
    decoded: usize,
}

/// What a body holds until it ends.
struct Open {
    body: Body,
    pieces: Option<Pieces>,
    charged: Option<Charged>,
    budget: Option<BodyBudget>,
    filling: Option<Filling>,
    _slot: Slot,
}

/// How much a streamed body may take: as a `whole`, in one `part` of it, an event or what a coding
/// under another decodes to, and how long it may be `idle`.
#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) whole: Option<usize>,
    pub(crate) part: usize,
    pub(crate) idle: Duration,
}

impl ResponseStream {
    pub(crate) fn new(
        url: Url,
        answer: Answer,
        limits: Limits,
        (charged, slot, storing): (Option<Charged>, Slot, Option<Storing>),
    ) -> Result<Self, Error> {
        let codings = codings(&content_encoding(&answer.headers))?;
        let budget = charged.as_ref().and_then(Charged::budget);
        let filling = storing.map(|kept| Filling::new(kept, limits.part));
        let open = Open {
            body: answer.body,
            pieces: Pieces::new(&codings, limits.part),
            filling,
            budget,
            charged,
            _slot: slot,
        };
        Ok(Self {
            url,
            status: answer.status,
            headers: answer.headers,
            attempts: Vec::new(),
            cached: None,
            open: Some(open),
            track: None,
            limits,
            arrived: 0,
            decoded: 0,
        })
    }

    /// The first value of the header `name`, given in lowercase, if it is UTF-8.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        values(&self.headers, name).next()
    }

    /// The next bytes of the body with its content codings undone, as soon as any are there: never
    /// empty, at most 64 KiB of a compressed body, and `None` once it has ended or failed. Dropping
    /// the future loses nothing.
    ///
    /// # Errors
    ///
    /// [`Error::BodyIdleTimeout`] when nothing arrives in time, an HTTP/2 DATA frame counting once
    /// it is whole; [`Error::BodyTooLarge`] past the request's
    /// [`max_body_size`](crate::RequestBuilder::max_body_size), or when a coding under another
    /// decodes to more than the session's; [`Error::BodyBudgetExceeded`], [`Error::Decode`], and
    /// any connection error.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        let next = self.next().await;
        if let Ok(Some(chunk)) = &next {
            self.took(chunk.len());
            return next;
        }
        if let Some(track) = self.track.take() {
            track.ended(next.as_ref().map(drop).map_err(Some));
        }
        let filled = self.open.take().and_then(|open| open.filling);
        if let Some(filling) = filled.filter(|_| next.is_ok()) {
            filling.keep();
        }
        next
    }

    /// Reads the body as the events of a `text/event-stream`, whatever its status and
    /// `content-type` say: a browser's `EventSource` takes only a 200 of that type.
    #[must_use]
    pub fn events(self) -> EventStream {
        let limit = self.limits.part;
        EventStream::new(self, limit)
    }

    pub(crate) fn tracked(mut self, track: Track) -> Self {
        self.track = Some(track);
        self
    }

    fn took(&self, bytes: usize) {
        if let Some(track) = &self.track {
            track.tell(|id| NetworkEvent::Received { id, bytes });
        }
    }

    /// Cancels what is left of the body.
    pub(crate) fn fail(&mut self, error: &Error) {
        if let Some(track) = self.track.take() {
            track.ended(Err(Some(error)));
        }
        self.close();
    }

    pub(crate) fn close(&mut self) {
        self.open = None;
    }

    async fn next(&mut self) -> Result<Option<Bytes>, Error> {
        let Some(open) = &mut self.open else {
            return Ok(None);
        };
        if open.pieces.is_none() {
            return open.arrive(self.limits, &mut self.arrived).await;
        }
        let decoded = loop {
            match open.decode()? {
                Piece::Decoded(decoded) => break decoded,
                Piece::Starved => open.refill(self.limits, &mut self.arrived).await?,
                Piece::End => return open.finish(self.limits).await.map(|()| None),
            }
        };
        self.decoded = self.decoded.saturating_add(decoded.len());
        self.limits.check(self.decoded)?;
        let charge = open.budget.as_ref().map(BodyBudget::nothing);
        let decoded = match charge {
            Some(charge) => charge.retain(decoded)?,
            None => decoded,
        };
        Ok(Some(decoded))
    }
}

impl Open {
    async fn arrive(&mut self, limits: Limits, total: &mut usize) -> Result<Option<Bytes>, Error> {
        let arrived = self.receive(limits, total).await?;
        let filling = self.filling.take();
        self.filling = filling.and_then(|filling| filling.with(arrived.as_ref()));
        Ok(arrived)
    }

    /// The next bytes, counted in `total` and charged to the budget until their last handle drops.
    async fn receive(&mut self, limits: Limits, total: &mut usize) -> Result<Option<Bytes>, Error> {
        let next = match &mut self.body {
            Body::H2(body) => {
                let chunk = next_within(limits.idle, body.chunk()).await?;
                chunk.transpose().map_err(Error::H2)
            }
            Body::H1(body) => {
                let chunk = next_within(limits.idle, body.chunk()).await?;
                chunk.transpose().map_err(Error::H1)
            }
            Body::Kept(kept) => Ok(Some(std::mem::take(kept)).filter(|kept| !kept.is_empty())),
        };
        let Some(charged) = &self.charged else {
            return limits.count(next?, total);
        };
        let next = match next {
            Ok(next) => limits.count(next, total)?,
            Err(error) => return Err(charged.take().1.unwrap_or(error)),
        };
        let Some(chunk) = next else {
            return Ok(None);
        };
        if !matches!(self.body, Body::H2(_)) {
            charged.read(chunk.len())?;
        }
        charged.hand_over(chunk).map(Some)
    }

    fn decode(&mut self) -> Result<Piece, Error> {
        self.pieces.as_mut().map_or(Ok(Piece::End), Pieces::next)
    }

    /// Gives the decoder what arrives next, or asks for what it holds back when nothing does soon.
    async fn refill(&mut self, limits: Limits, total: &mut usize) -> Result<(), Error> {
        let holds_back = self.pieces.as_ref().is_some_and(Pieces::holds_back);
        let patience = if holds_back { QUIET } else { Duration::MAX };
        let arrived = tokio::time::timeout(patience, self.arrive(limits, total)).await;
        let arrived = arrived.ok().transpose()?;
        let Some(pieces) = &mut self.pieces else {
            return Ok(());
        };
        match arrived {
            Some(Some(chunk)) => pieces.feed(chunk),
            Some(None) => pieces.end(),
            None => pieces.flush(),
        }
        Ok(())
    }

    /// Reads to the end of a body whose last coding has ended, so its connection can be kept,
    /// unless too much follows.
    async fn finish(&mut self, limits: Limits) -> Result<(), Error> {
        let mut extra = 0;
        while extra <= MAX_DRAIN && self.arrive(limits, &mut extra).await?.is_some() {}
        Ok(())
    }
}

impl Limits {
    fn check(self, bytes: usize) -> Result<(), Error> {
        match self.whole {
            Some(limit) if bytes > limit => Err(Error::BodyTooLarge { limit }),
            _ => Ok(()),
        }
    }

    fn count(self, chunk: Option<Bytes>, total: &mut usize) -> Result<Option<Bytes>, Error> {
        *total = total.saturating_add(chunk.as_ref().map_or(0, Bytes::len));
        self.check(*total)?;
        Ok(chunk)
    }
}

impl fmt::Debug for ResponseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseStream")
            .field("url", &self.url)
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("attempts", &self.attempts)
            .field("cached", &self.cached)
            .field("open", &self.open.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
