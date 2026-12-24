use std::time::Duration;

use bytes::{Buf, Bytes};

use super::stream::ResponseStream;
use crate::error::Error;

/// One event of a `text/event-stream`, as a page's `EventSource` would dispatch it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerEvent {
    /// The event's type: `message` unless an `event` field names another.
    pub event: String,
    /// Its `data` lines, joined by line feeds.
    pub data: String,
    /// The last `id` the stream set, by this event or an earlier one; empty before any.
    pub id: String,
}

/// The events of a [`ResponseStream`], from [`ResponseStream::events`], read as the HTML standard
/// has `EventSource` read them. It never reconnects: a caller that wants to sends a new request
/// with [`last_event_id`](Self::last_event_id) as its `last-event-id` header, after the
/// [`retry`](Self::retry) time.
#[derive(Debug)]
pub struct EventStream {
    stream: ResponseStream,
    unread: Bytes,
    parser: Parser,
}

impl EventStream {
    pub(super) fn new(stream: ResponseStream, limit: usize) -> Self {
        Self {
            stream,
            unread: Bytes::new(),
            parser: Parser::new(limit),
        }
    }

    /// The next event, or `None` once the stream has ended; an event cut short by the end is
    /// dropped, as a browser drops it. Dropping the future loses nothing.
    ///
    /// # Errors
    ///
    /// What [`ResponseStream::chunk`] fails with, such as [`Error::BodyIdleTimeout`] when the
    /// server sends nothing, comments included, for that long; [`Error::BodyTooLarge`] for a line
    /// or an event's data longer than the request's
    /// [`max_body_size`](crate::RequestBuilder::max_body_size), or else the session's. Nothing
    /// follows an error.
    pub async fn next(&mut self) -> Result<Option<ServerEvent>, Error> {
        let mut event = self.parse()?;
        while event.is_none() && self.arrive().await? {
            event = self.parse()?;
        }
        Ok(event)
    }

    fn parse(&mut self) -> Result<Option<ServerEvent>, Error> {
        let parsed = self.parser.next(&mut self.unread);
        if let Err(error) = &parsed {
            self.stream.fail(error);
            self.unread.clear();
        }
        parsed
    }

    /// Waits for more of the stream; `false` once it has ended.
    async fn arrive(&mut self) -> Result<bool, Error> {
        self.unread = Bytes::new();
        let chunk = self.stream.chunk().await?;
        let arrived = chunk.is_some();
        self.unread = chunk.unwrap_or_default();
        Ok(arrived)
    }

    /// How long the server last asked to wait before reconnecting, with a `retry` field.
    #[must_use]
    pub const fn retry(&self) -> Option<Duration> {
        self.parser.retry
    }

    /// The last event ID, which a reconnecting browser sends as `last-event-id`; empty before any.
    #[must_use]
    pub fn last_event_id(&self) -> &str {
        &self.parser.last_id
    }

    /// The response the events come from, for its status and headers.
    #[must_use]
    pub const fn response(&self) -> &ResponseStream {
        &self.stream
    }
}

/// The HTML standard's event stream interpretation, fed in pieces cut anywhere.
#[derive(Debug)]
pub(crate) struct Parser {
    /// The most bytes one line, or one event's data, may take.
    limit: usize,
    line: Vec<u8>,
    first: bool,
    /// The last line ended in CR, so an LF right after it belongs to that end.
    after_cr: bool,
    event: String,
    data: String,
    /// What the next blank line makes the last event ID.
    id: String,
    last_id: String,
    retry: Option<Duration>,
}

impl Parser {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            limit,
            line: Vec::new(),
            first: true,
            after_cr: false,
            event: String::new(),
            data: String::new(),
            id: String::new(),
            last_id: String::new(),
            retry: None,
        }
    }

    /// Takes lines off `unread` until one completes an event, or all of it is read.
    pub(crate) fn next(&mut self, unread: &mut Bytes) -> Result<Option<ServerEvent>, Error> {
        let mut event = None;
        while event.is_none() && !unread.is_empty() {
            event = self.read_line(unread)?;
        }
        Ok(event)
    }

    /// Takes the rest of a line off `unread`, or as much of it as is there.
    fn read_line(&mut self, unread: &mut Bytes) -> Result<Option<ServerEvent>, Error> {
        if std::mem::take(&mut self.after_cr) && unread.first() == Some(&b'\n') {
            unread.advance(1);
            return Ok(None);
        }
        let end = unread.iter().position(|byte| matches!(byte, b'\r' | b'\n'));
        let taken = end.unwrap_or(unread.len());
        self.fits(self.line.len(), taken)?;
        self.line.extend_from_slice(&unread.split_to(taken));
        if end.is_none() {
            return Ok(None);
        }
        self.after_cr = unread.first() == Some(&b'\r');
        unread.advance(1);
        self.end_line()
    }

    fn fits(&self, held: usize, more: usize) -> Result<(), Error> {
        let limit = self.limit;
        if more > limit.saturating_sub(held) {
            return Err(Error::BodyTooLarge { limit });
        }
        Ok(())
    }

    fn end_line(&mut self) -> Result<Option<ServerEvent>, Error> {
        let whole = std::mem::take(&mut self.line);
        let mut line = whole.as_slice();
        if std::mem::take(&mut self.first) {
            line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
        }
        if line.is_empty() {
            return Ok(self.dispatch());
        }
        let colon = line.iter().position(|byte| *byte == b':');
        let (name, value) = line.split_at(colon.unwrap_or(line.len()));
        let value = value.strip_prefix(b":").unwrap_or(value);
        let value = value.strip_prefix(b" ").unwrap_or(value);
        self.field(name, &String::from_utf8_lossy(value))?;
        Ok(None)
    }

    fn field(&mut self, name: &[u8], value: &str) -> Result<(), Error> {
        match name {
            b"event" => value.clone_into(&mut self.event),
            b"data" => {
                self.fits(self.data.len(), value.len() + 1)?;
                self.data.push_str(value);
                self.data.push('\n');
            }
            b"id" if !value.contains('\0') => value.clone_into(&mut self.id),
            b"retry" if value.bytes().all(|byte| byte.is_ascii_digit()) => {
                let asked = value.parse().ok().map(Duration::from_millis);
                self.retry = asked.or(self.retry);
            }
            _ => {}
        }
        Ok(())
    }

    /// Ends an event at a blank line. One without data dispatches nothing, but its ID counts.
    fn dispatch(&mut self) -> Option<ServerEvent> {
        self.last_id.clone_from(&self.id);
        let (event, mut data) = (
            std::mem::take(&mut self.event),
            std::mem::take(&mut self.data),
        );
        data.pop()?;
        Some(ServerEvent {
            event: if event.is_empty() {
                "message".to_owned()
            } else {
                event
            },
            data,
            id: self.last_id.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
