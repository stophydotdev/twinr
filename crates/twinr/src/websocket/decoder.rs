use bytes::{Buf, Bytes, BytesMut};

use super::deflate::Inflater;
use super::error::WebSocketError;
use super::frame::{Header, Opcode};
use super::{Closed, Message};

const BAD_TEXT: WebSocketError = WebSocketError::Protocol("Invalid UTF-8 in text frame");
const BAD_REASON: WebSocketError = WebSocketError::Protocol("Invalid UTF-8 in Close frame");
const BAD_CODE: WebSocketError = WebSocketError::Protocol("");

/// What a server's frames add up to.
#[derive(Debug)]
pub(crate) enum Event {
    Message(Message),
    Ping(Bytes),
    Close(Closed),
}

#[cfg(feature = "fuzzing")]
impl Event {
    pub(crate) fn message(self) -> Option<Message> {
        match self {
            Self::Message(message) => Some(message),
            Self::Ping(_) | Self::Close(_) => None,
        }
    }
}

/// Puts a server's messages together from its frames, none larger than `limit`.
pub(crate) struct Decoder {
    limit: usize,
    inflater: Option<Inflater>,
    partial: Option<Partial>,
    dropping: bool,
}

/// A message whose last frame has not come.
struct Partial {
    text: bool,
    compressed: bool,
    payload: Vec<u8>,
}

impl Decoder {
    pub(super) const fn new(limit: usize, inflater: Option<Inflater>) -> Self {
        Self {
            limit,
            inflater,
            partial: None,
            dropping: false,
        }
    }

    /// Drops every message from here on, whole or not, without decompressing it.
    pub(super) fn drop_messages(&mut self) {
        (self.partial, self.dropping) = (None, true);
    }

    /// Takes the next event off the front of `unread`, or `None` until more bytes come. A frame
    /// whose header announces too much is refused before its payload is read.
    pub(crate) fn next(&mut self, unread: &mut BytesMut) -> Result<Option<Event>, WebSocketError> {
        let mut event = None;
        while event.is_none()
            && let Some((header, payload)) = self.frame(unread)?
        {
            event = self.event(header, payload)?;
        }
        Ok(event)
    }

    fn event(&mut self, header: Header, payload: Bytes) -> Result<Option<Event>, WebSocketError> {
        Ok(match header.opcode {
            Opcode::Close => Some(Event::Close(closed(&payload)?)),
            Opcode::Ping => Some(Event::Ping(payload)),
            Opcode::Pong => None,
            Opcode::Continuation | Opcode::Text | Opcode::Binary if self.dropping => None,
            Opcode::Continuation | Opcode::Text | Opcode::Binary => {
                self.data(header, payload)?.map(Event::Message)
            }
        })
    }

    fn frame(&self, unread: &mut BytesMut) -> Result<Option<(Header, Bytes)>, WebSocketError> {
        let Some(header) = Header::read(unread, self.inflater.is_some())? else {
            return Ok(None);
        };
        let held = self.partial.as_ref().filter(|_| !header.is_control());
        let held = held.map_or(0, |partial| partial.payload.len());
        let length = usize::try_from(header.length).unwrap_or(usize::MAX);
        let limit = self.limit;
        if length > limit.saturating_sub(held) && !header.is_control() {
            return Err(WebSocketError::TooLarge { limit });
        }
        if unread.len() - header.head < length {
            return Ok(None);
        }
        unread.advance(header.head);
        Ok(Some((header, unread.split_to(length).freeze())))
    }

    fn data(&mut self, header: Header, payload: Bytes) -> Result<Option<Message>, WebSocketError> {
        let whole = match (self.partial.take(), header.opcode) {
            (None, Opcode::Continuation) => {
                return Err(WebSocketError::Protocol("Unexpected continuation"));
            }
            (None, opcode) => Partial {
                text: opcode == Opcode::Text,
                compressed: header.compressed,
                payload: payload.into(),
            },
            (Some(mut partial), Opcode::Continuation) => {
                partial.payload.extend_from_slice(&payload);
                partial
            }
            (Some(_), _) => {
                return Err(WebSocketError::Protocol("Previous data frame unfinished"));
            }
        };
        if !header.last {
            self.partial = Some(whole);
            return Ok(None);
        }
        let body = match (&mut self.inflater, whole.compressed) {
            (Some(inflater), true) => inflater.message(&whole.payload, self.limit)?,
            _ => whole.payload,
        };
        if !whole.text {
            return Ok(Some(Message::Binary(body.into())));
        }
        let text = String::from_utf8(body).map_err(|_| BAD_TEXT)?;
        Ok(Some(Message::Text(text)))
    }
}

/// What a close frame says. Chrome refuses only the codes that stand for a missing one.
fn closed(payload: &[u8]) -> Result<Closed, WebSocketError> {
    let Some((code, reason)) = payload.split_first_chunk() else {
        let empty = payload.is_empty().then(Closed::without_code);
        return empty.ok_or(BAD_CODE);
    };
    let code = u16::from_be_bytes(*code);
    if matches!(code, 1005 | 1006 | 1015) {
        return Err(BAD_CODE);
    }
    let reason = String::from_utf8(reason.to_vec()).map_err(|_| BAD_REASON)?;
    Ok(Closed { code, reason })
}
