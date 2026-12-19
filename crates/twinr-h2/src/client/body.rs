use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::Command;
use super::slot;
use crate::frame::StreamId;
use crate::{Error, Field};

/// A response head, its body still streaming.
#[derive(Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Header fields in the order received, without `:status`.
    pub headers: Vec<Field>,
    /// The body.
    pub body: Body,
}

pub(super) enum BodyEvent {
    Data(Bytes),
    End(Option<Vec<Field>>),
    Failed(Error),
}

#[derive(Debug)]
pub(super) struct Whole {
    pub(super) body: Bytes,
    pub(super) trailers: Option<Vec<Field>>,
}

#[derive(Debug)]
pub(super) enum Events {
    Streaming(mpsc::UnboundedReceiver<BodyEvent>),
    Buffered(slot::Receiver<Result<Whole, Error>>),
}

/// A response body, arriving chunk by chunk, or whole from [`Client::send_buffered`].
///
/// Reading a streamed chunk gives its bytes back to the flow-control windows, so a body nobody
/// reads stops the peer once the windows fill. Dropping an unfinished body resets the stream
/// with CANCEL and gives back whatever arrived unread.
///
/// [`Client::send_buffered`]: super::Client::send_buffered
#[derive(Debug)]
pub struct Body {
    pub(super) stream_id: StreamId,
    pub(super) events: Option<Events>,
    pub(super) commands: mpsc::UnboundedSender<Command>,
    pub(super) trailers: Option<Vec<Field>>,
}

impl Body {
    /// The next chunk: `None` once the body has ended. A buffered body is one chunk.
    pub async fn chunk(&mut self) -> Option<Result<Bytes, Error>> {
        let ended = match self.events.as_mut()? {
            Events::Streaming(events) => match events.recv().await {
                Some(BodyEvent::Data(chunk)) => {
                    let release = Command::Release(self.stream_id, chunk.len());
                    self.commands.send(release).ok();
                    return Some(Ok(chunk));
                }
                Some(BodyEvent::End(trailers)) => {
                    self.trailers = trailers;
                    None
                }
                Some(BodyEvent::Failed(error)) => Some(Err(error)),
                None => Some(Err(Error::Closed)),
            },
            Events::Buffered(whole) => match whole.await {
                Ok(Ok(Whole { body, trailers })) => {
                    self.trailers = trailers;
                    (!body.is_empty()).then_some(Ok(body))
                }
                Ok(Err(error)) => Some(Err(error)),
                Err(_) => Some(Err(Error::Closed)),
            },
        };
        self.events = None;
        ended
    }

    /// Reads the rest of the body into one buffer, copying only when it came in pieces.
    ///
    /// # Errors
    ///
    /// Whatever ended the stream before its end.
    pub async fn read_all(&mut self) -> Result<Bytes, Error> {
        let Some(first) = self.chunk().await.transpose()? else {
            return Ok(Bytes::new());
        };
        let Some(second) = self.chunk().await.transpose()? else {
            return Ok(first);
        };
        let mut all = BytesMut::from(first);
        all.extend_from_slice(&second);
        while let Some(chunk) = self.chunk().await {
            all.extend_from_slice(&chunk?);
        }
        Ok(all.freeze())
    }

    /// How many bytes of a buffered body have arrived so far, before it is handed over whole;
    /// always 0 for a streamed body, whose chunks [`chunk`](Self::chunk) hands over as they come.
    /// A caller waiting on [`read_all`](Self::read_all) can tell a slow body from a stalled one.
    #[must_use]
    pub fn arrived(&self) -> usize {
        match &self.events {
            Some(Events::Buffered(whole)) => whole.arrived(),
            Some(Events::Streaming(_)) | None => 0,
        }
    }

    /// The trailers, once the body has ended with some.
    #[must_use]
    pub fn trailers(&self) -> Option<&[Field]> {
        self.trailers.as_deref()
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some(events) = self.events.take() {
            let unread = match events {
                Events::Streaming(events) => Some(events),
                Events::Buffered(_) => None,
            };
            self.commands
                .send(Command::Dropped(self.stream_id, unread))
                .ok();
        }
    }
}
