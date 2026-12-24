use std::future::poll_fn;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;

use super::Command;
use super::tunnel::Pipe;
use crate::Error;
use crate::frame::StreamId;

/// Writes a request's body while the request is out. Dropping it before the last byte resets the
/// stream with CANCEL.
#[derive(Debug)]
pub struct Upload {
    pipe: Arc<Pipe>,
    open: Option<(StreamId, mpsc::WeakUnboundedSender<Command>)>,
    ended: bool,
}

/// The other end of an [`Upload`], for [`Request::upload`](super::Request::upload).
#[derive(Clone, Debug)]
pub struct Uploading(pub(super) Arc<Closing>);

#[derive(Debug)]
pub(super) struct Closing(pub(super) Arc<Pipe>);

impl PartialEq for Uploading {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Uploading {}

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// A body to write as the peer takes it, and what its request carries for it.
#[must_use]
pub fn upload() -> (Upload, Uploading) {
    let pipe = Arc::<Pipe>::default();
    let writer = Upload {
        pipe: Arc::clone(&pipe),
        open: None,
        ended: false,
    };
    (writer, Uploading(Arc::new(Closing(pipe))))
}

impl Upload {
    /// Waits until the request's stream is open: before that nothing of it reached the peer.
    ///
    /// # Errors
    ///
    /// What ended the request first.
    pub async fn opened(&mut self) -> Result<(), Error> {
        if self.open.is_none() {
            self.open = Some(poll_fn(|cx| self.pipe.poll_open(cx)).await?);
        }
        Ok(())
    }

    /// Sends `bytes` once the bytes written before are out, and returns when these are too: in
    /// frames the connection writes next. `last` ends the body, with an empty DATA frame when
    /// `bytes` is empty; nothing may be written after.
    ///
    /// # Errors
    ///
    /// What ended the stream or the connection. The response may still have come: a server need
    /// not read a body to answer.
    pub async fn write(&mut self, bytes: Bytes, last: bool) -> Result<(), Error> {
        self.opened().await?;
        if bytes.is_empty() && !last {
            return Ok(());
        }
        let Some((stream_id, commands)) = &self.open else {
            return Err(Error::Closed);
        };
        let commands = commands.upgrade().ok_or(Error::Closed)?;
        self.pipe.unsent(bytes.len());
        let command = Command::Upload(*stream_id, bytes, last);
        commands.send(command).map_err(|_| Error::Closed)?;
        self.ended = last;
        poll_fn(|cx| self.pipe.poll_sent(cx)).await
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if let Some((stream_id, commands)) = self.open.take().filter(|_| !self.ended)
            && let Some(commands) = commands.upgrade()
        {
            commands.send(Command::Dropped(stream_id, None)).ok();
        }
    }
}
