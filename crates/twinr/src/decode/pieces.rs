use std::io::{self, BufRead, ErrorKind, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use bytes::{Buf, Bytes};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::layers::{Layers, layers};
use super::{Coding, refused};
use crate::error::Error;

/// The most decoded bytes one piece holds, so a body that expands a thousandfold is still
/// handed over in steps its reader sets the pace of.
const MAX_PIECE: u64 = 64 * 1024;

/// A body decoded as it arrives: fed what came, it gives back what that decodes to.
pub(crate) struct Pieces {
    input: Option<UnboundedSender<Bytes>>,
    layers: Layers,
    flush: Arc<AtomicBool>,
    holds_back: bool,
    fed: bool,
    failed: Option<Error>,
}

pub(crate) enum Piece {
    Decoded(Bytes),
    /// Nothing more until it is fed.
    Starved,
    End,
}

impl Pieces {
    /// A decoder for `codings`, or `None` without any; each coding but the last to be undone may
    /// decode to at most `limit` bytes.
    pub(crate) fn new(codings: &[Coding], limit: usize) -> Option<Self> {
        let (input, waiting) = unbounded_channel();
        let flush = Arc::new(AtomicBool::new(false));
        let feed = Feed {
            waiting,
            current: Bytes::new(),
        };
        Some(Self {
            input: Some(input),
            layers: layers(codings, feed, (limit, &flush))?,
            flush,
            holds_back: codings.contains(&Coding::Zstd),
            fed: false,
            failed: None,
        })
    }

    pub(crate) fn feed(&mut self, arrived: Bytes) {
        self.fed = true;
        self.flush.store(false, Relaxed);
        if let Some(input) = &self.input {
            input.send(arrived).ok();
        }
    }

    /// The body has ended.
    pub(crate) fn end(&mut self) {
        self.input = None;
    }

    /// Whether [`flush`](Self::flush) may bring out more of what was fed.
    pub(crate) fn holds_back(&self) -> bool {
        self.holds_back && self.fed && !self.flush.load(Relaxed)
    }

    pub(crate) fn flush(&self) {
        self.flush.store(true, Relaxed);
    }

    pub(crate) fn next(&mut self) -> Result<Piece, Error> {
        if let Some(failed) = self.failed.take() {
            return Err(failed);
        }
        match (self.fed, self.input.is_some()) {
            (false, true) => return Ok(Piece::Starved),
            (false, false) => return Ok(Piece::End),
            (true, _) => {}
        }
        let mut out = Vec::new();
        let read = (&mut self.layers).take(MAX_PIECE).read_to_end(&mut out);
        let starved = match read {
            Ok(_) => false,
            Err(error) if error.kind() == ErrorKind::WouldBlock => true,
            Err(error) if out.is_empty() => return Err(refused(error)),
            Err(error) => {
                self.failed = Some(refused(error));
                false
            }
        };
        Ok(match (out.is_empty(), starved) {
            (false, _) => Piece::Decoded(out.into()),
            (true, true) => Piece::Starved,
            (true, false) => Piece::End,
        })
    }
}

/// What was fed so far: once read, it blocks until more comes or the body ends.
struct Feed {
    waiting: UnboundedReceiver<Bytes>,
    current: Bytes,
}

impl BufRead for Feed {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.current.is_empty() {
            match self.waiting.try_recv() {
                Ok(next) => self.current = next,
                Err(TryRecvError::Empty) => return Err(ErrorKind::WouldBlock.into()),
                Err(TryRecvError::Disconnected) => break,
            }
        }
        Ok(&self.current)
    }

    fn consume(&mut self, read: usize) {
        self.current.advance(read);
    }
}

impl Read for Feed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.fill_buf()?.read(buf)?;
        self.consume(read);
        Ok(read)
    }
}

#[cfg(test)]
mod tests;
