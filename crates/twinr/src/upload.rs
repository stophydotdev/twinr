use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::Error;
use crate::http1::{Body, Conn, Head, Park};
use crate::request::RequestBuilder;
use crate::subresource::{Kind, Subresource};

/// How much of an upload is held at a time.
const CHUNK: usize = 64 * 1024;

type Source = Pin<Box<dyn AsyncRead + Send>>;

/// A body read once, while it is sent.
#[derive(Clone)]
pub(crate) struct Upload {
    source: Arc<Mutex<Option<Source>>>,
    pub(crate) len: Option<u64>,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upload")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

struct Reading {
    source: Source,
    left: Option<u64>,
}

impl Reading {
    async fn chunk(&mut self) -> Result<(Bytes, bool), Error> {
        let mut chunk = BytesMut::with_capacity(CHUNK);
        let most = self.left.unwrap_or(u64::MAX);
        let mut within = (&mut self.source).take(most);
        let read = within.read_buf(&mut chunk).await.map_err(Error::Upload)?;
        let Some(left) = &mut self.left else {
            return Ok((chunk.freeze(), read == 0));
        };
        if read == 0 {
            let short = "the body ended before the length it was given";
            let short = io::Error::new(io::ErrorKind::UnexpectedEof, short);
            return Err(Error::Upload(short));
        }
        *left = left.saturating_sub(u64::try_from(read).unwrap_or(u64::MAX));
        Ok((chunk.freeze(), *left == 0))
    }
}

impl Upload {
    pub(crate) fn is_spent(&self) -> bool {
        let source = self.source.lock();
        source.unwrap_or_else(PoisonError::into_inner).is_none()
    }

    pub(crate) fn check(&self, method: &str, sent: Option<&Subresource>) -> Result<(), Error> {
        let fetch = sent.filter(|sent| matches!(sent.kind, Kind::Fetch(_)));
        let reason = if matches!(method, "GET" | "HEAD") {
            "GET and HEAD send no body"
        } else if self.len.is_none() && fetch.is_none_or(|fetch| fetch.no_cors) {
            "only a page's fetch, and one with CORS, uploads a body of unknown length"
        } else {
            return Ok(());
        };
        Err(Error::Conflict(reason.to_owned()))
    }

    fn read(&self) -> Result<Reading, Error> {
        let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
        let source = source.take().ok_or(Error::UploadSpent)?;
        let left = self.len;
        Ok(Reading { source, left })
    }

    /// Writes the body beside `answering`, whose answer waits until all of it is out, as Chrome's
    /// does, or until the server takes no more.
    pub(crate) async fn beside<T>(
        &self,
        writer: twinr_h2::Upload,
        answering: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        let (answer, ()) = tokio::try_join!(answering, self.write_to(writer))?;
        Ok(answer)
    }

    /// Sends `head` and the body, then reads the answer. A server that takes no more may have
    /// answered already, as with a `413`: that answer is read, and its connection not kept.
    pub(crate) async fn over_http1(
        &self,
        mut conn: Conn,
        (head, park): (&[u8], Park),
    ) -> Result<(Head, Body), Error> {
        let mut reading = self.read()?;
        let mut sent = conn.send(head).await;
        let mut ended = false;
        while !ended && sent.is_ok() {
            let (chunk, last) = reading.chunk().await?;
            sent = conn.send(&chunk).await;
            ended = last;
        }
        match sent {
            Ok(()) => conn.answer(park, false).await.map_err(Error::H1),
            Err(refused) => {
                let early = conn.answer(Box::new(drop), false).await;
                early.map_err(|_| Error::H1(refused))
            }
        }
    }

    async fn write_to(&self, mut writer: twinr_h2::Upload) -> Result<(), Error> {
        if writer.opened().await.is_err() {
            return Ok(());
        }
        let mut reading = self.read()?;
        let mut ended = false;
        while !ended {
            let (chunk, last) = reading.chunk().await?;
            ended = writer.write(chunk, last).await.is_err() || last;
        }
        Ok(())
    }
}

impl RequestBuilder {
    /// Sends what `source` yields as the body while it is read, holding at most 64 KiB of it, in
    /// place of a [`body`](Self::body): for a large file. It waits for the server as the
    /// connection's flow control has it, and the response comes once all of it is out.
    ///
    /// `len` is its length, sent as `content-length`; what `source` yields past it is not read.
    /// Without one, only a [`Tab::fetch`](crate::Tab::fetch) may send it and only over HTTP/2, as
    /// Chrome sends a `fetch()` whose body is a `ReadableStream`, which another origin is always
    /// asked leave for.
    ///
    /// The time it takes counts toward [`timeout`](Self::timeout) and
    /// [`header_timeout`](Self::header_timeout). It is read once, and only once the request is on
    /// a connection, so nothing is retried from then on.
    ///
    /// # Errors
    ///
    /// Sending fails with [`Error::Upload`] when `source` does or ends before `len`, with
    /// [`Error::UploadSpent`] when a redirect asks for the body again, and with
    /// [`Error::Conflict`] with `GET` or `HEAD`, or without a `len` where one is needed.
    pub fn body_reader(
        mut self,
        source: impl AsyncRead + Send + 'static,
        len: Option<u64>,
    ) -> Self {
        self = self.body(Bytes::new());
        let source: Source = Box::pin(source);
        self.upload = (len != Some(0)).then(|| Upload {
            source: Arc::new(Mutex::new(Some(source))),
            len,
        });
        self
    }
}
