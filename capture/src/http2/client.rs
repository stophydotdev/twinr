//! The client's side of an HTTP/2 connection, decoded frame by frame up to its first request.
//!
//! The capture server feeds it bytes as they arrive; [`Http2Capture::decode`](super::Http2Capture::decode)
//! feeds it a saved capture's raw bytes. Both get the same frames and the same verdict.

use bytes::{Bytes, BytesMut};
use twinr_h2::frame::{self, MIN_MAX_FRAME_SIZE, PREFACE, StreamId};
use twinr_h2::hpack::{self, HpackError};

use crate::Error;
use crate::http2::{Body, Frame};

/// The `SETTINGS_MAX_FRAME_SIZE` the server advertises: the protocol default, since its SETTINGS
/// is empty. A longer frame is refused from its header, before its payload is buffered.
const MAX_FRAME_SIZE: u32 = MIN_MAX_FRAME_SIZE;

/// The `SETTINGS_HEADER_TABLE_SIZE` the server advertises: the protocol default.
const HEADER_TABLE_SIZE: u32 = 4_096;

/// The most bytes a client may send before its first request is complete.
pub(crate) const MAX_BYTES: usize = 1 << 16;

const MAX_FRAMES: usize = 64;

/// The most a decoded header list may weigh, counted as `SETTINGS_MAX_HEADER_LIST_SIZE` counts
/// it: name, value and 32 bytes per field. A few indexed bytes can repeat a 4 KiB table entry,
/// so the 64 KiB the client may send decodes to far more without this cap.
pub(crate) const MAX_LIST_SIZE: usize = 1 << 18;

/// What the next frame asks of the server.
pub(crate) enum Step {
    /// Nothing: keep reading.
    Frame,
    /// Acknowledge: the client sent a SETTINGS frame with values.
    Settings,
    /// Answer: this frame completed the first request's header block, on this stream.
    Request(StreamId),
}

/// A header block whose CONTINUATION frames are still due.
struct OpenBlock {
    stream_id: StreamId,
    headers: usize,
    fragments: Vec<u8>,
}

pub(crate) struct ClientFrames {
    received: Vec<u8>,
    unread: BytesMut,
    consumed: usize,
    pub(crate) frames: Vec<Frame>,
    hpack: hpack::Decoder,
    open: Option<OpenBlock>,
}

impl ClientFrames {
    pub(crate) fn new() -> Self {
        Self {
            received: Vec::new(),
            unread: BytesMut::new(),
            consumed: 0,
            frames: Vec::new(),
            hpack: hpack::Decoder::new(HEADER_TABLE_SIZE),
            open: None,
        }
    }

    /// Appends bytes the client sent.
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.received.len().saturating_add(bytes.len()) > MAX_BYTES {
            return Err(Error::Malformed(
                "the client sent over 64 KiB before its first request",
            ));
        }
        self.received.extend_from_slice(bytes);
        self.unread.extend_from_slice(bytes);
        Ok(())
    }

    /// The bytes decoded so far: the preface and every whole frame, through the request once it
    /// is complete.
    pub(crate) fn consumed(&self) -> &[u8] {
        self.received.get(..self.consumed).unwrap_or_default()
    }

    /// Every byte fed, decoded or not.
    pub(crate) fn received(&self) -> &[u8] {
        &self.received
    }

    /// The preface as text, as far as it arrived.
    pub(crate) fn preface(&self) -> String {
        let preface = self.received.get(..PREFACE.len()).unwrap_or(&self.received);
        String::from_utf8_lossy(preface).into_owned()
    }

    /// Decodes the next whole frame, or returns `None` until more bytes arrive.
    pub(crate) fn step(&mut self) -> Result<Option<Step>, Error> {
        if self.consumed == 0 && !self.take_preface()? {
            return Ok(None);
        }
        if self.frames.len() == MAX_FRAMES {
            return Err(Error::Malformed(
                "no request in the client's first 64 frames",
            ));
        }
        let unread = self.unread.len();
        let Some((head, payload)) = frame::Frame::split(&mut self.unread, MAX_FRAME_SIZE)? else {
            return Ok(None);
        };
        self.consumed += unread - self.unread.len();
        let decoded = frame::Frame::decode(head, payload.clone())?;
        self.frames.push(Frame::new(head, &payload, &decoded));
        self.follow(decoded).map(Some)
    }

    /// Takes the preface off the front, or returns `false` until all of it has arrived.
    fn take_preface(&mut self) -> Result<bool, Error> {
        if self.unread.len() < PREFACE.len() {
            return Ok(false);
        }
        if self.unread.split_to(PREFACE.len()) != PREFACE.as_slice() {
            return Err(Error::Malformed(
                "the client did not send the HTTP/2 preface",
            ));
        }
        self.consumed = PREFACE.len();
        Ok(true)
    }

    /// Keeps header blocks whole: a block's CONTINUATION frames must follow it directly, on its
    /// stream, and the block decodes once its last fragment arrives.
    fn follow(&mut self, decoded: frame::Frame) -> Result<Step, Error> {
        let open = self.open.take();
        match (decoded, open) {
            (frame::Frame::Headers(headers), None) => self.collect(
                OpenBlock {
                    stream_id: headers.stream_id,
                    headers: self.frames.len() - 1,
                    fragments: headers.block.to_vec(),
                },
                headers.end_headers,
            ),
            (frame::Frame::Continuation(continuation), Some(mut open))
                if continuation.stream_id == open.stream_id =>
            {
                open.fragments.extend_from_slice(&continuation.block);
                self.collect(open, continuation.end_headers)
            }
            (frame::Frame::Continuation(_), None) => Err(Error::Malformed(
                "CONTINUATION without an open header block",
            )),
            (_, Some(_)) => Err(Error::Malformed(
                "a header block was not continued on its stream at once",
            )),
            (frame::Frame::Settings(_), None) => Ok(Step::Settings),
            (_, None) => Ok(Step::Frame),
        }
    }

    fn collect(&mut self, open: OpenBlock, end_headers: bool) -> Result<Step, Error> {
        if !end_headers {
            self.open = Some(open);
            return Ok(Step::Frame);
        }
        let mut representations = Vec::new();
        self.hpack
            .decode_representations(Bytes::from(open.fragments), &mut representations)?;
        if list_size(&representations) > MAX_LIST_SIZE {
            return Err(HpackError::ListTooLarge.into());
        }
        if let Some(Frame {
            body: Body::Headers(block),
            ..
        }) = self.frames.get_mut(open.headers)
        {
            block.fill(representations);
        }
        Ok(Step::Request(open.stream_id))
    }
}

fn list_size(representations: &[hpack::Representation]) -> usize {
    representations
        .iter()
        .map(|representation| match representation {
            hpack::Representation::Indexed { field, .. }
            | hpack::Representation::Literal(hpack::Literal { field, .. }) => field.size(),
            hpack::Representation::SizeUpdate(_) => 0,
        })
        .sum()
}
