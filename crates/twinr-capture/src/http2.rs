//! The HTTP/2 half of a capture: the client's bytes up to its first request, decoded frame by
//! frame with `twinr-h2`.

mod connect;
mod view;

use std::io::{Read, Write};

use bytes::{Buf, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use twinr_h2::frame::{
    self, Data, ErrorCode, GoAway, Headers, MIN_MAX_FRAME_SIZE, PREFACE, StreamId,
};
use twinr_h2::hpack::{self, HpackError};
pub use view::{Body, Frame, HeaderBlock, HeaderField, Priority, Representation, Setting};

use crate::Error;
use crate::answers::{Answers, Sockets};
use crate::tls::Hex;

/// The response header block: `:status: 200` from the static table, then `content-type` as a
/// literal without indexing whose name is static entry 31.
const RESPONSE_HEADERS: &[u8] = b"\x88\x0f\x10\x18text/html; charset=utf-8";

const MAX_BYTES: usize = 1 << 16;
const MAX_FRAMES: usize = 64;
const MAX_LIST_SIZE: usize = 1 << 18;

/// The HTTP/2 half of a capture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Capture {
    /// Every byte the client sent after the handshake through the frame that completed its first
    /// header block, or its last frame when its page opened a `WebSocket`; all that arrived when the
    /// exchange failed first.
    pub raw: Hex,
    /// The connection preface as text: `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` from every client.
    pub preface: String,
    /// The frames [`Http2Capture::raw`] decodes to, through the first request. A frame that
    /// arrived in part or broke the frame rules is not listed, nor is any frame after the request.
    pub frames: Vec<Frame>,
    /// The frames after the first request, which only a page that opens a `WebSocket` sends.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<Frame>,
}

impl Http2Capture {
    /// Decodes `raw`, a client's bytes after the handshake, as the capture server read them. The
    /// verdict is `Ok` when the frames end with a whole, decoded first request, and otherwise
    /// names the first broken rule.
    pub fn decode(raw: Vec<u8>) -> (Self, Result<(), Error>) {
        let (mut client, mut source) = (Client::new(), raw.as_slice());
        let verdict = first_request(&mut client, &mut source);
        let first = client.frames.len();
        while verdict.is_ok() && next_step(&mut client, &mut source).is_ok() {}
        let after = client.frames.split_off(first);
        let preface = client
            .received
            .get(..PREFACE.len())
            .unwrap_or(&client.received);
        let capture = Self {
            preface: String::from_utf8_lossy(preface).into_owned(),
            raw: Hex(raw),
            frames: client.frames,
            after,
        };
        (capture, verdict)
    }

    /// The first request's header block, if the client sent a request.
    #[must_use]
    pub fn request(&self) -> Option<&HeaderBlock> {
        self.frames
            .iter()
            .find_map(|frame| frame.body.header_block())
    }
}

pub(crate) fn exchange(
    stream: &mut (impl Read + Write),
    answers: Answers,
) -> (Vec<u8>, Result<(), Error>) {
    let mut client = Client::new();
    let outcome = if answers.sockets == Sockets::ExtendedConnect {
        connect::serve(stream, &mut client)
    } else {
        serve(stream, &mut client, answers)
    };
    let raw = if outcome.is_ok() {
        client.consumed()
    } else {
        &client.received
    };
    (raw.to_vec(), outcome)
}

fn response_headers(answers: Answers) -> Bytes {
    let mut block = RESPONSE_HEADERS.to_vec();
    for (name, value) in answers.headers() {
        literal_without_indexing(&mut block, name, value);
    }
    block.into()
}

fn literal_without_indexing(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0);
    for string in [name, value] {
        string_length(block, string.len());
        block.extend_from_slice(string.as_bytes());
    }
}

fn string_length(block: &mut Vec<u8>, length: usize) {
    const PREFIX_MAX: usize = 0x7f;
    let Some(mut rest) = length.checked_sub(PREFIX_MAX) else {
        block.extend(u8::try_from(length));
        return;
    };
    block.push(0x7f);
    while rest >= 0x80 {
        block.extend(u8::try_from((rest % 0x80) | 0x80));
        rest /= 0x80;
    }
    block.extend(u8::try_from(rest));
}

fn serve(
    stream: &mut (impl Read + Write),
    client: &mut Client,
    answers: Answers,
) -> Result<(), Error> {
    send(stream, [frame::Frame::Settings(Vec::new())])?;
    loop {
        match next_step(client, stream)? {
            Step::Frame => {}
            Step::Settings => send(stream, [frame::Frame::SettingsAck])?,
            Step::Request(stream_id) => {
                let headers = Headers {
                    stream_id,
                    priority: None,
                    block: response_headers(answers),
                    end_stream: false,
                    end_headers: true,
                    pad_len: None,
                };
                let page = Data {
                    stream_id,
                    payload: answers
                        .page(client.sent(":path"), client.sent(":authority"))
                        .into(),
                    end_stream: true,
                    pad_len: None,
                };
                let goaway = GoAway {
                    last_stream_id: Some(stream_id),
                    code: ErrorCode::NO_ERROR,
                    debug: Bytes::new(),
                };
                let answer = [
                    frame::Frame::Headers(headers),
                    frame::Frame::Data(page),
                    frame::Frame::GoAway(goaway),
                ];
                return send(stream, answer);
            }
        }
    }
}

fn send(
    sink: &mut impl Write,
    frames: impl IntoIterator<Item = frame::Frame>,
) -> Result<(), Error> {
    let mut bytes = BytesMut::new();
    for frame in frames {
        frame.encode(&mut bytes);
    }
    sink.write_all(&bytes)?;
    sink.flush()?;
    Ok(())
}

fn first_request(client: &mut Client, source: &mut impl Read) -> Result<(), Error> {
    loop {
        if let Step::Request(_) = next_step(client, source)? {
            return Ok(());
        }
    }
}

fn next_step(client: &mut Client, source: &mut impl Read) -> Result<Step, Error> {
    let mut chunk = [0; 4096];
    loop {
        if let Some(step) = client.step()? {
            return Ok(step);
        }
        let read = source.read(&mut chunk)?;
        if read == 0 {
            return Err(Error::Malformed(
                "the client closed before its first request",
            ));
        }
        client.feed(chunk.get(..read).unwrap_or_default())?;
    }
}

enum Step {
    Frame,
    Settings,
    Request(StreamId),
}

struct Client {
    received: Vec<u8>,
    unread: BytesMut,
    frames: Vec<Frame>,
    hpack: hpack::Decoder,
    open_block: Option<(StreamId, Vec<u8>)>,
}

impl Client {
    fn new() -> Self {
        Self {
            received: Vec::new(),
            unread: BytesMut::new(),
            frames: Vec::new(),
            hpack: hpack::Decoder::new(4_096),
            open_block: None,
        }
    }

    /// The first request's header `name`, or nothing when it has none.
    fn sent(&self, name: &str) -> &str {
        let mut blocks = self
            .frames
            .iter()
            .filter_map(|frame| frame.body.header_block());
        let mut fields = blocks.next().into_iter().flat_map(|block| &block.fields);
        let sent = fields.find(|field| field.name == name);
        sent.map_or("", |sent| sent.value.as_str())
    }

    fn consumed(&self) -> &[u8] {
        let decoded = self.received.len() - self.unread.len();
        self.received.get(..decoded).unwrap_or_default()
    }

    fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.received.len() + bytes.len() > MAX_BYTES {
            return Err(Error::Malformed(
                "the client sent over 64 KiB before its first request",
            ));
        }
        self.received.extend_from_slice(bytes);
        self.unread.extend_from_slice(bytes);
        Ok(())
    }

    fn step(&mut self) -> Result<Option<Step>, Error> {
        if self.consumed().is_empty() && !self.take_preface()? {
            return Ok(None);
        }
        if self.frames.len() == MAX_FRAMES {
            return Err(Error::Malformed(
                "no request in the client's first 64 frames",
            ));
        }
        let Some((head, payload)) = frame::Frame::split(&mut self.unread, MIN_MAX_FRAME_SIZE)?
        else {
            return Ok(None);
        };
        let decoded = frame::Frame::decode(head, payload.clone())?;
        self.frames.push(Frame::new(head, &payload, &decoded));
        self.follow(decoded).map(Some)
    }

    fn take_preface(&mut self) -> Result<bool, Error> {
        let Some(preface) = self.unread.get(..PREFACE.len()) else {
            return Ok(false);
        };
        if preface != PREFACE {
            return Err(Error::Malformed(
                "the client did not send the HTTP/2 preface",
            ));
        }
        self.unread.advance(PREFACE.len());
        Ok(true)
    }

    fn follow(&mut self, decoded: frame::Frame) -> Result<Step, Error> {
        let (stream_id, block, end_headers) = match (decoded, self.open_block.take()) {
            (frame::Frame::Headers(headers), None) => (
                headers.stream_id,
                headers.block.to_vec(),
                headers.end_headers,
            ),
            (frame::Frame::Continuation(continuation), Some((stream_id, mut block)))
                if continuation.stream_id == stream_id =>
            {
                block.extend_from_slice(&continuation.block);
                (stream_id, block, continuation.end_headers)
            }
            (frame::Frame::Continuation(_), None) => {
                return Err(Error::Malformed(
                    "CONTINUATION without an open header block",
                ));
            }
            (_, Some(_)) => {
                return Err(Error::Malformed(
                    "a header block was not continued on its stream at once",
                ));
            }
            (frame::Frame::Settings(_), None) => return Ok(Step::Settings),
            (_, None) => return Ok(Step::Frame),
        };
        if !end_headers {
            self.open_block = Some((stream_id, block));
            return Ok(Step::Frame);
        }
        let mut representations = Vec::new();
        self.hpack
            .decode_representations(Bytes::from(block), &mut representations)?;
        let list_size: usize = representations
            .iter()
            .map(|representation| match representation {
                hpack::Representation::Indexed { field, .. }
                | hpack::Representation::Literal(hpack::Literal { field, .. }) => field.size(),
                hpack::Representation::SizeUpdate(_) => 0,
            })
            .sum();
        if list_size > MAX_LIST_SIZE {
            return Err(HpackError::ListTooLarge.into());
        }
        let request = self
            .frames
            .iter_mut()
            .rev()
            .find_map(|frame| match &mut frame.body {
                Body::Headers(request) => Some(request),
                Body::Settings(_) | Body::Increment(_) | Body::Priority(_) | Body::Payload(_) => {
                    None
                }
            });
        if let Some(request) = request {
            request.fill(representations);
        }
        Ok(Step::Request(stream_id))
    }
}

#[cfg(test)]
mod tests;
