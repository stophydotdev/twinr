//! The HTTP/2 half of a capture: the preface and every client frame up to the first request's headers.

pub(crate) mod frame;
mod hpack;
mod huffman;

use std::io::{Read, Write};

use frame::{
    ACK, CONTINUATION, DATA, END_HEADERS, END_STREAM, GOAWAY, HEADERS, RawFrame, SETTINGS, encode,
};
pub use frame::{Body, Frame, HeaderBlock, Priority, Setting};
pub use hpack::{HeaderField, Representation};
use serde::{Deserialize, Serialize};

use crate::Error;

/// The client connection preface (RFC 9113 section 3.4).
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const MAX_FRAMES: usize = 64;

/// The response header block: `:status: 200` from the static table, then `content-type` as a literal
/// without indexing whose name is static entry 31.
const RESPONSE_HEADERS: &[u8] = b"\x88\x0f\x10\x18text/html; charset=utf-8";

pub(crate) const PAGE: &[u8] = b"<!doctype html><title>twinr capture</title><p>Captured.</p>\n";

/// The HTTP/2 half of a capture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Capture {
    /// The connection preface as text: `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` from every client.
    pub preface: String,
    /// Every frame the client sent, in order, through the first request's HEADERS and any CONTINUATION.
    pub frames: Vec<Frame>,
}

impl Http2Capture {
    /// The first request's header block, if the client sent a request.
    #[must_use]
    pub fn request(&self) -> Option<&HeaderBlock> {
        self.frames
            .iter()
            .find_map(|frame| frame.body.header_block())
    }
}

/// Runs the server side of HTTP/2 on a finished TLS stream: sends SETTINGS, records the client's
/// frames into `capture` up to its first request, then answers it with a small page and a GOAWAY.
///
/// `capture` keeps whatever arrived when this fails, such as an idle preconnect's SETTINGS before its timeout.
pub(crate) fn exchange(
    stream: &mut (impl Read + Write),
    capture: &mut Http2Capture,
) -> Result<(), Error> {
    stream.write_all(&encode(SETTINGS, 0, 0, &[])?)?;
    stream.flush()?;
    let mut preface = [0; PREFACE.len()];
    stream.read_exact(&mut preface)?;
    capture.preface = String::from_utf8_lossy(&preface).into_owned();
    if &preface != PREFACE {
        return Err(Error::Malformed(
            "the client did not send the HTTP/2 preface",
        ));
    }
    let stream_id = read_request(stream, &mut capture.frames)?;
    answer(stream, stream_id)
}

fn read_request(source: &mut impl Read, frames: &mut Vec<Frame>) -> Result<u32, Error> {
    let mut decoder = hpack::Decoder::default();
    let mut block = Vec::new();
    while frames.len() < MAX_FRAMES {
        let frame = RawFrame::read(source)?;
        block.extend_from_slice(frame.fragment()?.unwrap_or_default());
        frames.push(frame.view()?);
        if matches!(frame.kind, HEADERS | CONTINUATION) && frame.flags & END_HEADERS != 0 {
            let headers = last_header_block(frames)
                .ok_or(Error::Malformed("CONTINUATION without HEADERS"))?;
            decoder.decode(&block, headers)?;
            return Ok(frame.stream_id);
        }
    }
    Err(Error::Malformed(
        "no request in the client's first 64 frames",
    ))
}

fn last_header_block(frames: &mut [Frame]) -> Option<&mut HeaderBlock> {
    frames.iter_mut().rev().find_map(|frame| {
        if let Body::Headers(block) = &mut frame.body {
            Some(block)
        } else {
            None
        }
    })
}

fn answer(sink: &mut impl Write, stream_id: u32) -> Result<(), Error> {
    let goaway = [stream_id.to_be_bytes(), [0; 4]].concat();
    let frames = [
        encode(SETTINGS, ACK, 0, &[])?,
        encode(HEADERS, END_HEADERS, stream_id, RESPONSE_HEADERS)?,
        encode(DATA, END_STREAM, stream_id, PAGE)?,
        encode(GOAWAY, 0, 0, &goaway)?,
    ];
    sink.write_all(&frames.concat())?;
    sink.flush()?;
    Ok(())
}
