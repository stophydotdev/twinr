//! The HTTP/2 half of a capture: the client's raw bytes up to its first request, and the frames
//! decoded from them with `twinr-h2`.

mod client;
mod view;

use std::io::{Read, Write};

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use twinr_h2::frame::{self, Data, ErrorCode, GoAway, Headers, StreamId};
pub use view::{Body, Frame, HeaderBlock, HeaderField, Priority, Representation, Setting};

use self::client::{ClientFrames, Step};
use crate::Error;
use crate::tls::Hex;

/// The response header block: `:status: 200` from the static table, then `content-type` as a
/// literal without indexing whose name is static entry 31.
const RESPONSE_HEADERS: &[u8] = b"\x88\x0f\x10\x18text/html; charset=utf-8";

pub(crate) const PAGE: &[u8] = b"<!doctype html><title>twinr capture</title><p>Captured.</p>\n";

/// The HTTP/2 half of a capture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Capture {
    /// Every byte the client sent after the handshake, from its preface through the frame that
    /// completed its first header block; everything that arrived when the exchange failed first.
    /// The fields below are decoded from these bytes.
    pub raw: Hex,
    /// The connection preface as text: `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` from every client.
    pub preface: String,
    /// The frames [`Http2Capture::raw`] decodes to, in order, through the first request. A frame
    /// that arrived in part or broke the frame rules is not listed, and neither is any frame after
    /// the request, whose bytes `raw` keeps when the response could not be written.
    pub frames: Vec<Frame>,
}

impl Http2Capture {
    /// Decodes `raw`, a client's bytes after the handshake, as the capture server read them.
    ///
    /// The result holds every frame that decoded. The verdict is `Ok` when they end with a whole,
    /// decoded first request, and otherwise names the first broken rule or says the bytes end
    /// before a request.
    pub fn decode(raw: Vec<u8>) -> (Self, Result<(), Error>) {
        let mut client = ClientFrames::new();
        let verdict = client.feed(&raw).and_then(|()| request(&mut client));
        let capture = Self {
            raw: Hex(raw),
            preface: client.preface(),
            frames: client.frames,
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

fn request(client: &mut ClientFrames) -> Result<(), Error> {
    while let Some(step) = client.step()? {
        if let Step::Request(_) = step {
            return Ok(());
        }
    }
    Err(Error::Malformed("the bytes end before the first request"))
}

/// Runs the server side of HTTP/2 on a finished TLS stream: sends an empty SETTINGS, acknowledges
/// each client SETTINGS as it arrives, reads up to the client's first request, then answers it
/// with a small page and a GOAWAY.
///
/// Returns the client's raw bytes for [`Http2Capture::raw`] with the outcome: through the request
/// when it succeeds, everything that arrived when it fails, such as an idle preconnect's SETTINGS.
pub(crate) fn exchange(stream: &mut (impl Read + Write)) -> (Vec<u8>, Result<(), Error>) {
    let mut client = ClientFrames::new();
    let outcome = serve(stream, &mut client);
    let raw = if outcome.is_ok() {
        client.consumed()
    } else {
        client.received()
    };
    (raw.to_vec(), outcome)
}

fn serve(stream: &mut (impl Read + Write), client: &mut ClientFrames) -> Result<(), Error> {
    send(stream, &frame::Frame::Settings(Vec::new()))?;
    loop {
        match next_step(stream, client)? {
            Step::Frame => (),
            Step::Settings => send(stream, &frame::Frame::SettingsAck)?,
            Step::Request(stream_id) => return answer(stream, stream_id),
        }
    }
}

fn next_step(source: &mut impl Read, client: &mut ClientFrames) -> Result<Step, Error> {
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

fn send(sink: &mut impl Write, frame: &frame::Frame) -> Result<(), Error> {
    let mut bytes = BytesMut::new();
    frame.encode(&mut bytes);
    sink.write_all(&bytes)?;
    sink.flush()?;
    Ok(())
}

fn answer(sink: &mut impl Write, stream_id: StreamId) -> Result<(), Error> {
    let mut bytes = BytesMut::new();
    let headers = Headers {
        stream_id,
        priority: None,
        block: Bytes::from_static(RESPONSE_HEADERS),
        end_stream: false,
        end_headers: true,
        pad_len: None,
    };
    let page = Data {
        stream_id,
        payload: Bytes::from_static(PAGE),
        end_stream: true,
        pad_len: None,
    };
    let goaway = GoAway {
        last_stream_id: Some(stream_id),
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    };
    for frame in [
        frame::Frame::Headers(headers),
        frame::Frame::Data(page),
        frame::Frame::GoAway(goaway),
    ] {
        frame.encode(&mut bytes);
    }
    sink.write_all(&bytes)?;
    sink.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests;
