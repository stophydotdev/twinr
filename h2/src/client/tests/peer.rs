//! A scripted server that reads and writes raw frames.

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use super::within;
use crate::frame::{
    Data, ErrorCode, Frame, Headers, MIN_MAX_FRAME_SIZE, PREFACE, Reset, Setting, SettingId,
    StreamId,
};
use crate::{Client, Error, H2Spec, Request, Response, connect};

pub(super) struct Peer {
    io: DuplexStream,
    buf: BytesMut,
    pub(super) driver: JoinHandle<Result<(), Error>>,
}

/// Connects a client following `spec` and answers its preface with `settings`.
pub(super) async fn start(spec: &H2Spec, settings: &[(SettingId, u32)]) -> (Client, Peer) {
    let (client_io, io) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, spec);
    let (buf, driver) = (BytesMut::new(), tokio::spawn(driver));
    let mut peer = Peer { io, buf, driver };
    let mut preface = [0; 24];
    peer.io.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, PREFACE);
    let settings = settings
        .iter()
        .map(|&(id, value)| Setting::new(id, value).unwrap());
    peer.write(&[Frame::Settings(settings.collect())]).await;
    while peer.frame().await != Frame::SettingsAck {}
    (client, peer)
}

impl Peer {
    pub(super) async fn frame(&mut self) -> Frame {
        within(self.read_frame()).await
    }

    async fn read_frame(&mut self) -> Frame {
        let mut parsed = Frame::parse(&mut self.buf, MIN_MAX_FRAME_SIZE).unwrap();
        while parsed.is_none() {
            let read = self.io.read_buf(&mut self.buf).await.unwrap();
            assert_ne!(read, 0, "client closed the connection");
            parsed = Frame::parse(&mut self.buf, MIN_MAX_FRAME_SIZE).unwrap();
        }
        parsed.unwrap()
    }

    /// The next frame that is not a `WINDOW_UPDATE`.
    pub(super) async fn next(&mut self) -> Frame {
        let mut frame = self.frame().await;
        while matches!(frame, Frame::WindowUpdate(_)) {
            frame = self.frame().await;
        }
        frame
    }

    /// Every frame until the client closes the connection.
    pub(super) async fn rest(&mut self) -> Vec<Frame> {
        within(self.read_to_end()).await
    }

    async fn read_to_end(&mut self) -> Vec<Frame> {
        while self.io.read_buf(&mut self.buf).await.unwrap() > 0 {}
        std::iter::from_fn(|| Frame::parse(&mut self.buf, MIN_MAX_FRAME_SIZE).unwrap()).collect()
    }

    pub(super) async fn write(&mut self, frames: &[Frame]) {
        let mut out = BytesMut::new();
        for frame in frames {
            frame.encode(&mut out);
        }
        self.write_raw(&out).await;
    }

    pub(super) async fn write_raw(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
    }

    pub(super) async fn expect_headers(&mut self, stream: u32) {
        let frame = self.next().await;
        let on_stream =
            matches!(&frame, Frame::Headers(headers) if headers.stream_id == id(stream));
        assert!(
            on_stream,
            "expected HEADERS on stream {stream}, got {frame:?}"
        );
    }
}

pub(super) fn id(stream: u32) -> StreamId {
    StreamId::new(stream).unwrap()
}

pub(super) fn send(client: &Client, request: Request) -> JoinHandle<Result<Response, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.send(request).await })
}

/// A field block of literals without indexing, nothing Huffman coded.
pub(super) fn block(fields: &[(&str, &str)]) -> Bytes {
    let mut block = BytesMut::new();
    for (name, value) in fields {
        block.put_u8(0);
        for string in [name, value] {
            block.put_u8(u8::try_from(string.len()).unwrap());
            block.put_slice(string.as_bytes());
        }
    }
    block.freeze()
}

pub(super) fn headers(stream: u32, block: Bytes, end_stream: bool) -> Frame {
    let (priority, end_headers, pad_len) = (None, true, None);
    Frame::Headers(Headers {
        stream_id: id(stream),
        priority,
        block,
        end_stream,
        end_headers,
        pad_len,
    })
}

pub(super) fn data(stream: u32, payload: impl Into<Bytes>, end_stream: bool) -> Frame {
    let (payload, pad_len) = (payload.into(), None);
    Frame::Data(Data {
        stream_id: id(stream),
        payload,
        end_stream,
        pad_len,
    })
}

pub(super) fn reset(stream: u32, code: ErrorCode) -> Frame {
    Frame::Reset(Reset {
        stream_id: id(stream),
        code,
    })
}
