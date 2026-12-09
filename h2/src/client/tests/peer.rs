use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

use crate::frame::{
    Data, ErrorCode, Frame, Headers, MAX_MAX_FRAME_SIZE, PREFACE, Reset, Setting, SettingId,
    StreamId,
};
use crate::{Client, Error, H2Spec, Request, Response, connect};

const PATIENCE: Duration = Duration::from_secs(5);

pub(super) struct Peer {
    io: DuplexStream,
    buf: BytesMut,
    pub(super) driver: JoinHandle<Result<(), Error>>,
}

pub(super) async fn start(spec: &H2Spec, settings: Vec<Setting>) -> (Client, Peer) {
    let (client_io, io) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, spec);
    let driver = tokio::spawn(driver);
    let mut peer = Peer {
        io,
        buf: BytesMut::new(),
        driver,
    };
    let mut preface = [0; 24];
    peer.io.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, PREFACE);
    peer.write(&Frame::Settings(settings)).await;
    while peer.frame().await != Frame::SettingsAck {}
    (client, peer)
}

impl Peer {
    pub(super) async fn frame(&mut self) -> Frame {
        within(self.read_frame()).await
    }

    async fn read_frame(&mut self) -> Frame {
        let mut parsed = Frame::parse(&mut self.buf, MAX_MAX_FRAME_SIZE).unwrap();
        while parsed.is_none() {
            let read = self.io.read_buf(&mut self.buf).await.unwrap();
            assert_ne!(read, 0, "client closed the connection");
            parsed = Frame::parse(&mut self.buf, MAX_MAX_FRAME_SIZE).unwrap();
        }
        parsed.unwrap()
    }

    pub(super) async fn next(&mut self) -> Frame {
        let mut frame = self.frame().await;
        while matches!(frame, Frame::WindowUpdate(_)) {
            frame = self.frame().await;
        }
        frame
    }

    pub(super) async fn rest(&mut self) -> Vec<Frame> {
        within(self.read_to_end()).await
    }

    async fn read_to_end(&mut self) -> Vec<Frame> {
        while self.io.read_buf(&mut self.buf).await.unwrap() > 0 {}
        std::iter::from_fn(|| Frame::parse(&mut self.buf, MAX_MAX_FRAME_SIZE).unwrap()).collect()
    }

    pub(super) async fn write(&mut self, frame: &Frame) {
        self.write_all(std::slice::from_ref(frame)).await;
    }

    pub(super) async fn write_all(&mut self, frames: &[Frame]) {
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
        assert!(
            matches!(&frame, Frame::Headers(headers) if headers.stream_id == id(stream)),
            "expected HEADERS on stream {stream}, got {frame:?}"
        );
    }
}

pub(super) async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(PATIENCE, future)
        .await
        .expect("still waiting")
}

pub(super) fn id(stream: u32) -> StreamId {
    StreamId::new(stream).unwrap()
}

pub(super) fn setting(id: SettingId, value: u32) -> Setting {
    Setting::new(id, value).unwrap()
}

pub(super) fn get(path: &str) -> Request {
    Request::new("GET", "https", "example.com", path.to_owned())
}

pub(super) fn spawn_send(client: &Client, request: Request) -> JoinHandle<Result<Response, Error>> {
    let client = client.clone();
    tokio::spawn(async move { client.send(request).await })
}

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
    Frame::Headers(Headers {
        stream_id: id(stream),
        priority: None,
        block,
        end_stream,
        end_headers: true,
        pad_len: None,
    })
}

pub(super) fn data(stream: u32, payload: impl Into<Bytes>, end_stream: bool) -> Frame {
    Frame::Data(Data {
        stream_id: id(stream),
        payload: payload.into(),
        end_stream,
        pad_len: None,
    })
}

pub(super) fn reset(stream: u32, code: ErrorCode) -> Frame {
    Frame::Reset(Reset {
        stream_id: id(stream),
        code,
    })
}
