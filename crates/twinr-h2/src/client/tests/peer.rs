use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;

use super::within;
use crate::frame::{
    Data, ErrorCode, Frame, Headers, MIN_MAX_FRAME_SIZE, PREFACE, Reset, Setting, SettingId,
    StreamId,
};
use crate::{Client, Driver, Error, H2Spec, Request, Response, connect};

pub(super) struct Peer {
    io: DuplexStream,
    buf: BytesMut,
    pub(super) driver: JoinHandle<Result<(), Error>>,
    pub(super) held: Arc<Held>,
}

/// What the driver held after its latest poll, the most bytes it ever held, the frames it
/// handled, the most it handled in one poll, and what its buffers had allocated after the latest.
#[derive(Default)]
pub(super) struct Held {
    pub(super) peak_bytes: AtomicUsize,
    pub(super) streams: AtomicUsize,
    pub(super) frames: AtomicUsize,
    pub(super) peak_frames_per_poll: AtomicUsize,
    pub(super) allocated: AtomicUsize,
}

impl Held {
    /// Waits until the driver's buffers have nothing allocated.
    pub(super) async fn emptied(&self) {
        while self.allocated.load(Ordering::Relaxed) > 0 {
            tokio::task::yield_now().await;
        }
    }
}

async fn watched(mut driver: Driver<DuplexStream>, held: Arc<Held>) -> Result<(), Error> {
    poll_fn(|cx| {
        let polled = Pin::new(&mut driver).poll(cx);
        let (bytes, streams, frames) = driver.held();
        held.peak_bytes.fetch_max(bytes, Ordering::Relaxed);
        held.streams.store(streams, Ordering::Relaxed);
        held.frames.fetch_add(frames, Ordering::Relaxed);
        held.peak_frames_per_poll
            .fetch_max(frames, Ordering::Relaxed);
        held.allocated.store(driver.allocated(), Ordering::Relaxed);
        polled
    })
    .await
}

pub(super) async fn start(spec: &H2Spec, settings: &[(SettingId, u32)]) -> (Client, Peer) {
    let (client_io, io) = tokio::io::duplex(1 << 16);
    let (client, driver) = connect(client_io, spec);
    let held = Arc::new(Held::default());
    let driver = tokio::spawn(watched(driver, Arc::clone(&held)));
    let buf = BytesMut::new();
    let mut peer = Peer {
        io,
        buf,
        driver,
        held,
    };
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
        std::iter::from_fn(|| Frame::parse(&mut self.buf, MIN_MAX_FRAME_SIZE).unwrap()).collect()
    }

    pub(super) async fn write(&mut self, frames: &[Frame]) {
        let mut out = BytesMut::new();
        for frame in frames {
            frame.encode(&mut out);
        }
        self.write_raw(&out).await;
    }

    pub(super) fn split(self) -> (ReadHalf<DuplexStream>, WriteHalf<DuplexStream>, Arc<Held>) {
        let (reader, writer) = tokio::io::split(self.io);
        (reader, writer, self.held)
    }

    pub(super) fn hang_up(self) -> JoinHandle<Result<(), Error>> {
        self.driver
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
