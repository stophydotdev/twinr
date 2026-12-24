mod control;
pub(super) mod idle;
mod inbound;
mod outbound;
mod partial;
mod recv;
mod send;
mod stream;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use super::shared::Shared;
use super::{BodyEvent, Command, Open, Request, Responder, Uploading, Wanted};
use crate::frame::{
    ErrorCode, Frame, GoAway, Headers, MIN_MAX_FRAME_SIZE, PREFACE, Priority, Reset, SettingId,
    StreamId, Weight, WindowIncrement, WindowUpdate, encode_field_block,
};
use crate::hpack::{Decoder, Encoder};
use crate::{
    Dependency, Error, H2Spec, HeadersPriority, PseudoHeader, PseudoOrder, WindowUpdatePercent,
};
use idle::IdleFrames;
use stream::{BlockStart, RecvWindow, Remote, Stream};

const MAX_WINDOW: i64 = 0x7fff_ffff;
const DEFAULT_WINDOW: u32 = 65_535;
const WRITE_HIGH_WATER: usize = 64 * 1024;

/// What a browser's encoded request head fits in, so a buffer an idle connection freed is
/// allocated once.
const HEAD_ROOM: usize = 1024;

pub(super) struct Conn {
    pub(super) out: BytesMut,
    encoder: Encoder,
    decoder: Decoder,
    streams: BTreeMap<StreamId, Stream>,
    queued: VecDeque<Box<Open>>,
    next_stream_id: u32,
    last_promised: u32,
    peer_max_concurrent: u32,
    peer_initial_window: u32,
    peer_max_frame_size: u32,
    local_initial_window: u32,
    window_update_percent: WindowUpdatePercent,
    local_max_frame_size: u32,
    push_enabled: bool,
    send_window: i64,
    first_upload: Option<StreamId>,
    recv_window: RecvWindow,
    partial: Option<(BlockStart, BytesMut)>,
    settings_received: bool,
    pub(super) peer_go_away: Option<ErrorCode>,
    commands: mpsc::WeakUnboundedSender<Command>,
    shared: Arc<Shared>,
    headers_priority: Option<HeadersPriority>,
    pseudo_order: PseudoOrder,
    block: BytesMut,
    idle: IdleFrames,
    held: Vec<StreamId>,
    /// The stream, and the payload bytes that had arrived, of the DATA frame last left
    /// incomplete in the buffer; cleared once a frame is whole.
    partial_data: Option<(u32, usize)>,
}

impl Conn {
    pub(super) fn new(
        spec: &H2Spec,
        commands: mpsc::WeakUnboundedSender<Command>,
        shared: Arc<Shared>,
    ) -> Self {
        let local = |id, default| spec.setting(id).unwrap_or(default);
        let mut out = BytesMut::from(&PREFACE[..]);
        Frame::Settings(spec.settings.clone()).encode(&mut out);
        let increment = spec.connection_window_increment;
        if let Some(increment) = increment {
            window_update(&mut out, None, increment);
        }
        for frame in &spec.priority_frames {
            Frame::Priority(*frame).encode(&mut out);
        }
        let recv_window = DEFAULT_WINDOW.saturating_add(increment.map_or(0, WindowIncrement::get));
        let max_list_size = local(SettingId::MAX_HEADER_LIST_SIZE, u32::MAX);
        Self {
            out,
            encoder: Encoder::new(spec.hpack.clone()),
            decoder: Decoder::new(local(SettingId::HEADER_TABLE_SIZE, 4_096))
                .with_max_list_size(max_list_size),
            streams: BTreeMap::new(),
            queued: VecDeque::new(),
            next_stream_id: spec.first_stream_id(),
            last_promised: 0,
            peer_max_concurrent: spec.assumed_max_concurrent_streams,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame_size: MIN_MAX_FRAME_SIZE,
            local_initial_window: local(SettingId::INITIAL_WINDOW_SIZE, DEFAULT_WINDOW),
            window_update_percent: spec.window_update_percent,
            local_max_frame_size: local(SettingId::MAX_FRAME_SIZE, MIN_MAX_FRAME_SIZE),
            push_enabled: spec.setting(SettingId::ENABLE_PUSH) != Some(0),
            send_window: i64::from(DEFAULT_WINDOW),
            first_upload: None,
            recv_window: RecvWindow::new(
                recv_window,
                spec.connection_window_update_percent
                    .unwrap_or(spec.window_update_percent),
            ),
            partial: None,
            settings_received: false,
            peer_go_away: None,
            commands,
            shared,
            headers_priority: spec.headers_priority,
            pseudo_order: spec.pseudo_order,
            block: BytesMut::new(),
            idle: IdleFrames::new(),
            held: Vec::new(),
            partial_data: None,
        }
    }

    pub(super) fn command(&mut self, command: Command) {
        match command {
            Command::Open(open) if self.is_draining() => refuse(open.respond),
            Command::Open(open) => self.queued.push_back(open),
            Command::Release(stream_id, len) => self.release(stream_id, len),
            Command::Consumed(stream_id, len) => self.release_stream(stream_id, len),
            Command::Upload(stream_id, bytes, last) => self.upload(stream_id, bytes, last),
            Command::Dropped(stream_id, events) => {
                self.release_connection(events.map_or(0, unread));
                self.reset(stream_id, ErrorCode::CANCEL, Error::Closed);
            }
            Command::Cancelled => self.sweep_cancelled(),
        }
    }

    fn sweep_cancelled(&mut self) {
        self.queued.retain(|open| !open.respond.is_closed());
        let cancelled = self
            .streams
            .extract_if(.., |_, stream| stream.is_cancelled());
        for (stream_id, stream) in cancelled {
            let code = ErrorCode::CANCEL;
            Frame::Reset(Reset { stream_id, code }).encode(&mut self.out);
            stream.fail(Error::Closed);
        }
    }

    pub(super) fn open_queued(&mut self) {
        while usize::try_from(self.peer_max_concurrent).is_ok_and(|max| self.streams.len() < max)
            && let Some(open) = self.queued.pop_front()
        {
            self.open_stream(*open);
        }
    }

    fn open_stream(&mut self, open: Open) {
        if open.respond.is_closed() {
            return;
        }
        let Some(stream_id) = StreamId::new(self.next_stream_id) else {
            self.stop_accepting();
            return refuse(open.respond);
        };
        self.next_stream_id += 2;
        if !open.request.body.is_empty() {
            self.first_upload.get_or_insert(stream_id);
        }
        let protocol = match &open.wanted {
            Wanted::Tunnel(opening) => Some(&opening.protocol),
            Wanted::Streamed(_) | Wanted::Buffered(..) => None,
        };
        let headers = Headers {
            stream_id,
            priority: self.priority(open.request.weight),
            block: self.encode_head(&open.request, protocol),
            end_stream: open.request.is_bare() && protocol.is_none(),
            end_headers: true,
            pad_len: None,
        };
        encode_field_block(&mut self.out, &headers, self.peer_max_frame_size);
        let recv_window = RecvWindow::new(self.local_initial_window, self.window_update_percent);
        if let Some(Uploading(upload)) = &open.request.upload {
            upload.0.open(stream_id, self.commands.clone());
        }
        let stream = Stream::new(open, self.peer_initial_window, recv_window);
        self.streams.insert(stream_id, stream);
    }

    fn encode_head(&mut self, request: &Request, protocol: Option<&Bytes>) -> Bytes {
        let pseudo = self.pseudo_order.get().map(|pseudo| {
            let value = match pseudo {
                PseudoHeader::Method => &request.method,
                PseudoHeader::Authority => &request.authority,
                PseudoHeader::Scheme => &request.scheme,
                PseudoHeader::Path => &request.path,
            };
            (Bytes::from_static(pseudo.name().as_bytes()), value)
        });
        let extended = Bytes::from_static(b":protocol");
        let protocol = protocol.map(|value| (&extended, value));
        let pseudo = pseudo.iter().map(|(name, value)| (name, *value));
        let fields = request
            .headers
            .iter()
            .map(|field| (&field.name, &field.value));
        self.block.reserve(HEAD_ROOM);
        self.encoder
            .encode(pseudo.chain(protocol).chain(fields), &mut self.block);
        self.block.split().freeze()
    }

    fn priority(&self, weight: Option<Weight>) -> Option<Priority> {
        let rule = self.headers_priority?;
        let weight = weight.unwrap_or(rule.weight);
        let dependency = match rule.dependency {
            Dependency::Root => None,
            Dependency::Stream(stream_id) => Some(stream_id),
            Dependency::LatestOpen => stream::latest_as_heavy(&self.streams, weight, rule.weight),
        };
        Some(Priority {
            exclusive: rule.exclusive,
            dependency,
            weight,
        })
    }

    fn release(&mut self, stream_id: StreamId, len: usize) {
        self.release_connection(len);
        self.release_stream(stream_id, len);
    }

    fn release_stream(&mut self, stream_id: StreamId, len: usize) {
        let open = self.streams.get_mut(&stream_id);
        let open = open.filter(|stream| !matches!(stream.remote, Remote::Closed));
        if let Some(increment) = open.and_then(|stream| stream.recv_window.release(len)) {
            window_update(&mut self.out, Some(stream_id), increment);
        }
    }

    fn release_connection(&mut self, len: usize) {
        if let Some(increment) = self.recv_window.release(len) {
            window_update(&mut self.out, None, increment);
        }
    }

    fn reset(&mut self, stream_id: StreamId, code: ErrorCode, error: Error) {
        if let Some(stream) = self.streams.remove(&stream_id) {
            Frame::Reset(Reset { stream_id, code }).encode(&mut self.out);
            stream.fail(error);
        }
    }

    pub(super) fn go_away(&mut self, code: ErrorCode) {
        let (last_stream_id, debug) = (None, Bytes::new());
        let go_away = GoAway {
            last_stream_id,
            code,
            debug,
        };
        Frame::GoAway(go_away).encode(&mut self.out);
    }

    fn stop_accepting(&mut self) {
        self.shared.close();
        for open in self.queued.drain(..) {
            refuse(open.respond);
        }
    }

    pub(super) fn is_draining(&self) -> bool {
        !self.shared.is_open()
    }

    /// Tells the connection's handles when its first stream opens and its last one closes.
    pub(super) fn note_idle(&mut self) {
        self.shared.set_idle(self.is_idle());
    }

    /// Whether nothing is open but tunnels, which may stay quiet for hours.
    pub(super) fn only_tunnels(&self) -> bool {
        self.queued.is_empty() && self.streams.values().all(Stream::is_tunnel)
    }

    pub(super) fn is_idle(&self) -> bool {
        self.streams.is_empty() && self.queued.is_empty()
    }

    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize) {
        let partial = self.partial.as_ref().map_or(0, |(_, block)| block.len());
        (
            self.out.len() + partial,
            self.streams.len() + self.queued.len(),
        )
    }

    pub(super) fn fail_all(&mut self, error: &Error) {
        self.stop_accepting();
        for stream in std::mem::take(&mut self.streams).into_values() {
            stream.fail(error.clone());
        }
    }
}

fn unread(mut events: mpsc::UnboundedReceiver<BodyEvent>) -> usize {
    std::iter::from_fn(|| events.try_recv().ok())
        .map(|event| match event {
            BodyEvent::Data(chunk) => chunk.len(),
            BodyEvent::End(_) | BodyEvent::Failed(_) => 0,
        })
        .sum()
}

pub(super) fn refuse(respond: Responder) {
    respond.send(Err(Error::Refused)).ok();
}

fn window_update(out: &mut BytesMut, stream_id: Option<StreamId>, increment: WindowIncrement) {
    Frame::WindowUpdate(WindowUpdate {
        stream_id,
        increment,
    })
    .encode(out);
}
