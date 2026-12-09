//! The connection state the driver owns: streams, windows, HPACK and the outgoing bytes.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::mpsc;

use super::stream::{Remote, SendBudget, Stream};
use super::{Command, Open, Request, refuse};
use crate::frame::{
    BlockHead, ErrorCode, Frame, GoAway, MIN_MAX_FRAME_SIZE, PREFACE, Priority, Reset, SettingId,
    StreamId, WindowIncrement, WindowUpdate, encode_field_block,
};
use crate::hpack::{DEFAULT_TABLE_SIZE, Decoder, Encoder};
use crate::{Dependency, Error, Field, H2Spec, HeadersPriority, PseudoHeader, PseudoOrder};

/// The window every peer starts with.
const DEFAULT_WINDOW: u32 = 65_535;
/// DATA frames stop queueing once this much is waiting for the socket.
const WRITE_HIGH_WATER: usize = 64 * 1024;
/// Streams the peer is assumed to allow until its SETTINGS say otherwise, as Chromium assumes.
const ASSUMED_MAX_CONCURRENT: u32 = 100;

pub(super) struct PeerSettings {
    pub(super) max_concurrent: u32,
    pub(super) initial_window: u32,
    pub(super) max_frame_size: u32,
}

pub(super) struct LocalSettings {
    pub(super) initial_window: u32,
    pub(super) max_frame_size: u32,
    pub(super) push_enabled: bool,
}

pub(super) struct Conn {
    pub(super) out: BytesMut,
    pub(super) encoder: Encoder,
    pub(super) decoder: Decoder,
    pub(super) streams: BTreeMap<StreamId, Stream>,
    pub(super) next_stream_id: u32,
    pub(super) peer: PeerSettings,
    pub(super) local: LocalSettings,
    pub(super) send_window: i64,
    pub(super) recv: super::stream::RecvWindow,
    pub(super) partial: Option<super::block::PartialBlock>,
    pub(super) settings_received: bool,
    pub(super) draining: bool,
    pub(super) peer_go_away: Option<ErrorCode>,
    pub(super) commands: mpsc::WeakUnboundedSender<Command>,
    queued: VecDeque<Box<Open>>,
    open: Arc<AtomicBool>,
    headers_priority: Option<HeadersPriority>,
    pseudo_order: PseudoOrder,
    block: BytesMut,
}

impl Conn {
    pub(super) fn new(
        spec: &H2Spec,
        commands: mpsc::WeakUnboundedSender<Command>,
        open: Arc<AtomicBool>,
    ) -> Self {
        let table_limit = spec.setting(SettingId::HEADER_TABLE_SIZE);
        let increment = spec
            .connection_window_increment
            .map_or(0, WindowIncrement::get);
        let mut conn = Self {
            out: BytesMut::with_capacity(4_096),
            encoder: Encoder::new(spec.hpack.clone()),
            decoder: Decoder::new(table_limit.unwrap_or(4_096)),
            streams: BTreeMap::new(),
            next_stream_id: spec.first_stream_id(),
            peer: PeerSettings {
                max_concurrent: ASSUMED_MAX_CONCURRENT,
                initial_window: DEFAULT_WINDOW,
                max_frame_size: MIN_MAX_FRAME_SIZE,
            },
            local: LocalSettings {
                initial_window: spec
                    .setting(SettingId::INITIAL_WINDOW_SIZE)
                    .unwrap_or(DEFAULT_WINDOW),
                max_frame_size: spec
                    .setting(SettingId::MAX_FRAME_SIZE)
                    .unwrap_or(MIN_MAX_FRAME_SIZE),
                push_enabled: spec.setting(SettingId::ENABLE_PUSH) != Some(0),
            },
            send_window: i64::from(DEFAULT_WINDOW),
            recv: super::stream::RecvWindow::new(DEFAULT_WINDOW.saturating_add(increment)),
            partial: None,
            settings_received: false,
            draining: false,
            peer_go_away: None,
            commands,
            queued: VecDeque::new(),
            open,
            headers_priority: spec.headers_priority,
            pseudo_order: spec.pseudo_order,
            block: BytesMut::with_capacity(DEFAULT_TABLE_SIZE),
        };
        conn.write_preface(spec);
        conn
    }

    fn write_preface(&mut self, spec: &H2Spec) {
        self.out.put_slice(PREFACE);
        Frame::Settings(spec.settings.clone()).encode(&mut self.out);
        if let Some(increment) = spec.connection_window_increment {
            let update = WindowUpdate {
                stream_id: None,
                increment,
            };
            Frame::WindowUpdate(update).encode(&mut self.out);
        }
        for frame in &spec.priority_frames {
            Frame::Priority(*frame).encode(&mut self.out);
        }
    }

    pub(super) fn command(&mut self, command: Command) {
        match command {
            Command::Open(open) => self.submit(open),
            Command::Release { stream_id, len } => self.release(stream_id, len),
            Command::Dropped {
                stream_id,
                buffered,
            } => {
                self.release_connection(buffered);
                self.reset(stream_id, ErrorCode::CANCEL, Error::Closed);
            }
        }
    }

    fn submit(&mut self, open: Box<Open>) {
        if self.draining {
            refuse(open.respond);
            return;
        }
        self.queued.push_back(open);
        self.open_queued();
    }

    pub(super) fn open_queued(&mut self) {
        while self.has_capacity()
            && let Some(open) = self.queued.pop_front()
        {
            self.open_stream(*open);
        }
    }

    fn has_capacity(&self) -> bool {
        usize::try_from(self.peer.max_concurrent).is_ok_and(|max| self.streams.len() < max)
    }

    fn open_stream(&mut self, open: Open) {
        if open.respond.is_closed() {
            return;
        }
        let Some(stream_id) = StreamId::new(self.next_stream_id) else {
            self.stop_accepting();
            refuse(open.respond);
            return;
        };
        self.next_stream_id += 2;
        let priority = self.priority();
        let Open { request, respond } = open;
        self.block.clear();
        let pseudo = pseudo_fields(self.pseudo_order, &request);
        self.encoder
            .encode(pseudo.iter().chain(&request.headers), &mut self.block);
        let end_stream = request.body.is_empty();
        let head = BlockHead {
            stream_id,
            priority,
            end_stream,
        };
        encode_field_block(&mut self.out, head, &self.block, self.peer.max_frame_size);
        let windows = (self.peer.initial_window, self.local.initial_window);
        let stream = Stream::new(respond, request.body, windows.0, windows.1);
        self.streams.insert(stream_id, stream);
    }

    fn priority(&self) -> Option<Priority> {
        let rule = self.headers_priority?;
        let dependency = match rule.dependency {
            Dependency::Root => None,
            Dependency::Stream(stream_id) => Some(stream_id),
            Dependency::LatestOpen => self.streams.keys().next_back().copied(),
        };
        Some(Priority {
            exclusive: rule.exclusive,
            dependency,
            weight: rule.weight,
        })
    }

    pub(super) fn flush_bodies(&mut self) {
        while self.send_window > 0 && self.out.len() < WRITE_HIGH_WATER && self.send_round() {}
    }

    fn send_round(&mut self) -> bool {
        let mut budget = SendBudget {
            window: &mut self.send_window,
            out: &mut self.out,
            max_frame_size: self.peer.max_frame_size,
        };
        let sent = self
            .streams
            .iter_mut()
            .filter(|(_, stream)| stream.wants_to_send())
            .fold(false, |sent, (&stream_id, stream)| {
                stream.send_data(stream_id, &mut budget) || sent
            });
        if sent {
            self.remove_closed();
        }
        sent
    }

    pub(super) fn remove_closed(&mut self) {
        let before = self.streams.len();
        self.streams.retain(|_, stream| !stream.is_closed());
        if self.streams.len() < before {
            self.open_queued();
        }
    }

    pub(super) fn close_if_done(&mut self, stream_id: StreamId) {
        if self.streams.get(&stream_id).is_some_and(Stream::is_closed) {
            self.streams.remove(&stream_id);
            self.open_queued();
        }
    }

    pub(super) fn release(&mut self, stream_id: StreamId, len: usize) {
        self.release_connection(len);
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return;
        };
        if matches!(stream.remote, Remote::Closed) {
            return;
        }
        if let Some(increment) = stream.recv.release(len) {
            let update = WindowUpdate {
                stream_id: Some(stream_id),
                increment,
            };
            Frame::WindowUpdate(update).encode(&mut self.out);
        }
    }

    pub(super) fn release_connection(&mut self, len: usize) {
        if let Some(increment) = self.recv.release(len) {
            let update = WindowUpdate {
                stream_id: None,
                increment,
            };
            Frame::WindowUpdate(update).encode(&mut self.out);
        }
    }

    /// Resets a live stream and tells its consumer why.
    pub(super) fn reset(&mut self, stream_id: StreamId, code: ErrorCode, error: Error) {
        let Some(stream) = self.streams.remove(&stream_id) else {
            return;
        };
        Frame::Reset(Reset { stream_id, code }).encode(&mut self.out);
        stream.fail(error);
        self.open_queued();
    }

    pub(super) fn go_away(&mut self, code: ErrorCode) {
        let go_away = GoAway {
            last_stream_id: None,
            code,
            debug: Bytes::new(),
        };
        Frame::GoAway(go_away).encode(&mut self.out);
    }

    pub(super) fn stop_accepting(&mut self) {
        self.draining = true;
        self.open.store(false, Ordering::Relaxed);
        self.queued.drain(..).for_each(|open| refuse(open.respond));
    }

    pub(super) fn is_idle(&self) -> bool {
        self.streams.is_empty() && self.queued.is_empty()
    }

    /// Fails every stream with `error` and refuses every queued request.
    pub(super) fn fail_all(&mut self, error: &Error) {
        self.stop_accepting();
        for stream in std::mem::take(&mut self.streams).into_values() {
            stream.fail(error.clone());
        }
    }
}

fn pseudo_fields(order: PseudoOrder, request: &Request) -> [Field; 4] {
    order.get().map(|pseudo| {
        let value = match pseudo {
            PseudoHeader::Method => &request.method,
            PseudoHeader::Authority => &request.authority,
            PseudoHeader::Scheme => &request.scheme,
            PseudoHeader::Path => &request.path,
        };
        Field {
            name: Bytes::from_static(pseudo.name().as_bytes()),
            value: value.clone(),
        }
    })
}
