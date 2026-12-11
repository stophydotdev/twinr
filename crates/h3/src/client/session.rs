//! HTTP/3 over one QUIC connection, without I/O: requests in, responses out.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::oneshot;
use twinr_h2::Request;

use super::error::{Error, code};
use super::exchange::{Exchange, Response, Step};
use super::peer::PeerStream;
use crate::http::{control_stream_start, data_frame_header, priority_update, request_headers};
use crate::qpack::Decoder;
use crate::quic::{Connection, Event};
use crate::random::SystemRandom;
use crate::spec::{H3Spec, Setting};

mod server_streams;

/// Requests waiting for the connection or a stream, at most; past it they are refused.
const MAX_QUEUED: usize = 1_024;

pub(crate) type Responder = oneshot::Sender<Result<Response, Error>>;

/// A request waiting for a stream.
pub(crate) struct Queued {
    pub(crate) request: Request,
    pub(crate) limit: usize,
    pub(crate) respond: Responder,
}

struct Pending {
    exchange: Exchange,
    respond: Responder,
    fin: bool,
}

pub(crate) struct Session {
    pub(crate) conn: Connection,
    spec: H3Spec,
    decoder: Decoder,
    control: Option<u64>,
    decoder_stream: Option<u64>,
    peer: HashMap<u64, PeerStream>,
    seen_control: bool,
    settled: bool,
    requests: HashMap<u64, Pending>,
    queued: VecDeque<Queued>,
    goaway: Option<u64>,
    pub(crate) open: Arc<AtomicBool>,
}

impl Session {
    pub(crate) fn new(conn: Connection, spec: &H3Spec) -> Self {
        let capacity = (spec.settings.iter())
            .find_map(|setting| match setting {
                Setting::QpackMaxTableCapacity { value } => Some(*value),
                Setting::MaxFieldSectionSize { .. }
                | Setting::QpackBlockedStreams { .. }
                | Setting::EnableConnectProtocol { .. }
                | Setting::H3Datagram { .. } => None,
            })
            .unwrap_or(0);
        Self {
            conn,
            spec: spec.clone(),
            decoder: Decoder::new(capacity),
            control: None,
            decoder_stream: None,
            peer: HashMap::new(),
            seen_control: false,
            settled: false,
            requests: HashMap::new(),
            queued: VecDeque::new(),
            goaway: None,
            open: Arc::new(AtomicBool::new(true)),
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.control.is_some()
    }

    /// Whether nothing is in flight or waiting.
    pub(crate) fn is_idle(&self) -> bool {
        self.requests.is_empty() && self.queued.is_empty()
    }

    pub(crate) fn submit(&mut self, queued: Queued) {
        if self.goaway.is_some() || self.conn.is_closed() || self.queued.len() >= MAX_QUEUED {
            queued.respond.send(Err(Error::Refused)).ok();
            return;
        }
        self.queued.push_back(queued);
        self.start_queued();
    }

    fn start_queued(&mut self) {
        if !self.is_connected() {
            return;
        }
        while let Some(queued) = self.queued.pop_front()
            && self.start(queued)
        {}
    }

    /// Sends a queued request, or drops it if nobody waits; false, with the request back in
    /// line, while the server allows no more streams.
    fn start(&mut self, queued: Queued) -> bool {
        if queued.respond.is_closed() {
            return true;
        }
        let Some(id) = self.conn.open_bidi() else {
            self.queued.push_front(queued);
            return false;
        };
        self.write_request(id, &queued.request);
        let pending = Pending {
            exchange: Exchange::new(id, queued.limit),
            respond: queued.respond,
            fin: false,
        };
        self.requests.insert(id, pending);
        true
    }

    fn write_request(&mut self, id: u64, request: &Request) {
        let priority = request
            .headers
            .iter()
            .find(|field| field.name == "priority");
        if self.spec.priority_update
            && let (Some(priority), Some(control)) = (priority, self.control)
        {
            self.conn
                .write(control, &priority_update(id, &priority.value), false);
        }
        let mut stream = request_headers(&self.spec, request);
        if !request.body.is_empty() {
            stream.extend(data_frame_header(request.body.len()));
            stream.extend_from_slice(&request.body);
        }
        self.conn.write(id, &stream, true);
    }

    /// Acts on everything the connection reported, and cancels requests nobody waits for.
    pub(crate) fn process(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            self.on_event(event);
        }
        let abandoned: Vec<u64> = (self.requests.iter())
            .filter(|(_, pending)| pending.respond.is_closed())
            .map(|(id, _)| *id)
            .collect();
        for id in abandoned {
            self.conn.reset(id, code::REQUEST_CANCELLED);
            self.requests.remove(&id);
        }
        self.start_queued();
        if let Some(error) = self.conn.error().cloned() {
            self.fail_all(&Error::Connection(error));
        }
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Connected => self.on_connected(),
            Event::Readable(id) => self.on_readable(id),
            Event::Reset { id, code } | Event::StopSending { id, code } => self.on_reset(id, code),
        }
    }

    fn on_connected(&mut self) {
        if !self.conn.alpn_is_h3() {
            return self.conn.close(code::GENERAL_PROTOCOL_ERROR, true, b"");
        }
        let Some(id) = self.conn.open_uni() else {
            return;
        };
        self.conn.write(
            id,
            &control_stream_start(&self.spec, &mut SystemRandom),
            false,
        );
        self.control = Some(id);
    }

    fn on_readable(&mut self, id: u64) {
        let (bytes, fin) = self.conn.read(id);
        if id & 3 == 1 {
            return self.fail(
                code::STREAM_CREATION_ERROR,
                "server opened a bidirectional stream",
            );
        }
        if id & 3 == 3 {
            return self.on_peer_stream(id, &bytes, fin);
        }
        let Some(pending) = self.requests.get_mut(&id) else {
            return;
        };
        pending.fin |= fin;
        let step = pending.exchange.on_bytes(&bytes, fin, &mut self.decoder);
        self.flush_decoder();
        self.on_step(id, step);
    }

    fn on_step(&mut self, id: u64, step: Step) {
        let result = match step {
            Step::Wait => return,
            Step::Done(response) => Ok(response),
            Step::Cancel(error) => {
                self.conn.reset(id, reset_code(&error));
                Err(error)
            }
            Step::Fail(code, reason) => return self.fail(code, reason),
        };
        if let Some(pending) = self.requests.remove(&id) {
            pending.respond.send(result).ok();
        }
    }

    fn on_reset(&mut self, id: u64, error: u64) {
        if id & 3 == 3 || Some(id) == self.control || Some(id) == self.decoder_stream {
            return self.on_critical_reset(id);
        }
        if let Some(pending) = self.requests.remove(&id) {
            self.conn.reset(id, code::REQUEST_CANCELLED);
            pending.respond.send(Err(Error::Reset(error))).ok();
        }
    }

    fn on_critical_reset(&mut self, id: u64) {
        if self
            .peer
            .get(&id)
            .is_some_and(|stream| !matches!(stream, PeerStream::Ignored))
        {
            self.fail(
                code::CLOSED_CRITICAL_STREAM,
                "server reset a critical stream",
            );
        }
    }

    /// Closes the connection with an HTTP/3 error, failing every request.
    pub(crate) fn fail(&mut self, code: u64, reason: &'static str) {
        self.conn.close(code, true, reason.as_bytes());
        self.fail_all(&Error::Protocol { code, reason });
    }

    pub(crate) fn fail_all(&mut self, error: &Error) {
        self.open.store(false, Ordering::Relaxed);
        for (_, pending) in self.requests.drain() {
            pending.respond.send(Err(error.clone())).ok();
        }
        for queued in self.queued.drain(..) {
            queued.respond.send(Err(error.clone())).ok();
        }
    }

    /// Closes the connection cleanly, as when every handle is gone.
    pub(crate) fn shut_down(&mut self) {
        self.conn.close(code::NO_ERROR, true, b"");
        self.fail_all(&Error::Refused);
    }
}

/// The code a request stream is reset with when its response fails: `H3_MESSAGE_ERROR` for a
/// malformed one (RFC 9114 section 4.1.2), `H3_REQUEST_CANCELLED` otherwise.
const fn reset_code(error: &Error) -> u64 {
    if matches!(error, Error::Malformed(_)) {
        code::MESSAGE_ERROR
    } else {
        code::REQUEST_CANCELLED
    }
}
