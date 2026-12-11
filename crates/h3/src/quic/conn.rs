//! The connection's state and what its user calls: open, write, read, reset, close.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use twinr_tls::{Alpn, QuicTls, TlsConnector};

use crate::flight::{ConnectionIds, FlightPacket, first_flight_packets, transport_parameters};
use crate::initial::secrets;
use crate::quic::error::{ConnectionError, code};
use crate::quic::keys::Keys;
use crate::quic::params::PeerParams;
use crate::quic::ranges::Ranges;
use crate::quic::recovery::{Flight, Recovery, Sent, SentPacket};
use crate::quic::stream::{RecvBuf, SendBuf};
use crate::random::Random;
use crate::spec::QuicSpec;
use crate::transport::decode;

mod draft;
mod frames;
mod handshake;
mod limits;
mod receive;
mod streams;
mod timers;
mod transmit;

pub(crate) use limits::Limits;

/// CRYPTO bytes one level buffers out of order before `CRYPTO_BUFFER_EXCEEDED`.
const CRYPTO_BUFFER: u64 = 64 * 1024;

/// A packet number space (RFC 9000 section 12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpaceId {
    Initial,
    Handshake,
    Data,
}

/// The three spaces.
#[derive(Debug, Default)]
pub(crate) struct Spaces {
    initial: Space,
    handshake: Space,
    data: Space,
}

impl Spaces {
    pub(crate) const fn get(&self, id: SpaceId) -> &Space {
        match id {
            SpaceId::Initial => &self.initial,
            SpaceId::Handshake => &self.handshake,
            SpaceId::Data => &self.data,
        }
    }

    pub(crate) const fn get_mut(&mut self, id: SpaceId) -> &mut Space {
        match id {
            SpaceId::Initial => &mut self.initial,
            SpaceId::Handshake => &mut self.handshake,
            SpaceId::Data => &mut self.data,
        }
    }
}

/// What happened that the connection's user must act on.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Event {
    /// The handshake finished: streams can open.
    Connected,
    /// The stream has bytes to read, or ended.
    Readable(u64),
    /// The peer reset the stream's receiving side.
    Reset { id: u64, code: u64 },
    /// The peer asked us to stop sending on the stream.
    StopSending { id: u64, code: u64 },
}

/// One packet number space.
#[derive(Debug, Default)]
pub(crate) struct Space {
    read: Option<Keys>,
    write: Option<Keys>,
    crypto_send: SendBuf,
    crypto_recv: RecvBuf,
    received: Ranges,
    largest_received_at: Option<Instant>,
    ack_pending: bool,
    unacked_eliciting: u32,
    ack_deadline: Option<Instant>,
    next_number: u64,
    flight: Flight,
    probe: bool,
}

impl Space {
    /// A space whose keys TLS has yet to give.
    fn level() -> Self {
        Self {
            crypto_send: SendBuf::new(u64::MAX),
            crypto_recv: RecvBuf::new(CRYPTO_BUFFER),
            ..Self::default()
        }
    }

    /// Records one packet of the first flight as sent, and returns its datagram.
    fn record_first(
        &mut self,
        recovery: &mut Recovery,
        packet: FlightPacket,
        now: Instant,
    ) -> Vec<u8> {
        let frames = (packet.crypto.iter())
            .map(|&(offset, len)| Sent::Crypto { offset, len })
            .collect();
        let sent = SentPacket {
            time: now,
            size: u64::try_from(packet.datagram.len()).unwrap_or(0),
            eliciting: true,
            frames,
        };
        recovery.on_sent(&mut self.flight, self.next_number, sent);
        self.next_number += 1;
        packet.datagram
    }
}

/// The Initial space with its keys and the ClientHello queued as sent.
fn initial_space(
    spec: &QuicSpec,
    destination: &[u8],
    hello: &[u8],
) -> Result<Space, ConnectionError> {
    let (client, server) = secrets(destination).map_err(|_| crypto_error())?;
    let mut initial = Space {
        write: Some(Keys::new(0x1301, &client).map_err(|_| crypto_error())?),
        read: Some(Keys::new(0x1301, &server).map_err(|_| crypto_error())?),
        next_number: spec.first_packet_number,
        ..Space::level()
    };
    initial.crypto_send.write(hello);
    initial.crypto_send.next(hello.len(), u64::MAX);
    Ok(initial)
}

fn tls_error(error: twinr_tls::Error) -> ConnectionError {
    ConnectionError::Tls(Arc::new(error))
}

const fn crypto_error() -> ConnectionError {
    ConnectionError::Protocol {
        code: code::INTERNAL_ERROR,
        reason: "packet protection failed",
    }
}

/// One stream's halves.
#[derive(Debug, Default)]
pub(crate) struct Stream {
    send: Option<SendBuf>,
    recv: Option<RecvBuf>,
    reset: Option<(u64, bool)>,
    stop: Option<(u64, bool)>,
    max_pending: bool,
}

/// A QUIC client connection, without I/O: datagrams go in through
/// [`receive`](Connection::receive) and come out of [`transmit`](Connection::transmit).
pub(crate) struct Connection {
    tls: QuicTls,
    spec: QuicSpec,
    spaces: Spaces,
    dcid: Vec<u8>,
    original_dcid: Vec<u8>,
    server_scid: Option<Vec<u8>>,
    retry_scid: Option<Vec<u8>>,
    token: Vec<u8>,
    cids: BTreeMap<u64, Vec<u8>>,
    cid_sequence: u64,
    retire: Vec<u64>,
    recovery: Recovery,
    peer: Option<PeerParams>,
    limits: Limits,
    streams: BTreeMap<u64, Stream>,
    opened_bidi: u64,
    opened_uni: u64,
    peer_uni: u64,
    peer_bidi: u64,
    sent_data: u64,
    received_data: u64,
    read_data: u64,
    owed: Owed,
    path_response: Option<[u8; 8]>,
    events: VecDeque<Event>,
    error: Option<ConnectionError>,
    close: Option<(u64, bool, Vec<u8>)>,
    connected: bool,
    key_phase: bool,
    last_activity: Instant,
    last_sent: Instant,
}

/// Where a connection goes: the connector for its ClientHello, the persona's QUIC spec and
/// the server's name.
#[derive(Clone, Copy)]
pub(crate) struct Dial<'a> {
    pub(crate) tls: &'a TlsConnector,
    pub(crate) spec: &'a QuicSpec,
    pub(crate) host: &'a str,
    /// Whether the server's address is IPv6, which pads Initial datagrams less.
    pub(crate) ipv6: bool,
}

/// Frames owed to the peer that belong to no stream.
#[derive(Debug, Default)]
struct Owed {
    max_data: bool,
    max_uni: bool,
}

impl Connection {
    /// Starts a connection and returns it with its first flight, the datagrams to send first.
    pub(crate) fn connect(
        dial: Dial<'_>,
        random: &mut dyn Random,
        now: Instant,
    ) -> Result<(Self, Vec<Vec<u8>>), ConnectionError> {
        let mut sized = dial.spec.clone();
        if dial.ipv6 {
            sized.initial_datagram_size = sized.initial_datagram_size_ipv6;
        }
        let spec = &sized;
        let ids = ConnectionIds::random(spec, random);
        let parameters = transport_parameters(spec, &ids, random);
        let mut tls = dial.tls.quic(dial.host, &parameters).map_err(tls_error)?;
        tls.advance().map_err(tls_error)?;
        let hello = (tls.take_events().handshake.into_iter())
            .map(|(_, bytes)| bytes)
            .next()
            .unwrap_or_default();
        let flight =
            first_flight_packets(spec, &ids, &hello, random).map_err(|_| crypto_error())?;
        let mut initial = initial_space(spec, &ids.destination, &hello)?;
        let mut recovery = Recovery::default();
        let datagrams = (flight.into_iter())
            .map(|packet| initial.record_first(&mut recovery, packet, now))
            .collect();
        let connection = Self {
            tls,
            spec: spec.clone(),
            spaces: Spaces {
                initial,
                handshake: Space::level(),
                data: Space::level(),
            },
            dcid: ids.destination.clone(),
            original_dcid: ids.destination,
            server_scid: None,
            retry_scid: None,
            token: Vec::new(),
            cids: BTreeMap::new(),
            cid_sequence: 0,
            retire: Vec::new(),
            recovery,
            peer: None,
            limits: Limits::of(&decode(&parameters).unwrap_or_default()),
            streams: BTreeMap::new(),
            opened_bidi: 0,
            opened_uni: 0,
            peer_uni: 0,
            peer_bidi: 0,
            sent_data: 0,
            received_data: 0,
            read_data: 0,
            owed: Owed::default(),
            path_response: None,
            events: VecDeque::new(),
            error: None,
            close: None,
            connected: false,
            key_phase: false,
            last_activity: now,
            last_sent: now,
        };
        Ok((connection, datagrams))
    }

    /// The next event, if any.
    pub(crate) fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Why the connection ended, once it has.
    pub(crate) const fn error(&self) -> Option<&ConnectionError> {
        self.error.as_ref()
    }

    pub(crate) const fn is_closed(&self) -> bool {
        self.error.is_some()
    }

    /// Closes the connection: one packet with `CONNECTION_CLOSE` goes out with the next
    /// [`transmit`](Self::transmit), then nothing more.
    pub(crate) fn close(&mut self, code: u64, application: bool, reason: &[u8]) {
        if self.error.is_none() {
            self.close = Some((code, application, reason.to_vec()));
            self.error = Some(ConnectionError::Closed);
        }
    }

    /// Closes the connection because the peer broke QUIC.
    pub(crate) fn fail(&mut self, code: u64, reason: &'static str) {
        if self.error.is_none() {
            self.close = Some((code, false, reason.as_bytes().to_vec()));
            self.error = Some(ConnectionError::Protocol { code, reason });
        }
    }

    /// Whether the server chose `h3`.
    pub(crate) fn alpn_is_h3(&self) -> bool {
        self.tls.alpn() == Some(Alpn::H3)
    }

    /// Whether the handshake finished with a protocol other than `h3`.
    pub(crate) fn alpn_chosen_other(&self) -> bool {
        self.connected && !self.alpn_is_h3()
    }
}

#[cfg(test)]
mod tests;
