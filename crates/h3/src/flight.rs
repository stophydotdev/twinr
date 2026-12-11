use boring::error::ErrorStack;

use crate::chaos::lay_out;
use crate::frame::FlightFrame;
use crate::initial::{InitialKeys, InitialPacket};
use crate::random::Random;
use crate::spec::QuicSpec;
use crate::transport;

const TAG_LEN: usize = 16;

/// The connection IDs a client picks for a new connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionIds {
    /// The destination connection ID of the first Initial, which the Initial keys derive from.
    pub destination: Vec<u8>,
    /// The client's own connection ID, also sent as `initial_source_connection_id`.
    pub source: Vec<u8>,
}

impl ConnectionIds {
    /// Random IDs of the lengths `spec` gives.
    pub fn random(spec: &QuicSpec, random: &mut dyn Random) -> Self {
        let mut draw = |len: u8| {
            let mut id = vec![0; usize::from(len)];
            random.fill(&mut id);
            id
        };
        Self {
            destination: draw(spec.destination_cid_len),
            source: draw(spec.source_cid_len),
        }
    }
}

/// The body of the `quic_transport_parameters` extension for a connection with these IDs.
pub fn transport_parameters(
    spec: &QuicSpec,
    ids: &ConnectionIds,
    random: &mut dyn Random,
) -> Vec<u8> {
    transport::encode(
        &spec.transport_parameters,
        spec.version,
        &ids.source,
        random,
    )
}

/// The datagrams of the client's first flight: `client_hello` in Initial packets, cut into
/// CRYPTO frames and padded the way `spec` says, one packet per datagram.
///
/// # Errors
///
/// BoringSSL's error stack if deriving keys or sealing fails, which it only does when memory
/// runs out.
pub fn first_flight(
    spec: &QuicSpec,
    ids: &ConnectionIds,
    client_hello: &[u8],
    random: &mut dyn Random,
) -> Result<Vec<Vec<u8>>, ErrorStack> {
    let packets = first_flight_packets(spec, ids, client_hello, random)?;
    Ok(packets.into_iter().map(|packet| packet.datagram).collect())
}

/// One datagram of the first flight and the ClientHello ranges, offset and length, it carries.
pub(crate) struct FlightPacket {
    pub(crate) datagram: Vec<u8>,
    pub(crate) crypto: Vec<(u64, u64)>,
}

/// [`first_flight`], with what each datagram carries for loss recovery.
pub(crate) fn first_flight_packets(
    spec: &QuicSpec,
    ids: &ConnectionIds,
    client_hello: &[u8],
    random: &mut dyn Random,
) -> Result<Vec<FlightPacket>, ErrorStack> {
    let (keys, _) = InitialKeys::derive(&ids.destination)?;
    let packet = |index: usize, payload: Vec<u8>| {
        let lengths = &spec.packet_number_lengths;
        let last = lengths.last().copied().unwrap_or(1);
        let offset = u64::try_from(index).unwrap_or(u64::MAX);
        InitialPacket {
            version: spec.version,
            dcid: ids.destination.clone(),
            scid: ids.source.clone(),
            token: Vec::new(),
            packet_number: spec.first_packet_number + offset,
            packet_number_len: usize::from(lengths.get(index).copied().unwrap_or(last)),
            payload,
        }
    };
    let size = usize::from(spec.initial_datagram_size);
    let capacities: Vec<usize> = (0..spec.packet_number_lengths.len().max(1))
        .map(|index| size.saturating_sub(packet(index, Vec::new()).header_len() + TAG_LEN))
        .collect();
    let packets = lay_out(client_hello.len(), &capacities, spec.crypto, random);
    let mut datagrams = Vec::with_capacity(packets.len());
    for (index, frames) in packets.into_iter().enumerate() {
        let mut payload = Vec::with_capacity(size);
        for frame in &frames {
            frame.write(client_hello, &mut payload);
        }
        let crypto = frames.iter().filter_map(crypto_range).collect();
        let datagram = packet(index, payload).seal(&keys)?;
        datagrams.push(FlightPacket { datagram, crypto });
    }
    Ok(datagrams)
}

/// The ClientHello bytes a CRYPTO frame carries, as offset and length.
fn crypto_range(frame: &FlightFrame) -> Option<(u64, u64)> {
    let FlightFrame::Crypto { offset, len } = *frame else {
        return None;
    };
    Some((u64::try_from(offset).ok()?, u64::try_from(len).ok()?))
}
