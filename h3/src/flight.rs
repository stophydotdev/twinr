use crate::random::Random;
use crate::spec::QuicSpec;
use crate::transport;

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
