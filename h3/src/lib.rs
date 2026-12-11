//! HTTP/3 for twinr: a client's QUIC transport parameters and HTTP/3 settings, every byte as a
//! [`QuicSpec`] and an [`H3Spec`] describe.

mod flight;
mod random;
mod spec;
mod tag;
mod transport;
mod validate;
pub mod varint;

pub use flight::{ConnectionIds, transport_parameters};
pub use random::{Random, SystemRandom};
pub use spec::{
    Chaos, CryptoLayout, H3Grease, H3Spec, ParameterOrder, QpackPolicy, QuicSpec, Setting,
    TransportParameters,
};
pub use tag::QuicTag;
pub use transport::{TransportParameter, decode as decode_transport_parameters};
pub use validate::Invalid;

#[cfg(test)]
mod testing;
