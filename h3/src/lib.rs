//! HTTP/3 for twinr: a client's first QUIC flight and transport parameters, every byte as a
//! [`QuicSpec`] describes, and the [`H3Spec`] its HTTP/3 follows.
//!
//! The TLS ClientHello inside the Initial packets comes from `twinr-tls`; this crate cuts it
//! into packets and writes the `quic_transport_parameters` extension it carries.

mod chaos;
mod flight;
mod frame;
pub mod initial;
mod random;
mod spec;
mod tag;
mod transport;
mod validate;
pub mod varint;

pub use flight::{ConnectionIds, first_flight, transport_parameters};
pub use frame::{Frame, read_frames};
pub use random::{Random, SystemRandom};
pub use spec::{
    Chaos, CryptoLayout, H3Grease, H3Spec, ParameterOrder, QpackPolicy, QuicSpec, Setting,
    TransportParameters,
};
pub use tag::QuicTag;
pub use transport::{TransportParameter, decode as decode_transport_parameters};
pub use validate::Invalid;

#[cfg(test)]
mod golden_quic;
#[cfg(test)]
mod testing;
