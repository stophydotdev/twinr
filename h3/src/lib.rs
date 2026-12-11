//! HTTP/3 for twinr: a client's first QUIC flight, transport parameters, control stream and
//! requests, every byte as a [`QuicSpec`] and an [`H3Spec`] describe.
//!
//! The TLS ClientHello inside the Initial packets comes from `twinr-tls`; this crate cuts it
//! into packets, writes the `quic_transport_parameters` extension it carries, and encodes the
//! HTTP/3 the connection then speaks.

mod chaos;
mod flight;
mod frame;
mod http;
pub mod initial;
pub mod qpack;
#[expect(
    dead_code,
    reason = "the QUIC connection that uses these lands in the pull requests stacked on this one"
)]
mod quic;
mod random;
mod spec;
mod tag;
mod transport;
mod validate;
pub mod varint;

pub use flight::{ConnectionIds, first_flight, transport_parameters};
pub use frame::{Frame, read_frames};
pub use http::{
    H3Frame, control_stream_start, data_frame_header, priority_update, read_frame, request_headers,
};
pub use quic::ConnectionError;
pub use random::{Random, SystemRandom};
pub use spec::{
    Chaos, CryptoLayout, H3Grease, H3Spec, ParameterOrder, QpackPolicy, QuicSpec, Setting,
    TransportParameters,
};
pub use tag::QuicTag;
pub use transport::{TransportParameter, decode as decode_transport_parameters};
pub use validate::Invalid;

#[cfg(test)]
mod golden_h3;
#[cfg(test)]
mod golden_netlog;
#[cfg(test)]
mod golden_quic;
#[cfg(test)]
mod testing;
