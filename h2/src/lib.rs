//! HTTP/2 for twinr: frames, HPACK and a client connection whose every byte a persona controls.
//!
//! An [`H2Spec`] carries every choice a fingerprint sees at this layer: SETTINGS and their
//! order, the connection `WINDOW_UPDATE`, PRIORITY frames, the HEADERS priority block,
//! pseudo-header order and HPACK representation choices. [`connect`] runs a client connection
//! that follows it over any tokio transport, and each [`Request`] carries its header fields in
//! the exact order they go out.

mod client;
mod error;
mod field;
pub mod frame;
pub mod hpack;
mod spec;

pub use client::{Body, Client, Driver, Request, Response, connect};
pub use error::Error;
pub use field::Field;
pub use spec::{
    Dependency, FieldName, H2Spec, HeadersPriority, HpackPolicy, Huffman, Indexing, IndexingRule,
    PseudoHeader, PseudoOrder,
};
