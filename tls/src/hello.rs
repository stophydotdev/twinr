//! The ClientHello on the wire: read from its records, parsed losslessly, and decoded into views.
//!
//! One parser for every reader: [`TlsConnector::new`](crate::TlsConnector::new) checks the
//! ClientHello it generates against its spec with it, and twinr-capture records what a real
//! browser sent with it.

mod client_hello;
mod codepoint;
mod error;
mod extension;
mod hex;
mod reader;
mod record;

pub use client_hello::{ClientHello, Extension};
pub use codepoint::{Codepoint, extension_name, is_grease, kind};
pub use error::ParseError;
pub use extension::{Ech, ExtensionBody, ExtensionView, KeyShare, StatusRequest};
pub use hex::Hex;
pub use record::{HelloRecords, MAX_MESSAGE_BYTES, read_client_hello};
