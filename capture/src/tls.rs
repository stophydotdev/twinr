//! The ClientHello: read off the socket, parsed losslessly, and shown as a readable view.

mod client_hello;
pub(crate) mod codepoint;
mod extension;
mod record;
mod view;

pub use client_hello::{ClientHello, Extension};
pub use codepoint::{Codepoint, extension_name, is_grease};
pub use extension::{Ech, ExtensionBody, ExtensionView, KeyShare, StatusRequest};
pub use record::{HelloRecords, read_client_hello};
pub use view::TlsCapture;
