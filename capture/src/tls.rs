//! The TLS half of a capture, read with `twinr-tls`'s ClientHello parser, re-exported here.

mod view;

pub use twinr_tls::hello::{
    ClientHello, Codepoint, Ech, Extension, ExtensionBody, ExtensionView, HelloRecords, Hex,
    KeyShare, ParseError, StatusRequest, extension_name, is_grease, kind, read_client_hello,
};
pub use view::TlsCapture;
