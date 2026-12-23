//! Reads arbitrary bytes as ClientHello records and as a bare handshake message. Every message
//! that parses rebuilds byte for byte, and every extension decodes into a view.

#![no_main]

use libfuzzer_sys::fuzz_target;
use twinr::tls::hello::{ClientHello, ExtensionView, read_client_hello};

fuzz_target!(|data: &[u8]| {
    let mut records = data;
    if let Ok(read) = read_client_hello(&mut records) {
        assert!(read.message.len() < read.bytes.len());
        assert!(data.starts_with(&read.bytes));
        check(&read.message);
    }
    check(data);
});

fn check(message: &[u8]) {
    let Ok(hello) = ClientHello::parse(message) else {
        return;
    };
    assert_eq!(hello.to_bytes().ok().as_deref(), Some(message));
    for extension in hello.extensions() {
        drop(ExtensionView::new(extension));
    }
}
