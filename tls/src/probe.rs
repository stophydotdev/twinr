//! The first flight of a handshake, run in memory: the ClientHello a configured `SSL` sends.

use std::io::{self, Read, Write};

use boring::ssl::{HandshakeError, Ssl};

use crate::error::Error;
use crate::hello::{ClientHello, read_client_hello};

/// A peer that takes every byte and never answers, so the handshake stops after its first flight.
#[derive(Default)]
struct Silent {
    written: Vec<u8>,
}

impl Read for Silent {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl Write for Silent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts a handshake on `ssl` against a silent peer and parses the ClientHello it wrote.
pub(crate) fn client_hello(ssl: Ssl) -> Result<ClientHello, Error> {
    let written = match ssl.connect(Silent::default()) {
        Err(HandshakeError::WouldBlock(waiting)) => waiting.get_ref().written.clone(),
        Err(HandshakeError::SetupFailure(stack)) => return Err(Error::Tls(stack)),
        Err(HandshakeError::Failure(failed)) => {
            return Err(Error::Handshake(failed.error().to_string()));
        }
        Ok(_) => {
            return Err(Error::Handshake(
                "a silent peer completed the handshake".to_owned(),
            ));
        }
    };
    let records = read_client_hello(&mut written.as_slice())
        .map_err(|error| Error::Handshake(format!("unreadable ClientHello: {error}")))?;
    ClientHello::parse(&records.message)
        .map_err(|error| Error::Handshake(format!("unreadable ClientHello: {error}")))
}
