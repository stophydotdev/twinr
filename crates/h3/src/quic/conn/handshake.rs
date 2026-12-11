use std::sync::Arc;

use twinr_tls::ffi::Level;

use super::{Connection, Event, SpaceId};
use crate::quic::error::{ConnectionError, code};
use crate::quic::keys::Keys;
use crate::quic::params::{Echoed, read};

impl Connection {
    /// Hands TLS the CRYPTO bytes now in order at `space`, and acts on what it produced.
    pub(super) fn on_crypto(&mut self, space: SpaceId, offset: u64, data: &[u8]) {
        let recv = &mut self.spaces.get_mut(space).crypto_recv;
        if recv.insert(offset, data, false).is_err() {
            return self.fail(
                code::CRYPTO_BUFFER_EXCEEDED,
                "too much CRYPTO data out of order",
            );
        }
        let bytes = recv.read();
        if bytes.is_empty() {
            return;
        }
        let level = match space {
            SpaceId::Initial => Level::Initial,
            SpaceId::Handshake => Level::Handshake,
            SpaceId::Data => Level::Application,
        };
        let result = self
            .tls
            .provide(level, &bytes)
            .and_then(|()| self.tls.advance());
        self.on_tls_events();
        if let Err(error) = result {
            return self.on_tls_error(error);
        }
        if self.tls.is_done() && !self.connected {
            self.on_handshake_done();
        }
    }

    fn on_tls_error(&mut self, error: twinr_tls::Error) {
        if self.error.is_none() {
            self.close
                .get_or_insert((code::CRYPTO_ERROR, false, Vec::new()));
            self.error = Some(ConnectionError::Tls(Arc::new(error)));
        }
    }

    fn on_tls_events(&mut self) {
        let events = self.tls.take_events();
        let read =
            (events.read.into_iter()).filter_map(|secret| Some((space_of(secret.level)?, secret)));
        for (space, secret) in read {
            self.spaces.get_mut(space).read = Keys::new(secret.cipher, &secret.secret).ok();
        }
        let write =
            (events.write.into_iter()).filter_map(|secret| Some((space_of(secret.level)?, secret)));
        for (space, secret) in write {
            self.spaces.get_mut(space).write = Keys::new(secret.cipher, &secret.secret).ok();
        }
        let handshake = (events.handshake.into_iter())
            .filter_map(|(level, bytes)| Some((space_of(level)?, bytes)));
        for (space, bytes) in handshake {
            self.spaces.get_mut(space).crypto_send.write(&bytes);
        }
        if let Some(alert) = events.alert {
            self.close = Some((code::CRYPTO_ERROR + u64::from(alert), false, Vec::new()));
        }
    }

    fn on_handshake_done(&mut self) {
        let echoed = Echoed {
            original_dcid: &self.original_dcid,
            server_scid: self.server_scid.as_deref().unwrap_or_default(),
            retry_scid: self.retry_scid.as_deref(),
        };
        match read(self.tls.peer_transport_parameters(), &echoed) {
            Ok(params) => {
                self.recovery.max_ack_delay = params.max_ack_delay;
                self.peer = Some(params);
                self.connected = true;
                self.events.push_back(Event::Connected);
            }
            Err(reason) => self.fail(code::TRANSPORT_PARAMETER_ERROR, reason),
        }
    }
}

/// The space TLS means by `level`; 0-RTT is never used.
const fn space_of(level: Level) -> Option<SpaceId> {
    match level {
        Level::Initial => Some(SpaceId::Initial),
        Level::Handshake => Some(SpaceId::Handshake),
        Level::Application => Some(SpaceId::Data),
        Level::EarlyData => None,
    }
}
