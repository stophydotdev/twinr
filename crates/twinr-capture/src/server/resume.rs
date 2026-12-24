use std::sync::Arc;

use rustls::ServerConfig;
use rustls::crypto::ring::Ticketer;
use rustls::server::ServerSessionMemoryCache;

use super::{CaptureServer, provider};
use crate::Error;

const SESSIONS: usize = 256;
const EARLY_DATA: u32 = 16 * 1024;

impl CaptureServer {
    /// Issues two session tickets per connection, so a browser's later connections resume and
    /// each `ClientHello` of theirs carries `pre_shared_key`. The tickets allow early data, so a capture also
    /// shows whether the browser sends any.
    #[must_use]
    pub fn resume(mut self) -> Self {
        let config = Arc::make_mut(&mut self.config);
        config.session_storage = ServerSessionMemoryCache::new(SESSIONS);
        config.send_tls13_tickets = 2;
        config.max_early_data_size = EARLY_DATA;
        self
    }

    /// Speaks only TLS 1.2 and issues its session tickets, so each `ClientHello` of a
    /// browser's later connections carries one in `session_ticket`.
    ///
    /// # Errors
    ///
    /// [`Error::Tls`] if the TLS setup fails.
    pub fn resume_tls12(mut self) -> Result<Self, Error> {
        let resolver = Arc::clone(&self.config.cert_resolver);
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS12])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config
            .alpn_protocols
            .clone_from(&self.config.alpn_protocols);
        config.ticketer = Ticketer::new()?;
        self.config = Arc::new(config);
        Ok(self)
    }
}
