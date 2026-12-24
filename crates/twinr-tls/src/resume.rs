use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::ssl::{
    Ssl, SslCipherRef, SslContextBuilder, SslRef, SslSession, SslSessionCacheMode, SslSessionRef,
    SslVersion,
};
use boring::x509::X509StoreContext;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::codepoint::TrustAnchorId;
use crate::connector::{TlsConnector, TlsStream, handshake};
use crate::error::Error;
use crate::spec::{Extension, TlsSpec};
use crate::{anchors, ffi};

/// The largest session kept, serialized with its ticket and the server's certificates: three
/// times a usual one. Chrome has no such limit; a server past it gets full handshakes.
const MAX_SESSION: usize = 16 * 1024;

/// Where a connection leaves the sessions its server issues.
static KEPT: LazyLock<Option<Index<Ssl, Arc<Kept>>>> = LazyLock::new(|| Ssl::new_ex_index().ok());

/// What lets one client resume TLS with one server, as Chrome keeps it: the last two TLS 1.3
/// tickets, each offered once and the newest first, or the last TLS 1.2 session, offered until it
/// expires or is replaced. Nothing is ever sent as early data.
///
/// A ticket tells the server that two connections come from the same client. Share one `Tickets`
/// only between connections that may be linked: the same identity, by the same route.
pub struct Tickets {
    connector: Arc<TlsConnector>,
    server_name: String,
    kept: Arc<Kept>,
}

#[derive(Default)]
struct Kept(Mutex<[Option<SslSession>; 2]>);

impl Tickets {
    /// No tickets yet, for connections `connector` opens to `server_name`.
    #[must_use]
    pub fn new(connector: Arc<TlsConnector>, server_name: impl Into<String>) -> Self {
        Self {
            connector,
            server_name: server_name.into(),
            kept: Arc::default(),
        }
    }

    /// [`TlsConnector::connect`] to the server of these tickets, resuming with one if the spec
    /// sets [`resumption`](crate::TlsSpec::resumption) and a ticket is left, and keeping those the
    /// server issues while the stream is read.
    ///
    /// The certificates a ticket was issued under are verified again before it is offered, and a
    /// server that refuses the ticket gets a full handshake on the same connection. A handshake
    /// that fails drops the tickets left, so the next one is full.
    ///
    /// # Errors
    ///
    /// Those of [`TlsConnector::connect`].
    pub async fn connect<S>(&self, stream: S) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let connected = handshake(self.ssl()?, stream).await;
        if connected.is_err() {
            *self.kept.lock() = [None, None];
        }
        connected
    }

    pub(crate) fn ssl(&self) -> Result<Ssl, Error> {
        let mut ssl = match self.kept.take() {
            Some(session) => self.resuming(&session)?,
            None => self.connector.ssl(&self.server_name)?,
        };
        if let Some(index) = *KEPT
            && self.connector.spec.resumption
        {
            ssl.set_ex_data(index, Arc::clone(&self.kept));
        }
        Ok(ssl)
    }

    fn resuming(&self, session: &SslSessionRef) -> Result<Ssl, Error> {
        let mut ssl = self.connector.ssl(&self.server_name)?;
        ffi::set_session(&mut ssl, session)?;
        if self.connector.still_trusts(&ssl).unwrap_or(false) {
            Ok(ssl)
        } else {
            self.connector.ssl(&self.server_name)
        }
    }
}

impl TlsConnector {
    /// Whether the certificates of the session `ssl` is about to offer still verify as they did in
    /// the handshake that sent them. BoringSSL checks none when it resumes, and one may have
    /// expired since.
    fn still_trusts(&self, ssl: &SslRef) -> Result<bool, ErrorStack> {
        let Some(chain) = ssl.peer_cert_chain() else {
            return Ok(false);
        };
        let Some(leaf) = chain.get(0) else {
            return Ok(false);
        };
        let extra = anchors::certificates(trust_anchors(&self.spec));
        X509StoreContext::new()?.init(self.context.cert_store(), leaf, chain, |context| {
            ffi::verify_as(context, ssl)?;
            Ok(ffi::verify_with_intermediates(context, &extra))
        })
    }
}

impl Kept {
    fn lock(&self) -> MutexGuard<'_, [Option<SslSession>; 2]> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, session: SslSession) {
        let mut kept = self.lock();
        let [newest, older] = &mut *kept;
        if let Some(previous) = newest.replace(session)
            && is_single_use(&previous)
        {
            *older = Some(previous);
        }
    }

    /// The newest session, unless it has expired; then the older one has too.
    fn take(&self) -> Option<SslSession> {
        let mut kept = self.lock();
        let [newest, older] = &mut *kept;
        let session = newest.take()?;
        if has_expired(&session) {
            *older = None;
            return None;
        }
        *newest = if is_single_use(&session) {
            older.take()
        } else {
            Some(session.clone())
        };
        Some(session)
    }
}

/// Has connections from `builder` hand each session their server issues to the [`Tickets`] they
/// were opened with, if any. BoringSSL keeps none itself, and by default a client drops them all.
pub(crate) fn install(builder: &mut SslContextBuilder) {
    builder.set_session_cache_mode(SslSessionCacheMode::CLIENT | SslSessionCacheMode::NO_INTERNAL);
    builder.set_new_session_callback(|ssl, session| keep(ssl, session));
}

/// Hands `session`, issued on `ssl`, to the [`Tickets`] it was opened with, if any.
pub(crate) fn keep(ssl: &SslRef, session: SslSession) {
    let kept = KEPT.and_then(|index| ssl.ex_data(index));
    if let Some(kept) = kept
        && !exchanged_rsa_keys(ssl)
        && fits(&session)
    {
        kept.put(session);
    }
}

/// Whether `session` is small enough to keep. Its serialized form, only measured, holds its key.
fn fits(session: &SslSessionRef) -> bool {
    session.to_der().is_ok_and(|mut der| {
        let length = der.len();
        ffi::wipe(&mut der);
        length <= MAX_SESSION
    })
}

fn trust_anchors(spec: &TlsSpec) -> &[TrustAnchorId] {
    for extension in &spec.extensions {
        if let Extension::TrustAnchors { ids } = extension {
            return ids;
        }
    }
    &[]
}

fn is_single_use(session: &SslSessionRef) -> bool {
    session.protocol_version() == SslVersion::TLS1_3
}

fn has_expired(session: &SslSessionRef) -> bool {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let ends = session.time().saturating_add(session.timeout().into());
    now.map_or(true, |now| now.as_secs() >= ends)
}

/// Whether the server got its keys by RSA key exchange. Chrome resumes such a session only at the
/// same server address, which a proxy hides, so twinr resumes none.
fn exchanged_rsa_keys(ssl: &SslRef) -> bool {
    let cipher = ssl.current_cipher();
    let name = cipher.and_then(SslCipherRef::standard_name);
    name.is_none_or(|name| name.starts_with("TLS_RSA_"))
}

#[cfg(test)]
mod tests;
