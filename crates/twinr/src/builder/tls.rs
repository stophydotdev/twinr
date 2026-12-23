use std::env;
use std::ffi::OsString;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::tls::{Extension, Gap, Roots, TlsConnector, TlsSpec};

use super::SessionBuilder;
use crate::error::Error;

impl SessionBuilder {
    /// Lets the session leave out ClientHello extensions BoringSSL cannot send
    /// ([`Gap::MissingExtension`]). Any other gap, or one not listed, still fails the build.
    ///
    /// The ClientHello then differs from the browser's: JA4 counts one extension fewer, its
    /// extension hash and JA3 change, and a server that checks for the extension can tell.
    #[must_use]
    pub fn accept_tls_gaps(mut self, gaps: impl IntoIterator<Item = Gap>) -> Self {
        self.accepted_gaps.extend(gaps);
        self
    }
}

/// What a connector depends on: the spec, the roots, the gaps accepted, and the two variables
/// [`Roots::System`] reads.
type Key = (TlsSpec, Roots, Vec<Gap>, [Option<OsString>; 2]);

static SHARED: Mutex<Vec<(Key, Weak<TlsConnector>)>> = Mutex::new(Vec::new());

/// The connector every live session with the same [`Key`] shares: each holds a BoringSSL context
/// of about 200 KiB that a connection only reads.
pub(super) fn connector(
    spec: &TlsSpec,
    roots: &Roots,
    accepted: &[Gap],
) -> Result<Arc<TlsConnector>, Error> {
    let variables = ["SSL_CERT_FILE", "SSL_CERT_DIR"].map(env::var_os);
    let key = (spec.clone(), roots.clone(), accepted.to_vec(), variables);
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    shared.retain(|(_, connector)| connector.strong_count() > 0);
    let live = shared.iter().find(|(built, _)| *built == key);
    if let Some(connector) = live.and_then(|(_, connector)| connector.upgrade()) {
        return Ok(connector);
    }
    let connector = Arc::new(build(spec, roots, accepted)?);
    shared.push((key, Arc::downgrade(&connector)));
    Ok(connector)
}

fn build(spec: &TlsSpec, roots: &Roots, accepted: &[Gap]) -> Result<TlsConnector, Error> {
    let gaps = match TlsConnector::new(spec, roots) {
        Err(crate::tls::Error::Unsupported(gaps)) => gaps,
        built => return built.map_err(Error::Tls),
    };
    let refused: Vec<Gap> = gaps
        .iter()
        .filter(|gap| !accepted.contains(gap))
        .cloned()
        .collect();
    if !refused.is_empty() {
        return Err(Error::Tls(crate::tls::Error::Unsupported(refused)));
    }
    let mut sendable = spec.clone();
    for gap in &gaps {
        if let Gap::MissingExtension(kind) = gap {
            let kept = |extension: &Extension| extension.kind() != *kind;
            sendable.extensions.retain(kept);
        } else {
            let reason = format!("a session accepts only a missing extension, not: {gap}");
            return Err(Error::Conflict(reason));
        }
    }
    TlsConnector::new(&sendable, roots).map_err(Error::Tls)
}
