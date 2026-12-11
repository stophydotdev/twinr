use twinr_tls::{Extension, Gap, Roots, TlsConnector, TlsSpec};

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

pub(super) fn connector(
    spec: &TlsSpec,
    roots: &Roots,
    accepted: &[Gap],
) -> Result<TlsConnector, Error> {
    let gaps = match TlsConnector::new(spec, roots) {
        Err(twinr_tls::Error::Unsupported(gaps)) => gaps,
        built => return built.map_err(Error::Tls),
    };
    let refused: Vec<Gap> = gaps
        .iter()
        .filter(|gap| !accepted.contains(gap))
        .cloned()
        .collect();
    if !refused.is_empty() {
        return Err(Error::Tls(twinr_tls::Error::Unsupported(refused)));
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
