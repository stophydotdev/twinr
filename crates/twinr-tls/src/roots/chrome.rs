//! Chrome trusts some roots only for certificates whose SCTs predate a date, listed as
//! `logged_before` in `chrome.json`. twinr reads no SCTs, so it trusts those roots for any
//! certificate: it accepts a certificate such a root issued after its date that Chrome refuses.
//! BoringSSL refuses a chain whose root has expired, which Chrome accepts for these roots.

use std::sync::LazyLock;

use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};

pub(super) const CHROME: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/chrome_roots.rs"));

static STORE: LazyLock<Option<X509Store>> = LazyLock::new(|| {
    let mut store = X509StoreBuilder::new().ok()?;
    for (_, der) in CHROME {
        store.add_cert(X509::from_der(der).ok()?).ok()?;
    }
    Some(store.build())
});

pub(super) fn store() -> Option<&'static X509Store> {
    STORE.as_ref()
}

/// Parses the Chrome Root Store now, so the first connector that trusts it does not.
pub fn warm_roots() {
    LazyLock::force(&STORE);
}
