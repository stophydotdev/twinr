//! The Chrome Root Store: the roots Chrome trusts for TLS on every platform since Chrome 105,
//! from Chromium's `net/data/ssl/chrome_root_store/root_store.certs`, at the commit and Chrome
//! version `roots/chrome.json` records. `cargo xtask roots` writes them.
//!
//! Chrome trusts some roots only for certificates whose SCTs predate a date, listed as
//! `logged_before` in `chrome.json`. twinr reads no SCTs, so it trusts those roots for any
//! certificate: it accepts a certificate such a root issued after its date that Chrome refuses.
//! BoringSSL refuses a chain whose root has expired, which Chrome accepts for these roots.

use std::sync::LazyLock;

use crate::tls::ffi::{Certificate, Store};

/// Each root's SHA-256 in hex and its certificate in DER, which parses in half the time PEM does.
pub(super) const CHROME: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/roots.rs"));

/// A store of every root in [`CHROME`], built once per process; `None` if BoringSSL could not
/// allocate it or a root does not parse, which the tests rule out.
static STORE: LazyLock<Option<Store>> = LazyLock::new(|| {
    let roots = CHROME.iter().map(|(_, der)| Certificate::from_der(der));
    Store::new(roots).ok()
});

/// The store, shared by every connector that trusts Chrome's roots.
pub(super) fn store() -> Option<&'static Store> {
    STORE.as_ref()
}

/// Parses the Chrome Root Store now, so the first connector that trusts it does not.
pub fn warm_roots() {
    LazyLock::force(&STORE);
}
