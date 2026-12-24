//! Offering a session again, and checking its certificates before that.

use boring::error::ErrorStack;
use boring::ssl::{SslRef, SslSessionRef};
use boring::x509::X509StoreContextRef;
use foreign_types::ForeignTypeRef;

use super::succeeded;

/// Offers `session` in the handshake `ssl` has not started yet. The caller passes a session made
/// with the same context as `ssl`.
#[expect(
    unsafe_code,
    reason = "SSL_set_session takes its own reference to the session and refuses one of another certificate implementation or a started handshake; crate::resume::Tickets holds the one connector its sessions come from and go to, so the contexts match"
)]
pub(crate) fn set_session(ssl: &mut SslRef, session: &SslSessionRef) -> Result<(), ErrorStack> {
    unsafe { ssl.set_session(session) }
}

/// Makes `context` verify what a handshake on `ssl` verifies: a TLS server's certificate, for
/// the host name or address and with the flags set on `ssl`.
#[expect(
    unsafe_code,
    reason = "X509_STORE_CTX_set_default reads a static C string, and X509_VERIFY_PARAM_set1 copies ssl's live parameters into the context's own; neither keeps a pointer"
)]
pub(crate) fn verify_as(context: &mut X509StoreContextRef, ssl: &SslRef) -> Result<(), ErrorStack> {
    let context = context.as_ptr();
    succeeded(unsafe { boring_sys::X509_STORE_CTX_set_default(context, c"ssl_server".as_ptr()) })?;
    succeeded(unsafe {
        let own = boring_sys::X509_STORE_CTX_get0_param(context);
        boring_sys::X509_VERIFY_PARAM_set1(own, boring_sys::SSL_get0_param(ssl.as_ptr()))
    })
}
