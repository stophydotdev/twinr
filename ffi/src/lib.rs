//! The only unsafe code in twinr: safe calls into BoringSSL functions the `boring` crate does
//! not wrap, each on the `SSL` of one connection.
//!
//! Every function takes the connection as a [`SslRef`], whose pointer `boring` keeps valid for
//! the borrow; a setter takes it by `&mut`, so nothing else touches the `SSL` during the call.
//! BoringSSL copies every buffer a setter is given before it returns.

use std::ffi::c_int;
use std::{ptr, slice};

use boring::error::ErrorStack;
use boring::ssl::SslRef;
use foreign_types::ForeignTypeRef;

/// Offers ALPS (`application_settings`) for the ALPN protocol `protocol` on a client `ssl`,
/// sending `settings` when the server negotiates that protocol and supports ALPS.
///
/// Call it before the handshake, once per protocol, in the order the ClientHello lists them.
/// BoringSSL requires `protocol` to be in the connection's ALPN list too, and offers ALPS only
/// in a TLS 1.3 handshake with ALPN.
///
/// # Errors
///
/// The errors BoringSSL queued when it refuses: memory ran out, or `ssl` already shed its
/// handshake configuration.
#[expect(
    unsafe_code,
    reason = "SSL_add_application_settings reads protocol.len() and settings.len() bytes from two live slices and copies both into the SSL's configuration (ALPSConfig::CopyFrom) before it returns, so no borrow outlives the call"
)]
pub fn add_application_settings(
    ssl: &mut SslRef,
    protocol: &[u8],
    settings: &[u8],
) -> Result<(), ErrorStack> {
    let added = unsafe {
        boring_sys::SSL_add_application_settings(
            ssl.as_ptr(),
            protocol.as_ptr(),
            protocol.len(),
            settings.as_ptr(),
            settings.len(),
        )
    };
    succeeded(added)
}

/// Picks the ALPS codepoint `ssl` sends: 17613 (`0x44cd`) when `use_new` is true, BoringSSL's
/// default, or 17513 (`0x4469`). It does nothing once `ssl` has shed its handshake configuration.
#[expect(
    unsafe_code,
    reason = "SSL_set_alps_use_new_codepoint only stores a flag in the SSL's configuration, and takes no buffer"
)]
pub fn set_alps_use_new_codepoint(ssl: &mut SslRef, use_new: bool) {
    unsafe { boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), c_int::from(use_new)) }
}

/// Sends `ids` in the `trust_anchors` extension (`0xca34`) of a client `ssl`'s ClientHello.
///
/// `ids` is the list in wire format, without its 16-bit length: each trust anchor ID, a relative
/// OID of 1 to 32 bytes, behind an 8-bit length. An empty list still sends the extension, empty.
/// It changes only what the ClientHello asks for, not how the certificate is verified.
///
/// # Errors
///
/// The errors BoringSSL queued when it refuses: `INVALID_TRUST_ANCHOR_LIST` for an ID that is
/// not such an OID or overruns the list, or none when memory ran out or `ssl` already shed its
/// handshake configuration.
#[expect(
    unsafe_code,
    reason = "SSL_set1_requested_trust_anchors reads ids.len() bytes from a live slice, validates them and copies them into the SSL's configuration (Array::CopyFrom) before it returns, so no borrow outlives the call"
)]
pub fn set_requested_trust_anchors(ssl: &mut SslRef, ids: &[u8]) -> Result<(), ErrorStack> {
    let set = unsafe {
        boring_sys::SSL_set1_requested_trust_anchors(ssl.as_ptr(), ids.as_ptr(), ids.len())
    };
    succeeded(set)
}

/// The ALPS settings the peer sent, when ALPS was negotiated on `ssl`; possibly empty.
#[must_use]
#[expect(
    unsafe_code,
    reason = "SSL_get0_peer_application_settings points into the SSL's session, which BoringSSL keeps until the SSL is next modified; the slice borrows ssl, so no safe call can modify it meanwhile, the pattern boring's selected_alpn_protocol follows"
)]
pub fn peer_application_settings(ssl: &SslRef) -> Option<&[u8]> {
    let ssl = ssl.as_ptr();
    if unsafe { boring_sys::SSL_has_application_settings(ssl) } == 0 {
        return None;
    }
    let mut data = ptr::null();
    let mut length = 0;
    unsafe { boring_sys::SSL_get0_peer_application_settings(ssl, &raw mut data, &raw mut length) };
    if data.is_null() {
        return Some(&[]);
    }
    Some(unsafe { slice::from_raw_parts(data, length) })
}

/// BoringSSL's convention for these setters: one on success, zero on failure.
fn succeeded(result: c_int) -> Result<(), ErrorStack> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

#[cfg(test)]
mod tests {
    use boring::ssl::{Ssl, SslContext, SslMethod};

    use super::{peer_application_settings, set_requested_trust_anchors};

    fn client() -> Ssl {
        let context = SslContext::builder(SslMethod::tls()).unwrap().build();
        Ssl::new(&context).unwrap()
    }

    #[test]
    fn a_malformed_trust_anchor_list_is_refused_with_boringssl_reason() {
        let mut ssl = client();
        let refused = set_requested_trust_anchors(&mut ssl, &[0]).unwrap_err();
        assert!(
            refused.to_string().contains("INVALID_TRUST_ANCHOR_LIST"),
            "{refused}"
        );
        assert!(set_requested_trust_anchors(&mut ssl, &[5, 0x82, 0xdf, 0x13, 0x02, 0x01]).is_ok());
    }

    #[test]
    fn no_alps_settings_before_a_handshake() {
        assert_eq!(peer_application_settings(&client()), None);
    }
}
