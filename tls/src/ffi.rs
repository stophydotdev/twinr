//! twinr's only unsafe code, here and in `ffi/`: safe calls into the BoringSSL functions
//! `boring` does not wrap.
//!
//! Each takes the connection as a [`SslRef`], whose pointer `boring` keeps valid for the borrow;
//! a setter takes it by `&mut`, so nothing else touches the `SSL` during the call. BoringSSL
//! copies every buffer a setter is given before it returns.

use std::ffi::c_int;
use std::{ptr, slice};

use boring::error::ErrorStack;
use boring::ssl::SslRef;
use boring::stack::Stack;
use boring::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyError};
use foreign_types::ForeignTypeRef;

mod chacha;
mod quic;

pub use chacha::chacha20_mask;
pub use quic::{Level, QuicEvents, Secret};
pub(crate) use quic::{
    do_handshake, peer_quic_transport_params, process_quic_post_handshake, provide_quic_data,
    set_quic, take_events,
};

/// Offers ALPS for the ALPN `protocol` on a client `ssl`, sending `settings` if the server
/// negotiates it. Call it before the handshake, once per protocol, in ClientHello order;
/// BoringSSL offers ALPS only in a TLS 1.3 handshake with ALPN.
///
/// # Errors
///
/// The errors BoringSSL queued: memory ran out, or `ssl` already shed its handshake configuration.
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

/// Sends ALPS at 17613 (`0x44cd`), BoringSSL's default, when `use_new`, else at 17513 (`0x4469`).
#[expect(
    unsafe_code,
    reason = "SSL_set_alps_use_new_codepoint only stores a flag in the SSL's configuration, and takes no buffer"
)]
pub fn set_alps_use_new_codepoint(ssl: &mut SslRef, use_new: bool) {
    unsafe { boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), c_int::from(use_new)) }
}

/// Pads a cleartext ClientHello of 256 to 511 bytes to 512 with the `padding` extension (RFC
/// 7685) when `enabled`, as BoringSSL did before it dropped this padding. Off by default; twinr's
/// BoringSSL patch adds the call.
#[expect(
    unsafe_code,
    reason = "SSL_set_client_hello_padding only stores a flag in the SSL's configuration, and takes no buffer"
)]
pub fn set_client_hello_padding(ssl: &mut SslRef, enabled: bool) {
    unsafe { boring_sys::SSL_set_client_hello_padding(ssl.as_ptr(), c_int::from(enabled)) }
}

/// Puts a GREASE scheme first in `signature_algorithms` when GREASE is on and `enabled`, the
/// default; off, GREASE stays everywhere else. Twinr's BoringSSL patch adds the call.
#[expect(
    unsafe_code,
    reason = "SSL_set_grease_signature_algorithm only stores a flag in the SSL's configuration, and takes no buffer"
)]
pub fn set_grease_signature_algorithm(ssl: &mut SslRef, enabled: bool) {
    unsafe { boring_sys::SSL_set_grease_signature_algorithm(ssl.as_ptr(), c_int::from(enabled)) }
}

/// Sends `ids`, the wire-format list without its 16-bit length, in the `trust_anchors` extension
/// of a client `ssl`'s ClientHello. It does not change how the certificate is verified.
///
/// # Errors
///
/// `INVALID_TRUST_ANCHOR_LIST` for an ID that is not a relative OID or overruns the list; none
/// when memory ran out or `ssl` already shed its handshake configuration.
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

/// Verifies the chain in `context` as BoringSSL would, with `extra` certificates offered as
/// untrusted intermediates beside the ones the peer sent: they can complete a path but never
/// end one, so the path still needs a trusted root and every constraint on the way holds.
#[expect(
    unsafe_code,
    reason = "X509_STORE_CTX_get0_untrusted returns the context's untrusted stack without passing ownership; X509_STORE_CTX_set_chain stores a stack pointer without taking ownership, so the stack built here outlives its use by verify_cert and the original pointer is put back before that stack drops"
)]
pub fn verify_with_intermediates(context: &mut X509StoreContextRef, extra: &[X509]) -> bool {
    let Ok(mut untrusted) = Stack::<X509>::new() else {
        context.set_error(Err(X509VerifyError::OUT_OF_MEM));
        return false;
    };
    let sent = context
        .untrusted()
        .into_iter()
        .flatten()
        .map(X509Ref::to_owned);
    if sent
        .chain(extra.iter().cloned())
        .any(|cert| untrusted.push(cert).is_err())
    {
        context.set_error(Err(X509VerifyError::OUT_OF_MEM));
        return false;
    }
    let original = unsafe { boring_sys::X509_STORE_CTX_get0_untrusted(context.as_ptr()) };
    unsafe { boring_sys::X509_STORE_CTX_set_chain(context.as_ptr(), untrusted.as_ptr()) };
    let verified = context.verify_cert().unwrap_or(false);
    unsafe { boring_sys::X509_STORE_CTX_set_chain(context.as_ptr(), original) };
    verified
}

fn succeeded(result: c_int) -> Result<(), ErrorStack> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}
