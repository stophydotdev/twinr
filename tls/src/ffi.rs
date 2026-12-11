//! twinr's only unsafe code, here and in `ffi/`: safe calls into the BoringSSL functions
//! `boring` does not wrap.
//!
//! Each takes the connection as a [`SslRef`], whose pointer `boring` keeps valid for the borrow;
//! a setter takes it by `&mut`, so nothing else touches the `SSL` during the call. BoringSSL
//! copies every buffer a setter is given before it returns.

use std::ffi::c_int;
use std::{ptr, slice};

use boring::error::ErrorStack;
use boring::ssl::{SslContextBuilder, SslRef};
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

/// Offers the TLS 1.3 `suites` in this order; fails for a suite BoringSSL lacks, or a repeat.
#[expect(
    unsafe_code,
    reason = "SSL_set1_tls13_ciphers copies suites.len() IDs from a live slice, with no flags (null is allowed)"
)]
pub(crate) fn set_tls13_ciphers(ssl: &mut SslRef, suites: &[u16]) -> Result<(), ErrorStack> {
    let (list, length) = (suites.as_ptr(), suites.len());
    succeeded(unsafe {
        boring_sys::SSL_set1_tls13_ciphers(ssl.as_ptr(), list, ptr::null(), length)
    })
}

/// A BoringSSL setter that copies a list of 16-bit codepoints into a connection's configuration.
pub(crate) type ListSetter = unsafe extern "C" fn(*mut boring_sys::SSL, *const u16, usize) -> c_int;
/// The ClientHello extensions in order, while extensions are not permuted.
pub(crate) const EXTENSION_ORDER: ListSetter = boring_sys::SSL_set_extension_order;
/// What `supported_groups` sends in place of the groups the connection accepts.
pub(crate) const CLIENT_HELLO_GROUPS: ListSetter = boring_sys::SSL_set1_client_hello_groups;
/// The groups given a key share, in the order of the groups accepted.
pub(crate) const KEY_SHARES: ListSetter = boring_sys::SSL_set1_client_key_shares;
/// The schemes offered for a delegated credential (RFC 9345), which a server's must use.
pub(crate) const DELEGATED_CREDENTIALS: ListSetter =
    boring_sys::SSL_set1_delegated_credential_schemes;

/// Hands `values` to `setter`, which fails for a list BoringSSL refuses.
#[expect(
    unsafe_code,
    reason = "each ListSetter copies values.len() codepoints from a live slice before it returns"
)]
pub(crate) fn set_list(
    ssl: &mut SslRef,
    setter: ListSetter,
    values: &[u16],
) -> Result<(), ErrorStack> {
    succeeded(unsafe { setter(ssl.as_ptr(), values.as_ptr(), values.len()) })
}

/// Sends `limit` in `record_size_limit` (RFC 8449) and keeps sent records within the server's;
/// fails for a limit under 16,385.
#[expect(unsafe_code, reason = "SSL_set_record_size_limit only stores a number")]
pub(crate) fn set_record_size_limit(ssl: &mut SslRef, limit: u16) -> Result<(), ErrorStack> {
    succeeded(unsafe { boring_sys::SSL_set_record_size_limit(ssl.as_ptr(), limit) })
}

/// Fixes the GREASE ECH payload at `length` bytes, or BoringSSL's random length when zero, and
/// picks its AEAD at random per connection when `random_aead`.
#[expect(
    unsafe_code,
    reason = "SSL_set_ech_grease_shape only stores a number and a flag"
)]
pub(crate) fn set_ech_grease_shape(ssl: &mut SslRef, length: u16, random_aead: bool) {
    let random = c_int::from(random_aead);
    unsafe { boring_sys::SSL_set_ech_grease_shape(ssl.as_ptr(), length, random) }
}

/// Lets connections from `builder` take a certificate compressed with zstd (RFC 8879 algorithm
/// 3), which the `boring` API has no constant for.
#[expect(
    unsafe_code,
    reason = "SSL_CTX_add_cert_compression_alg stores a pointer to a function that lives for the program"
)]
pub(crate) fn add_zstd_decompression(builder: &mut SslContextBuilder) -> Result<(), ErrorStack> {
    let decompress: boring_sys::ssl_cert_decompression_func_t = Some(decompress_zstd);
    succeeded(unsafe {
        boring_sys::SSL_CTX_add_cert_compression_alg(builder.as_ptr(), 3, None, decompress)
    })
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes input_len live bytes at `input` and a writable `out`, and owns the CRYPTO_BUFFER copy written there"
)]
unsafe extern "C" fn decompress_zstd(
    _: *mut boring_sys::SSL,
    out: *mut *mut boring_sys::CRYPTO_BUFFER,
    uncompressed_len: usize,
    input: *const u8,
    input_len: usize,
) -> c_int {
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let Some(inflated) = crate::compress::zstd(input, uncompressed_len) else {
        return 0;
    };
    let (data, length) = (inflated.as_ptr(), inflated.len());
    let buffer = unsafe { boring_sys::CRYPTO_BUFFER_new(data, length, ptr::null_mut()) };
    if buffer.is_null() {
        return 0;
    }
    unsafe { *out = buffer };
    1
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

/// Serves `dc`, a delegated credential for the DER certificate `leaf` with key `key`, as the only
/// credential of every connection `builder` makes.
#[cfg(test)]
#[expect(
    unsafe_code,
    reason = "each call reads live buffers or pointers BoringSSL just returned; the setters take their own references, so freeing ours after is sound"
)]
pub(crate) fn add_delegated_credential(
    builder: &mut SslContextBuilder,
    leaf: &[u8],
    key: &boring::pkey::PKeyRef<boring::pkey::Private>,
    dc: &[u8],
) -> Result<(), ErrorStack> {
    unsafe {
        let credential = boring_sys::SSL_CREDENTIAL_new_delegated();
        let dc = boring_sys::CRYPTO_BUFFER_new(dc.as_ptr(), dc.len(), ptr::null_mut());
        let leaf = boring_sys::CRYPTO_BUFFER_new(leaf.as_ptr(), leaf.len(), ptr::null_mut());
        let chain = [leaf];
        let allocated = !credential.is_null() && !dc.is_null() && !leaf.is_null();
        let set = allocated
            && boring_sys::SSL_CREDENTIAL_set1_delegated_credential(credential, dc) == 1
            && boring_sys::SSL_CREDENTIAL_set1_private_key(credential, key.as_ptr()) == 1
            && boring_sys::SSL_CREDENTIAL_set1_cert_chain(credential, chain.as_ptr(), 1) == 1
            && boring_sys::SSL_CTX_add1_credential(builder.as_ptr(), credential) == 1;
        boring_sys::CRYPTO_BUFFER_free(leaf);
        boring_sys::CRYPTO_BUFFER_free(dc);
        boring_sys::SSL_CREDENTIAL_free(credential);
        succeeded(c_int::from(set))
    }
}

fn succeeded(result: c_int) -> Result<(), ErrorStack> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}
