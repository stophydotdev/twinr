//! What tests need of BoringSSL beyond a client: a server, and a verification on its own.

use std::cell::Cell;
use std::ffi::{c_int, c_long, c_uint, c_void};
use std::sync::Arc;
use std::{ptr, slice};

use twinr_boring_sys as sys;

use super::{Certificate, Connection, Context, ErrorStack, Store, Stream, succeeded};
use crate::tls::protocol::Alpn;

const COMMON_NAME: c_int = 13;
const SERVER_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

pub(crate) const DEPTH_ZERO_SELF_SIGNED: c_int = sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
pub(crate) const HOSTNAME_MISMATCH: c_int = sys::X509_V_ERR_HOSTNAME_MISMATCH;

owned! {
    /// A private key.
    Key(EVP_PKEY, EVP_PKEY_free)
}

owned! {
    /// A verification.
    Verification(X509_STORE_CTX, X509_STORE_CTX_free)
}

owned! {
    /// Bytes BoringSSL shares.
    Shared(CRYPTO_BUFFER, CRYPTO_BUFFER_free)
}

owned! {
    /// A certificate a server offers.
    Credential(SSL_CREDENTIAL, SSL_CREDENTIAL_free)
}

thread_local! {
    static COMPRESSED: Cell<usize> = const { Cell::new(0) };
}

/// How many certificates servers on this thread compressed.
pub(crate) fn compressions() -> usize {
    COMPRESSED.get()
}

#[expect(
    unsafe_code,
    reason = "each call reads live buffers or objects held here"
)]
impl Key {
    fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let length = c_long::try_from(der.len()).unwrap();
        let mut start = der.as_ptr();
        Self::own(unsafe { sys::d2i_AutoPrivateKey(ptr::null_mut(), &raw mut start, length) })
    }
}

#[expect(
    unsafe_code,
    reason = "each call reads live buffers or objects held here"
)]
impl Shared {
    fn new(bytes: &[u8]) -> Result<Self, ErrorStack> {
        let (start, length) = (bytes.as_ptr(), bytes.len());
        Self::own(unsafe { sys::CRYPTO_BUFFER_new(start, length, ptr::null_mut()) })
    }
}

#[expect(
    unsafe_code,
    reason = "each call passes live objects, and BoringSSL takes its own references to them"
)]
impl Context {
    /// A server's settings: TLS 1.2 and 1.3, no client certificate, `alpn` alone.
    pub(crate) fn server(alpn: Alpn) -> Result<Self, ErrorStack> {
        let mut context = Self::new()?;
        context.set_versions(0x0303, 0x0304)?;
        context.set_ciphers(SERVER_CIPHERS)?;
        let select: sys::SelectAlpn = match alpn {
            Alpn::H2 => select::<true>,
            Alpn::Http11 => select::<false>,
        };
        unsafe {
            sys::SSL_CTX_set_verify(context.raw(), 0, None);
            sys::SSL_CTX_set_alpn_select_cb(context.raw(), Some(select), ptr::null_mut());
        }
        Ok(context)
    }

    pub(crate) fn set_identity(&mut self, leaf: &[u8], key: &[u8]) -> Result<(), ErrorStack> {
        let (leaf, key) = (Certificate::from_der(leaf)?, Key::from_der(key)?);
        succeeded(unsafe { sys::SSL_CTX_use_certificate(self.raw(), leaf.raw()) })?;
        succeeded(unsafe { sys::SSL_CTX_use_PrivateKey(self.raw(), key.raw()) })
    }

    /// Compresses the certificate with brotli for a client that takes it.
    pub(crate) fn compress_certificates(&mut self) -> Result<(), ErrorStack> {
        let context = self.raw();
        succeeded(unsafe {
            sys::SSL_CTX_add_cert_compression_alg(context, 2, Some(compress), None)
        })
    }

    /// Serves `delegated`, a delegated credential for the DER certificate `leaf` with the DER key
    /// `key`, as the only credential.
    pub(crate) fn set_delegated(
        &mut self,
        leaf: &[u8],
        key: &[u8],
        delegated: &[u8],
    ) -> Result<(), ErrorStack> {
        let credential = Credential::own(unsafe { sys::SSL_CREDENTIAL_new_delegated() })?;
        let (leaf, key) = (Shared::new(leaf)?, Key::from_der(key)?);
        let (raw, delegated) = (credential.raw(), Shared::new(delegated)?);
        let chain = [leaf.raw()];
        succeeded(unsafe { sys::SSL_CREDENTIAL_set1_delegated_credential(raw, delegated.raw()) })?;
        succeeded(unsafe { sys::SSL_CREDENTIAL_set1_private_key(raw, key.raw()) })?;
        succeeded(unsafe { sys::SSL_CREDENTIAL_set1_cert_chain(raw, chain.as_ptr(), 1) })?;
        succeeded(unsafe { sys::SSL_CTX_add1_credential(self.raw(), raw) })
    }
}

impl Stream {
    /// A server's side of a connection from `context`, sending `alps` settings for HTTP/2 at the
    /// codepoint it names, if any.
    #[expect(unsafe_code, reason = "SSL_set_accept_state only stores a role")]
    pub(crate) fn server(
        context: &Arc<Context>,
        alps: Option<(bool, &[u8])>,
    ) -> Result<Self, ErrorStack> {
        let mut connection = Connection::new(context)?;
        if let Some((new, settings)) = alps {
            connection.set_alps_codepoint(new);
            connection.add_application_settings(b"h2", settings)?;
        }
        unsafe { sys::SSL_set_accept_state(connection.raw()) };
        Self::new(connection)
    }
}

#[expect(
    unsafe_code,
    reason = "the buffer is writable for its length, and the name lives as long as the certificate"
)]
impl Certificate {
    pub(crate) fn common_name(&self) -> String {
        let mut text = [0_u8; 256];
        let name = unsafe { sys::X509_get_subject_name(self.raw()) };
        let (out, length) = (text.as_mut_ptr().cast(), 256);
        let written = unsafe { sys::X509_NAME_get_text_by_NID(name, COMMON_NAME, out, length) };
        let written = usize::try_from(written).unwrap_or_default();
        String::from_utf8_lossy(&text[..written]).into_owned()
    }
}

/// What BoringSSL says for a verification error.
#[expect(unsafe_code, reason = "the call reads a constant table")]
pub(crate) fn reason(error: c_int) -> &'static str {
    super::constant(unsafe { sys::X509_verify_cert_error_string(error.into()) }).unwrap()
}

#[expect(unsafe_code, reason = "SHA256 writes 32 bytes to a 32-byte array")]
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    unsafe { sys::SHA256(bytes.as_ptr(), bytes.len(), digest.as_mut_ptr()) };
    digest
}

/// Whether `leaf` with `sent` verifies against `root` alone, `extra` offered as intermediates.
#[expect(
    unsafe_code,
    reason = "every object outlives the verification, which is freed first"
)]
pub(crate) fn verifies(
    root: &Certificate,
    leaf: &Certificate,
    sent: &[Certificate],
    extra: &[Certificate],
) -> bool {
    let store = Store::new([Ok(root.clone())]).unwrap();
    unsafe {
        let chain = sys::OPENSSL_sk_new_null();
        for certificate in sent {
            assert_ne!(sys::OPENSSL_sk_push(chain, certificate.raw().cast()), 0);
        }
        let context = Verification::own(sys::X509_STORE_CTX_new()).unwrap();
        let (raw, chain) = (context.raw(), chain.cast());
        succeeded(sys::X509_STORE_CTX_init(
            raw,
            store.raw(),
            leaf.raw(),
            chain,
        ))
        .unwrap();
        let verified = super::x509::verify(raw, extra) == 1;
        assert_eq!(sys::X509_STORE_CTX_get0_untrusted(raw), chain);
        drop(context);
        sys::OPENSSL_sk_free(chain.cast());
        ErrorStack::take();
        verified
    }
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes offered_length live bytes and writable outputs; the protocol chosen lives for the program"
)]
unsafe extern "C" fn select<const H2: bool>(
    _: *mut sys::SSL,
    out: *mut *const u8,
    out_length: *mut u8,
    offered: *const u8,
    offered_length: c_uint,
    _: *mut c_void,
) -> c_int {
    let wanted = if H2 { Alpn::H2 } else { Alpn::Http11 }.id();
    let total = usize::try_from(offered_length).unwrap();
    let mut offered = unsafe { slice::from_raw_parts(offered, total) };
    while let Some((&length, rest)) = offered.split_first() {
        let (protocol, rest) = rest.split_at(usize::from(length));
        if protocol == wanted {
            unsafe { (*out, *out_length) = (wanted.as_ptr(), length) };
            return sys::SSL_TLSEXT_ERR_OK;
        }
        offered = rest;
    }
    sys::SSL_TLSEXT_ERR_NOACK
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes length live bytes at `input` and a live builder, which copies"
)]
unsafe extern "C" fn compress(
    _: *mut sys::SSL,
    out: *mut sys::CBB,
    input: *const u8,
    length: usize,
) -> c_int {
    COMPRESSED.set(COMPRESSED.get() + 1);
    let mut input = unsafe { slice::from_raw_parts(input, length) };
    let mut compressed = Vec::new();
    let params = brotli::enc::BrotliEncoderParams::default();
    brotli::BrotliCompress(&mut input, &mut compressed, &params).unwrap();
    unsafe { sys::CBB_add_bytes(out, compressed.as_ptr(), compressed.len()) }
}
