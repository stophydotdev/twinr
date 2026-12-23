//! What every connection of a connector shares.

use std::ffi::{CString, c_int, c_void};
use std::sync::{Arc, LazyLock};
use std::{ptr, slice};

use twinr_boring_sys as sys;

use super::x509::verify;
use super::{Certificate, ErrorStack, Store, succeeded};
use crate::tls::compress::inflate;
use crate::tls::protocol::CertCompression;

owned! {
    /// The `SSL_CTX` of a [`Context`].
    Settings(SSL_CTX, SSL_CTX_free)
}

/// Certificates offered as intermediates in every verification, parsed at the first.
type Intermediates = LazyLock<Vec<Certificate>, Box<dyn FnOnce() -> Vec<Certificate> + Send>>;

/// The settings connections are made from. It verifies the peer's certificate, always.
pub(crate) struct Context {
    settings: Settings,
    intermediates: Option<Arc<Intermediates>>,
}

#[expect(
    unsafe_code,
    reason = "each setter stores numbers, or copies a live buffer or string before it returns; `settings` is live and borrowed mutably"
)]
impl Context {
    pub(crate) fn new() -> Result<Self, ErrorStack> {
        let settings = Settings::own(unsafe { sys::SSL_CTX_new(sys::TLS_method()) })?;
        let mode = sys::SSL_MODE_ENABLE_PARTIAL_WRITE | sys::SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
        unsafe { sys::SSL_CTX_set_mode(settings.raw(), mode) };
        unsafe { sys::SSL_CTX_set_verify(settings.raw(), sys::SSL_VERIFY_PEER, None) };
        Ok(Self {
            settings,
            intermediates: None,
        })
    }

    pub(super) const fn raw(&self) -> *mut sys::SSL_CTX {
        self.settings.raw()
    }

    pub(crate) fn set_versions(&mut self, min: u16, max: u16) -> Result<(), ErrorStack> {
        succeeded(unsafe { sys::SSL_CTX_set_min_proto_version(self.raw(), min) })?;
        succeeded(unsafe { sys::SSL_CTX_set_max_proto_version(self.raw(), max) })
    }

    pub(crate) fn set_grease(&mut self, enabled: bool) {
        unsafe { sys::SSL_CTX_set_grease_enabled(self.raw(), c_int::from(enabled)) };
    }

    pub(crate) fn set_permute_extensions(&mut self, enabled: bool) {
        unsafe { sys::SSL_CTX_set_permute_extensions(self.raw(), c_int::from(enabled)) };
    }

    pub(crate) fn disable_tickets(&mut self) {
        unsafe { sys::SSL_CTX_set_options(self.raw(), sys::SSL_OP_NO_TICKET) };
    }

    pub(crate) fn enable_ocsp_stapling(&mut self) {
        unsafe { sys::SSL_CTX_enable_ocsp_stapling(self.raw()) };
    }

    pub(crate) fn enable_signed_cert_timestamps(&mut self) {
        unsafe { sys::SSL_CTX_enable_signed_cert_timestamps(self.raw()) };
    }

    /// Offers the suites below TLS 1.3 a colon-separated list names, in its order.
    pub(crate) fn set_ciphers(&mut self, names: &str) -> Result<(), ErrorStack> {
        let names = CString::new(names).unwrap_or_default();
        succeeded(unsafe { sys::SSL_CTX_set_strict_cipher_list(self.raw(), names.as_ptr()) })
    }

    /// Accepts the groups a colon-separated list names, in its order.
    pub(crate) fn set_groups(&mut self, names: &str) -> Result<(), ErrorStack> {
        let names = CString::new(names).unwrap_or_default();
        succeeded(unsafe { sys::SSL_CTX_set1_curves_list(self.raw(), names.as_ptr()) })
    }

    /// Offers `protocols`, each behind its length byte. BoringSSL returns 0 for success here.
    pub(crate) fn set_alpn(&mut self, protocols: &[u8]) -> Result<(), ErrorStack> {
        let (list, length) = (protocols.as_ptr(), protocols.len());
        succeeded(1 - unsafe { sys::SSL_CTX_set_alpn_protos(self.raw(), list, length) })
    }

    /// Whether BoringSSL can verify a signature made with `scheme`; it then accepts that alone.
    pub(crate) fn knows_scheme(&mut self, scheme: u16) -> bool {
        let one = &raw const scheme;
        succeeded(unsafe { sys::SSL_CTX_set_verify_algorithm_prefs(self.raw(), one, 1) }).is_ok()
    }

    /// Offers `schemes` in `signature_algorithms` and accepts them from the server, keeping a
    /// scheme the list repeats, as Safari's does; fails for a scheme BoringSSL lacks.
    pub(crate) fn set_schemes(&mut self, schemes: &[u16]) -> Result<(), ErrorStack> {
        let (list, length) = (schemes.as_ptr(), schemes.len());
        succeeded(unsafe {
            sys::SSL_CTX_set_verify_algorithm_prefs_with_repeats(self.raw(), list, length)
        })
    }

    /// Takes a certificate compressed with `algorithm`.
    pub(crate) fn add_decompressor(
        &mut self,
        algorithm: CertCompression,
    ) -> Result<(), ErrorStack> {
        let (context, wire) = (self.raw(), algorithm.wire());
        let inflate: sys::Decompress = match algorithm {
            CertCompression::Zlib => decompress::<1>,
            CertCompression::Brotli => decompress::<2>,
            CertCompression::Zstd => decompress::<3>,
        };
        succeeded(unsafe {
            sys::SSL_CTX_add_cert_compression_alg(context, wire, None, Some(inflate))
        })
    }

    /// Trusts the roots in `store`.
    pub(crate) fn set_store(&mut self, store: &Store) {
        unsafe { sys::SSL_CTX_set_cert_store(self.raw(), store.share()) };
    }

    /// Trusts the roots at BoringSSL's default paths.
    pub(crate) fn set_default_verify_paths(&mut self) -> Result<(), ErrorStack> {
        succeeded(unsafe { sys::SSL_CTX_set_default_verify_paths(self.raw()) })
    }

    /// Offers what `load` returns as extra intermediates in every verification.
    pub(crate) fn set_intermediates(
        &mut self,
        load: impl FnOnce() -> Vec<Certificate> + Send + 'static,
    ) {
        let extra: Arc<Intermediates> = Arc::new(LazyLock::new(Box::new(load)));
        let data = Arc::as_ptr(&extra).cast_mut().cast();
        unsafe { sys::SSL_CTX_set_cert_verify_callback(self.raw(), Some(verify_chain), data) };
        self.intermediates = Some(extra);
    }
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes its live context and the Intermediates set_intermediates registered, which the Context every connection holds keeps in place"
)]
unsafe extern "C" fn verify_chain(context: *mut sys::X509_STORE_CTX, data: *mut c_void) -> c_int {
    let extra = unsafe { &*data.cast_const().cast::<Intermediates>() };
    unsafe { verify(context, extra) }
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes input_length live bytes at `input` and a writable `out`, and owns the CRYPTO_BUFFER copy written there"
)]
unsafe extern "C" fn decompress<const ALGORITHM: u16>(
    _: *mut sys::SSL,
    out: *mut *mut sys::CRYPTO_BUFFER,
    length: usize,
    input: *const u8,
    input_length: usize,
) -> c_int {
    let input = unsafe { slice::from_raw_parts(input, input_length) };
    let Some(inflated) = inflate(ALGORITHM, input, length) else {
        return 0;
    };
    let data = inflated.as_ptr();
    let buffer = unsafe { sys::CRYPTO_BUFFER_new(data, length, ptr::null_mut()) };
    unsafe { *out = buffer };
    c_int::from(!buffer.is_null())
}

/// BoringSSL's name for a cipher suite it implements.
#[expect(
    unsafe_code,
    reason = "both calls read BoringSSL's constant cipher table"
)]
pub(crate) fn cipher_name(suite: u16) -> Option<&'static str> {
    let cipher = unsafe { sys::SSL_get_cipher_by_value(suite) };
    (!cipher.is_null()).then(|| super::constant(unsafe { sys::SSL_CIPHER_get_name(cipher) }))?
}
