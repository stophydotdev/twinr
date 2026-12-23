//! Certificates, the roots a connection trusts, and chain verification with extra intermediates.

use std::ffi::{c_int, c_long};
use std::ptr;

use twinr_boring_sys as sys;

use super::{ErrorStack, succeeded};

owned! {
    /// A parsed certificate.
    Certificate(X509, X509_free)
}

owned! {
    /// The root certificates a connection trusts.
    Store(X509_STORE, X509_STORE_free)
}

impl Certificate {
    #[expect(
        unsafe_code,
        reason = "d2i_X509 reads der.len() bytes from a live slice and copies what it keeps"
    )]
    pub(crate) fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
        let length = c_long::try_from(der.len()).unwrap_or(c_long::MAX);
        let mut start = der.as_ptr();
        Self::own(unsafe { sys::d2i_X509(ptr::null_mut(), &raw mut start, length) })
    }

    /// Every certificate in a PEM bundle, none for text that holds no PEM block.
    #[expect(
        unsafe_code,
        reason = "the BIO reads pem.len() bytes of a live slice and is freed before it ends; the other calls take no pointer but it"
    )]
    pub(crate) fn from_pem_bundle(pem: &[u8]) -> Result<Vec<Self>, ErrorStack> {
        let length = isize::try_from(pem.len()).unwrap_or(isize::MAX);
        let bio = unsafe { sys::BIO_new_mem_buf(pem.as_ptr().cast(), length) };
        if bio.is_null() {
            return Err(ErrorStack::take());
        }
        let mut found = Vec::new();
        let ended = loop {
            let next =
                unsafe { sys::PEM_read_bio_X509(bio, ptr::null_mut(), None, ptr::null_mut()) };
            let last = unsafe { sys::ERR_peek_last_error() };
            match Self::own(next) {
                Ok(certificate) => found.push(certificate),
                Err(_) if (last >> 24, last & 0xfff) == NO_MORE_PEM => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        unsafe { sys::BIO_free(bio) };
        ended.map(|()| found)
    }
}

/// The library and reason BoringSSL packs into the error for text with no further PEM block.
const NO_MORE_PEM: (u32, u32) = (sys::ERR_LIB_PEM, sys::PEM_R_NO_START_LINE);

impl Clone for Certificate {
    #[expect(
        unsafe_code,
        reason = "X509_up_ref adds the reference the new value owns"
    )]
    fn clone(&self) -> Self {
        unsafe { sys::X509_up_ref(self.raw()) };
        Self(self.0)
    }
}

impl Store {
    #[expect(
        unsafe_code,
        reason = "X509_STORE_add_cert takes its own reference to a live certificate"
    )]
    pub(crate) fn new(
        roots: impl IntoIterator<Item = Result<Certificate, ErrorStack>>,
    ) -> Result<Self, ErrorStack> {
        let store = Self::own(unsafe { sys::X509_STORE_new() })?;
        for root in roots {
            let root = root?;
            succeeded(unsafe { sys::X509_STORE_add_cert(store.raw(), root.raw()) })?;
        }
        Ok(store)
    }

    /// One more reference to this store, for BoringSSL to own.
    #[expect(
        unsafe_code,
        reason = "X509_STORE_up_ref adds the reference the caller hands on"
    )]
    pub(super) fn share(&self) -> *mut sys::X509_STORE {
        unsafe { sys::X509_STORE_up_ref(self.raw()) };
        self.raw()
    }
}

/// Verifies the chain in `context` as BoringSSL would, with `extra` certificates offered as
/// untrusted intermediates beside the ones the peer sent: they can complete a path but never
/// end one, so the path still needs a trusted root and every constraint on the way holds.
///
/// # Safety
///
/// `context` is live and initialized, and nothing else uses it during the call.
#[expect(
    unsafe_code,
    reason = "the stack built here borrows certificates that outlive it; X509_STORE_CTX_set_chain stores a stack without owning it, so the context's own is put back before this one is freed"
)]
pub(super) unsafe fn verify(context: *mut sys::X509_STORE_CTX, extra: &[Certificate]) -> c_int {
    let sent = unsafe { sys::X509_STORE_CTX_get0_untrusted(context) };
    let all = unsafe { sys::OPENSSL_sk_new_null() };
    let count = unsafe { sys::OPENSSL_sk_num(sent.cast()) };
    let sent_each = (0..count).map(|index| unsafe { sys::OPENSSL_sk_value(sent.cast(), index) });
    let extra_each = extra.iter().map(|certificate| certificate.raw().cast());
    let mut each = sent_each.chain(extra_each);
    let verified = if !all.is_null()
        && each.all(|certificate| unsafe { sys::OPENSSL_sk_push(all, certificate) } != 0)
    {
        unsafe { sys::X509_STORE_CTX_set_chain(context, all.cast()) };
        let verified = unsafe { sys::X509_verify_cert(context) };
        unsafe { sys::X509_STORE_CTX_set_chain(context, sent) };
        verified
    } else {
        unsafe { sys::X509_STORE_CTX_set_error(context, sys::X509_V_ERR_OUT_OF_MEM) };
        0
    };
    unsafe { sys::OPENSSL_sk_free(all) };
    c_int::from(verified == 1)
}
