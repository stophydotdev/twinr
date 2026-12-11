//! Chain verification with extra intermediates, which `boring` cannot offer a verifier.

use boring::stack::Stack;
use boring::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyError};
use foreign_types::ForeignTypeRef;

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
