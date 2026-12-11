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
