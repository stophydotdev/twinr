//! `ChaCha20` as QUIC header protection uses it, which `boring` does not expose.

/// The `ChaCha20` header protection mask (RFC 9001 section 5.4.4): the first five bytes of
/// `ChaCha20` under `key`, counter and nonce taken from `sample`.
#[must_use]
#[expect(
    unsafe_code,
    reason = "CRYPTO_chacha_20 writes five bytes to a five-byte array from five zero bytes, reading a 32-byte key and a 12-byte nonce from arrays of those sizes"
)]
pub fn chacha20_mask(key: &[u8; 32], sample: &[u8; 16]) -> [u8; 5] {
    let (counter, nonce) = sample.split_at(4);
    let counter = u32::from_le_bytes(counter.try_into().unwrap_or_default());
    let zeros = [0; 5];
    let mut mask = [0; 5];
    unsafe {
        boring_sys::CRYPTO_chacha_20(
            mask.as_mut_ptr(),
            zeros.as_ptr(),
            zeros.len(),
            key.as_ptr(),
            nonce.as_ptr(),
            counter,
        );
    }
    mask
}
