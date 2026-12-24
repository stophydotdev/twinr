//! The key of one direction of a TLS 1.3 connection, taken over from BoringSSL after the
//! handshake. Adapted from Leyline's `leyline-bssl` 0.3.2 (Apache-2.0); see `THIRD_PARTY_NOTICES`.

use std::ffi::c_int;
use std::ptr::NonNull;

use boring::error::ErrorStack;
use boring::ssl::{SslRef, SslSession};
use foreign_types::{ForeignType, ForeignTypeRef};
use tokio::io::ReadBuf;

pub(crate) const HEADER: usize = 5;
const TAG: usize = 16;
const NONCE: usize = 12;

/// A TLS 1.3 cipher suite.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

/// A traffic secret, wiped when dropped.
pub(crate) struct Secret(pub(crate) Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

#[expect(
    unsafe_code,
    reason = "OPENSSL_cleanse writes bytes.len() zeros to a live, exclusively borrowed slice"
)]
pub(crate) fn wipe(bytes: &mut [u8]) {
    unsafe { boring_sys::OPENSSL_cleanse(bytes.as_mut_ptr().cast(), bytes.len()) }
}

impl Secret {
    /// RFC 8446's HKDF-Expand-Label with an empty context.
    #[expect(
        unsafe_code,
        reason = "HKDF_expand reads and writes live slices of the lengths given; the digests are static tables"
    )]
    pub(crate) fn expand(&self, suite: Suite, label: &[u8], length: u8) -> Option<Self> {
        let named = u8::try_from(6 + label.len()).ok()?;
        let info = [&[0, length, named], &b"tls13 "[..], label, &[0]].concat();
        let mut out = Self(vec![0; usize::from(length)]);
        let expanded = unsafe {
            let digest = match suite {
                Suite::Aes128 | Suite::ChaCha20 => boring_sys::EVP_sha256(),
                Suite::Aes256 => boring_sys::EVP_sha384(),
            };
            let (to, room) = (out.0.as_mut_ptr(), out.0.len());
            let (secret, size) = (self.0.as_ptr(), self.0.len());
            boring_sys::HKDF_expand(to, room, digest, secret, size, info.as_ptr(), info.len())
        };
        (expanded == 1).then_some(out)
    }
}

/// Seals or opens the records of one direction, each under the next sequence number.
pub(crate) struct Key {
    context: NonNull<boring_sys::EVP_AEAD_CTX>,
    iv: [u8; NONCE],
    sequence: u64,
}

#[expect(
    unsafe_code,
    reason = "the context is owned by the Key, tied to no thread, and used only through &mut self"
)]
unsafe impl Send for Key {}
#[expect(unsafe_code, reason = "no method reads the context through &self")]
unsafe impl Sync for Key {}

impl Drop for Key {
    #[expect(
        unsafe_code,
        reason = "the context came from EVP_AEAD_CTX_new, which this Key alone owns, and is freed once"
    )]
    fn drop(&mut self) {
        wipe(&mut self.iv);
        unsafe { boring_sys::EVP_AEAD_CTX_free(self.context.as_ptr()) }
    }
}

impl Key {
    #[expect(
        unsafe_code,
        reason = "EVP_AEAD_CTX_new copies the key from a live slice; the AEADs are static tables"
    )]
    pub(crate) fn new(suite: Suite, secret: &Secret, sequence: u64) -> Option<Self> {
        let length = match suite {
            Suite::Aes128 => 16,
            Suite::Aes256 | Suite::ChaCha20 => 32,
        };
        let key = secret.expand(suite, b"key", length)?;
        let iv = secret.expand(suite, b"iv", 12)?;
        let iv = *iv.0.first_chunk()?;
        let context = unsafe {
            let aead = match suite {
                Suite::Aes128 => boring_sys::EVP_aead_aes_128_gcm(),
                Suite::Aes256 => boring_sys::EVP_aead_aes_256_gcm(),
                Suite::ChaCha20 => boring_sys::EVP_aead_chacha20_poly1305(),
            };
            boring_sys::EVP_AEAD_CTX_new(aead, key.0.as_ptr(), key.0.len(), TAG)
        };
        Some(Self {
            context: NonNull::new(context)?,
            iv,
            sequence,
        })
    }

    fn nonce(&mut self) -> Option<[u8; NONCE]> {
        let next = self.sequence.checked_add(1)?;
        let mut nonce = self.iv;
        let low = nonce.iter_mut().skip(NONCE - 8);
        for (byte, sequence) in low.zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        self.sequence = next;
        Some(nonce)
    }

    /// Decrypts a whole record in place, and returns what it held with its type and padding.
    #[expect(
        unsafe_code,
        reason = "EVP_AEAD_CTX_open may decrypt in place, and reads and writes only the two halves of the borrowed record"
    )]
    pub(crate) fn open<'r>(&mut self, record: &'r mut [u8]) -> Option<&'r [u8]> {
        let nonce = self.nonce()?;
        let (header, body) = record.split_at_mut_checked(HEADER)?;
        let mut length = 0;
        let opened = unsafe {
            boring_sys::EVP_AEAD_CTX_open(
                self.context.as_ptr(),
                body.as_mut_ptr(),
                &raw mut length,
                body.len(),
                nonce.as_ptr(),
                NONCE,
                body.as_ptr(),
                body.len(),
                header.as_ptr(),
                HEADER,
            )
        };
        body.get(..length).filter(|_| opened == 1)
    }

    /// Decrypts a whole record to just past what `out` holds, without counting it as filled, and
    /// returns its length with its type and padding. `out` must have room for the record's body.
    #[expect(
        unsafe_code,
        reason = "EVP_AEAD_CTX_open writes at most the length of the unfilled part it is given, never uninitializes it, and says how much it initialized"
    )]
    pub(crate) fn open_into(&mut self, record: &[u8], out: &mut ReadBuf<'_>) -> Option<usize> {
        let nonce = self.nonce()?;
        let (header, body) = record.split_at_checked(HEADER)?;
        let mut length = 0;
        unsafe {
            let room = out.unfilled_mut();
            let opened = boring_sys::EVP_AEAD_CTX_open(
                self.context.as_ptr(),
                room.as_mut_ptr().cast(),
                &raw mut length,
                room.len(),
                nonce.as_ptr(),
                NONCE,
                body.as_ptr(),
                body.len(),
                header.as_ptr(),
                HEADER,
            );
            if opened != 1 {
                return None;
            }
            out.assume_init(length);
        }
        Some(length)
    }

    /// Appends the record of type `kind` that carries `content`, at most 16 KiB, to `out`.
    #[expect(
        unsafe_code,
        reason = "EVP_AEAD_CTX_seal may encrypt in place, and writes only the record appended here, which has room for the tag"
    )]
    pub(crate) fn seal(&mut self, kind: u8, content: &[u8], out: &mut Vec<u8>) -> Option<()> {
        let nonce = self.nonce()?;
        let inner = content.len() + 1;
        let [high, low] = u16::try_from(inner + TAG).ok()?.to_be_bytes();
        let start = out.len();
        out.reserve(HEADER + inner + TAG);
        out.extend_from_slice(&[23, 3, 3, high, low]);
        out.extend_from_slice(content);
        out.push(kind);
        out.extend_from_slice(&[0; TAG]);
        let (header, body) = out.get_mut(start..)?.split_at_mut_checked(HEADER)?;
        let mut length = 0;
        let sealed = unsafe {
            boring_sys::EVP_AEAD_CTX_seal(
                self.context.as_ptr(),
                body.as_mut_ptr(),
                &raw mut length,
                body.len(),
                nonce.as_ptr(),
                NONCE,
                body.as_ptr(),
                inner,
                header.as_ptr(),
                HEADER,
            )
        };
        (sealed == 1).then_some(())
    }
}

/// The sequence numbers of the next records read and written, once the handshake on `ssl` is
/// over and BoringSSL holds nothing it has read.
#[expect(unsafe_code, reason = "each call only reads a live SSL")]
pub(crate) fn sequences(ssl: &SslRef) -> Option<(u64, u64)> {
    let ssl = ssl.as_ptr();
    unsafe {
        let busy: c_int = boring_sys::SSL_in_init(ssl) | boring_sys::SSL_has_pending(ssl);
        let read = boring_sys::SSL_get_read_sequence(ssl);
        (busy == 0).then(|| (read, boring_sys::SSL_get_write_sequence(ssl)))
    }
}

/// Has BoringSSL send nothing more on `ssl`, not even an alert, which it would seal under a nonce
/// already used.
#[expect(
    unsafe_code,
    reason = "a quiet SSL_shutdown on a live SSL only marks both directions closed"
)]
pub(crate) fn silence(ssl: &mut SslRef) {
    unsafe {
        boring_sys::SSL_set_quiet_shutdown(ssl.as_ptr(), 1);
        boring_sys::SSL_shutdown(ssl.as_ptr());
    }
}

/// The session a whole `NewSessionTicket` message on `ssl` gives.
#[expect(
    unsafe_code,
    reason = "SSL_process_tls13_new_session_ticket copies message.len() bytes from a live slice and returns null or a session this SslSession alone owns"
)]
pub(crate) fn session_from_ticket(ssl: &mut SslRef, message: &[u8]) -> Option<SslSession> {
    let session = unsafe {
        let (bytes, length) = (message.as_ptr(), message.len());
        let session = boring_sys::SSL_process_tls13_new_session_ticket(ssl.as_ptr(), bytes, length);
        (!session.is_null()).then(|| SslSession::from_ptr(session))
    };
    if session.is_none() {
        drop(ErrorStack::get());
    }
    session
}
