//! BoringSSL's QUIC API: the handshake bytes and traffic secrets it hands a QUIC stack through
//! `SSL_QUIC_METHOD`, and the calls that feed it the peer's bytes.
//!
//! The callbacks record into a [`QuicEvents`] kept in the `SSL`'s ex data, which the stack takes
//! after each call that may run them.

use std::ffi::c_int;
use std::sync::LazyLock;
use std::{ptr, slice};

use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::ssl::{Ssl, SslRef};
use boring_sys::{SSL, SSL_CIPHER, ssl_encryption_level_t, ssl_quic_method_st};
use foreign_types::ForeignTypeRef;

use super::succeeded;

/// A QUIC encryption level (RFC 9001 section 4.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Level {
    /// Initial packets.
    Initial,
    /// 0-RTT packets.
    EarlyData,
    /// Handshake packets.
    Handshake,
    /// 1-RTT packets.
    Application,
}

impl Level {
    fn from_boring(level: ssl_encryption_level_t) -> Self {
        match level {
            ssl_encryption_level_t::ssl_encryption_initial => Self::Initial,
            ssl_encryption_level_t::ssl_encryption_early_data => Self::EarlyData,
            ssl_encryption_level_t::ssl_encryption_handshake => Self::Handshake,
            _ => Self::Application,
        }
    }

    const fn boring(self) -> ssl_encryption_level_t {
        match self {
            Self::Initial => ssl_encryption_level_t::ssl_encryption_initial,
            Self::EarlyData => ssl_encryption_level_t::ssl_encryption_early_data,
            Self::Handshake => ssl_encryption_level_t::ssl_encryption_handshake,
            Self::Application => ssl_encryption_level_t::ssl_encryption_application,
        }
    }
}

/// A traffic secret BoringSSL derived for one direction of one level.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    /// The level the secret protects.
    pub level: Level,
    /// The negotiated cipher suite, such as `0x1301`; it picks the AEAD and the hash.
    pub cipher: u16,
    /// The secret.
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({:?}, {:#06x})", self.level, self.cipher)
    }
}

/// What BoringSSL handed the QUIC stack since the stack last took it.
#[derive(Debug, Default)]
pub struct QuicEvents {
    /// Secrets for packets the peer sends, in the order BoringSSL derived them.
    pub read: Vec<Secret>,
    /// Secrets for packets we send.
    pub write: Vec<Secret>,
    /// Handshake bytes to send in CRYPTO frames at each level, in order.
    pub handshake: Vec<(Level, Vec<u8>)>,
    /// The TLS alert BoringSSL would send, which the stack turns into `CONNECTION_CLOSE`.
    pub alert: Option<u8>,
}

static EVENTS: LazyLock<Option<Index<Ssl, QuicEvents>>> =
    LazyLock::new(|| Ssl::new_ex_index().ok());

static QUIC_METHOD: ssl_quic_method_st = ssl_quic_method_st {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

/// Makes `ssl` a QUIC client, or server when not `client`: BoringSSL then speaks TLS 1.3 only, sends
/// `transport_parameters` in `quic_transport_parameters` (57), and hands its bytes and secrets to
/// [`take_events`] instead of writing records.
///
/// # Errors
///
/// The errors BoringSSL queued: memory ran out, or the `SSL` already started its handshake.
#[expect(
    unsafe_code,
    reason = "SSL_set_quic_method stores a pointer to QUIC_METHOD, a static that outlives every SSL; SSL_set_quic_transport_params copies transport_parameters.len() bytes from a live slice before it returns; SSL_set_connect_state and SSL_set_accept_state only set the role"
)]
pub fn set_quic(
    ssl: &mut SslRef,
    transport_parameters: &[u8],
    client: bool,
) -> Result<(), ErrorStack> {
    let index = (*EVENTS).ok_or_else(ErrorStack::get)?;
    ssl.set_ex_data(index, QuicEvents::default());
    succeeded(unsafe { boring_sys::SSL_set_quic_method(ssl.as_ptr(), &raw const QUIC_METHOD) })?;
    succeeded(unsafe {
        boring_sys::SSL_set_quic_transport_params(
            ssl.as_ptr(),
            transport_parameters.as_ptr(),
            transport_parameters.len(),
        )
    })?;
    if client {
        unsafe { boring_sys::SSL_set_connect_state(ssl.as_ptr()) };
    } else {
        unsafe { boring_sys::SSL_set_accept_state(ssl.as_ptr()) };
    }
    Ok(())
}

/// Takes what the callbacks recorded on a QUIC `ssl` since the last call.
#[must_use]
pub fn take_events(ssl: &mut SslRef) -> QuicEvents {
    (*EVENTS)
        .and_then(|index| ssl.ex_data_mut(index))
        .map_or_default(std::mem::take)
}

/// Hands BoringSSL handshake bytes the peer sent at `level`, in order.
///
/// # Errors
///
/// The errors BoringSSL queued: the bytes are for a level it has no read secret for, or more
/// than it buffers for one message.
#[expect(
    unsafe_code,
    reason = "SSL_provide_quic_data copies data.len() bytes from a live slice into the SSL's buffer before it returns"
)]
pub fn provide_quic_data(ssl: &mut SslRef, level: Level, data: &[u8]) -> Result<(), ErrorStack> {
    succeeded(unsafe {
        boring_sys::SSL_provide_quic_data(ssl.as_ptr(), level.boring(), data.as_ptr(), data.len())
    })
}

/// Runs the handshake on a QUIC `ssl` as far as the bytes provided allow: `Ok(true)` once it is
/// done, `Ok(false)` while it waits for the peer.
///
/// # Errors
///
/// The errors BoringSSL queued when the handshake failed; the connection is over.
#[expect(
    unsafe_code,
    reason = "SSL_do_handshake and SSL_get_error take the SSL `boring` keeps alive for the borrow; the QUIC callbacks it runs reach the SSL only through the pointer it passes them"
)]
pub fn do_handshake(ssl: &mut SslRef) -> Result<bool, ErrorStack> {
    let result = unsafe { boring_sys::SSL_do_handshake(ssl.as_ptr()) };
    if result == 1 {
        return Ok(true);
    }
    let error = unsafe { boring_sys::SSL_get_error(ssl.as_ptr(), result) };
    if error == boring_sys::SSL_ERROR_WANT_READ {
        Ok(false)
    } else {
        Err(ErrorStack::get())
    }
}

/// Processes post-handshake messages provided at the application level, such as
/// `NewSessionTicket`.
///
/// # Errors
///
/// The errors BoringSSL queued for a message it could not process.
#[expect(
    unsafe_code,
    reason = "SSL_process_quic_post_handshake takes the SSL `boring` keeps alive for the borrow and reads only bytes it buffered itself"
)]
pub fn process_quic_post_handshake(ssl: &mut SslRef) -> Result<(), ErrorStack> {
    succeeded(unsafe { boring_sys::SSL_process_quic_post_handshake(ssl.as_ptr()) })
}

/// The transport parameters the server sent, empty before its `EncryptedExtensions` arrive.
#[must_use]
#[expect(
    unsafe_code,
    reason = "SSL_get_peer_quic_transport_params points into the SSL's handshake or session, which stays until the SSL is next modified; the slice borrows ssl, so no safe call can modify it meanwhile"
)]
pub fn peer_quic_transport_params(ssl: &SslRef) -> &[u8] {
    let mut data = ptr::null();
    let mut length = 0;
    unsafe {
        boring_sys::SSL_get_peer_quic_transport_params(
            ssl.as_ptr(),
            &raw mut data,
            &raw mut length,
        );
    }
    if data.is_null() {
        return &[];
    }
    unsafe { slice::from_raw_parts(data, length) }
}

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

/// # Safety
///
/// `ssl` is the live `SSL` BoringSSL passed a callback, which no other reference touches until
/// the callback returns.
#[expect(
    unsafe_code,
    reason = "BoringSSL passes the SSL it is running the handshake on, alive for the callback; do_handshake and provide_quic_data hold the only other borrow and do not touch it until BoringSSL returns"
)]
unsafe fn record(ssl: *mut SSL, write: impl FnOnce(&mut QuicEvents)) -> c_int {
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };
    match (*EVENTS).and_then(|index| ssl.ex_data_mut(index)) {
        Some(events) => {
            write(events);
            1
        }
        None => 0,
    }
}

/// # Safety
///
/// `cipher` is live and `secret` points to `secret_len` readable bytes, as BoringSSL passes them.
#[expect(
    unsafe_code,
    reason = "BoringSSL passes a live cipher and secret_len readable bytes at secret, valid for the call; both are copied before it returns"
)]
unsafe fn secret(
    level: ssl_encryption_level_t,
    cipher: *const SSL_CIPHER,
    secret: *const u8,
    secret_len: usize,
) -> Secret {
    Secret {
        level: Level::from_boring(level),
        cipher: unsafe { boring_sys::SSL_CIPHER_get_protocol_id(cipher) },
        secret: unsafe { slice::from_raw_parts(secret, secret_len) }.to_vec(),
    }
}

#[expect(
    unsafe_code,
    reason = "called by BoringSSL with the arguments secret() requires"
)]
unsafe extern "C" fn set_read_secret(
    ssl: *mut SSL,
    level: ssl_encryption_level_t,
    cipher: *const SSL_CIPHER,
    secret_ptr: *const u8,
    secret_len: usize,
) -> c_int {
    let secret = unsafe { secret(level, cipher, secret_ptr, secret_len) };
    unsafe { record(ssl, |events| events.read.push(secret)) }
}

#[expect(
    unsafe_code,
    reason = "called by BoringSSL with the arguments secret() requires"
)]
unsafe extern "C" fn set_write_secret(
    ssl: *mut SSL,
    level: ssl_encryption_level_t,
    cipher: *const SSL_CIPHER,
    secret_ptr: *const u8,
    secret_len: usize,
) -> c_int {
    let secret = unsafe { secret(level, cipher, secret_ptr, secret_len) };
    unsafe { record(ssl, |events| events.write.push(secret)) }
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes len readable bytes at data, valid for the call; they are copied before it returns"
)]
unsafe extern "C" fn add_handshake_data(
    ssl: *mut SSL,
    level: ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    let data = unsafe { slice::from_raw_parts(data, len) }.to_vec();
    let level = Level::from_boring(level);
    let append = |events: &mut QuicEvents| match events.handshake.last_mut() {
        Some((last, bytes)) if *last == level => bytes.extend(data),
        _ => events.handshake.push((level, data)),
    };
    unsafe { record(ssl, append) }
}

extern "C" fn flush_flight(_: *mut SSL) -> c_int {
    1
}

#[expect(
    unsafe_code,
    reason = "called by BoringSSL with the SSL record() requires"
)]
unsafe extern "C" fn send_alert(ssl: *mut SSL, _: ssl_encryption_level_t, alert: u8) -> c_int {
    unsafe { record(ssl, |events| events.alert = Some(alert)) }
}
