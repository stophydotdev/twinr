//! A connection whose records pass through memory: BoringSSL reads what the transport received
//! and leaves what it should send, and never touches a socket itself.

use std::ffi::{c_char, c_int, c_long, c_void};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::OnceLock;

use tokio::io::ReadBuf;
use twinr_boring_sys as sys;

use super::{Connection, ErrorStack};

/// The bytes on their way between a transport and BoringSSL.
#[derive(Debug, Default)]
pub(crate) struct Pipe {
    /// What the transport received.
    pub(crate) incoming: Vec<u8>,
    /// How much of `incoming` BoringSSL has read.
    pub(crate) taken: usize,
    /// Whether the transport received its last byte.
    pub(crate) ended: bool,
    /// The records to send.
    pub(crate) outgoing: Vec<u8>,
}

/// How far a call got.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step<T> {
    /// It finished.
    Done(T),
    /// It read all of [`Pipe::incoming`] and needs more.
    NeedsInput,
    /// The peer sent `close_notify`, or the transport ended.
    Ended,
    /// BoringSSL refused what it read, or the call.
    Failed(ErrorStack),
}

/// A connection from its handshake on. The [`Pipe`] outlives every call into BoringSSL.
pub(crate) struct Stream {
    connection: Connection,
    pipe: NonNull<Pipe>,
}

#[expect(
    unsafe_code,
    reason = "the pipe is owned by this value alone, and nothing in it is tied to a thread"
)]
unsafe impl Send for Stream {}

#[expect(
    unsafe_code,
    reason = "`&self` reads the connection and never reaches the pipe"
)]
unsafe impl Sync for Stream {}

#[expect(
    unsafe_code,
    reason = "every call passes the live SSL and live buffers with their lengths; BoringSSL reaches the pipe only through the BIO, inside a call that borrows self mutably while no reference to the pipe is held"
)]
impl Stream {
    /// `connection` as a client that has sent nothing yet.
    pub(crate) fn client(connection: Connection) -> Result<Self, ErrorStack> {
        let stream = Self::new(connection)?;
        unsafe { sys::SSL_set_connect_state(stream.connection.raw()) };
        Ok(stream)
    }

    pub(super) fn new(connection: Connection) -> Result<Self, ErrorStack> {
        let method = method().ok_or_else(ErrorStack::take)?;
        let bio = unsafe { sys::BIO_new(method) };
        if bio.is_null() {
            return Err(ErrorStack::take());
        }
        let pipe = NonNull::from(Box::leak(Box::new(Pipe::default())));
        unsafe {
            sys::BIO_set_data(bio, pipe.as_ptr().cast());
            sys::BIO_set_init(bio, 1);
            sys::SSL_set_bio(connection.raw(), bio, bio);
        }
        Ok(Self { connection, pipe })
    }

    pub(crate) fn pipe(&mut self) -> &mut Pipe {
        unsafe { self.pipe.as_mut() }
    }

    /// Drives the handshake over what the pipe holds.
    pub(crate) fn handshake(&mut self) -> Step<()> {
        let returned = unsafe { sys::SSL_do_handshake(self.connection.raw()) };
        self.step(returned, |_| ())
    }

    /// Decrypts into the free part of `out`, from at most one record.
    pub(crate) fn read(&mut self, out: &mut ReadBuf<'_>) -> Step<usize> {
        let free = unsafe { out.unfilled_mut() };
        let length = c_int::try_from(free.len()).unwrap_or(c_int::MAX);
        let start = free.as_mut_ptr().cast();
        let returned = unsafe { sys::SSL_read(self.connection.raw(), start, length) };
        let step = self.step(returned, |read| read);
        if let Step::Done(read) = step {
            unsafe { out.assume_init(read) };
            out.advance(read);
        }
        step
    }

    /// Encrypts the start of `bytes`, at most one record of it, and says how much.
    pub(crate) fn write(&mut self, bytes: &[u8]) -> Step<usize> {
        let length = c_int::try_from(bytes.len()).unwrap_or(c_int::MAX);
        let start = bytes.as_ptr().cast();
        let returned = unsafe { sys::SSL_write(self.connection.raw(), start, length) };
        self.step(returned, |written| written)
    }

    /// Leaves a `close_notify` alert to send.
    pub(crate) fn close(&mut self) {
        unsafe { sys::SSL_shutdown(self.connection.raw()) };
        drop(ErrorStack::take());
    }

    fn step<T>(&self, returned: c_int, done: impl FnOnce(usize) -> T) -> Step<T> {
        if let Ok(count @ 1..) = usize::try_from(returned) {
            return Step::Done(done(count));
        }
        let error = unsafe { sys::SSL_get_error(self.connection.raw(), returned) };
        let queued = ErrorStack::take();
        match error {
            sys::SSL_ERROR_WANT_READ => Step::NeedsInput,
            sys::SSL_ERROR_ZERO_RETURN => Step::Ended,
            sys::SSL_ERROR_SYSCALL if queued.is_empty() => Step::Ended,
            _ => Step::Failed(queued),
        }
    }
}

impl Stream {
    /// The ALPN protocol the server chose, empty when it chose none.
    pub(crate) fn alpn(&self) -> &[u8] {
        self.connection.alpn()
    }

    /// The ALPS settings the peer sent, possibly empty, when ALPS was negotiated.
    pub(crate) fn peer_application_settings(&self) -> Option<&[u8]> {
        self.connection.peer_application_settings()
    }

    /// Why the peer's certificate was refused, if it was.
    pub(crate) fn refusal(&self) -> Option<&'static str> {
        self.connection.refusal()
    }
}

impl Drop for Stream {
    #[expect(
        unsafe_code,
        reason = "the pipe came from Box::leak, and freeing the SSL, which follows, never calls the BIO"
    )]
    fn drop(&mut self) {
        drop(unsafe { Box::from_raw(self.pipe.as_ptr()) });
    }
}

/// The `BIO` type every stream's BIO has, made once.
#[expect(
    unsafe_code,
    reason = "the calls fill in a method just made, and it is never freed or changed again"
)]
fn method() -> Option<*const sys::BIO_METHOD> {
    static METHOD: OnceLock<usize> = OnceLock::new();
    let address = *METHOD.get_or_init(|| unsafe {
        let method = sys::BIO_meth_new(sys::BIO_TYPE_NONE, c"twinr".as_ptr());
        if !method.is_null() {
            sys::BIO_meth_set_read(method, Some(receive));
            sys::BIO_meth_set_write(method, Some(send));
            sys::BIO_meth_set_ctrl(method, Some(control));
        }
        method.expose_provenance()
    });
    (address != 0).then(|| ptr::with_exposed_provenance(address))
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes the BIO new() made and a writable buffer of `length` bytes, apart from the pipe"
)]
unsafe extern "C" fn receive(bio: *mut sys::BIO, out: *mut c_char, length: c_int) -> c_int {
    unsafe { sys::BIO_clear_retry_flags(bio) };
    let pipe = unsafe { &mut *sys::BIO_get_data(bio).cast::<Pipe>() };
    let waiting = pipe.incoming.get(pipe.taken..).unwrap_or_default();
    let asked = usize::try_from(length).unwrap_or_default();
    let given = waiting.get(..asked).unwrap_or(waiting);
    if given.is_empty() {
        if pipe.ended {
            return 0;
        }
        unsafe { sys::BIO_set_retry_read(bio) };
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(given.as_ptr(), out.cast(), given.len()) };
    pipe.taken += given.len();
    c_int::try_from(given.len()).unwrap_or(length)
}

#[expect(
    unsafe_code,
    reason = "BoringSSL passes the BIO new() made and `length` live bytes, apart from the pipe"
)]
unsafe extern "C" fn send(bio: *mut sys::BIO, bytes: *const c_char, length: c_int) -> c_int {
    let pipe = unsafe { &mut *sys::BIO_get_data(bio).cast::<Pipe>() };
    let count = usize::try_from(length).unwrap_or_default();
    let bytes = unsafe { slice::from_raw_parts(bytes.cast(), count) };
    pipe.outgoing.extend_from_slice(bytes);
    length
}

/// A flush succeeds, for the pipe is memory; no other command means anything to it.
#[expect(
    unsafe_code,
    reason = "a BIO's control callback has this signature, and this one reads no pointer"
)]
unsafe extern "C" fn control(
    _: *mut sys::BIO,
    command: c_int,
    _: c_long,
    _: *mut c_void,
) -> c_long {
    c_long::from(command == sys::BIO_CTRL_FLUSH)
}
