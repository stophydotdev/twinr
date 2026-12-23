//! twinr's only unsafe code, here and in `ffi/`: safe types over the BoringSSL functions
//! `twinr-boring-sys` declares.
//!
//! Each type owns one reference to a BoringSSL object and frees it when dropped, so a pointer
//! passed to BoringSSL is live for the call. A setter takes `&mut self`, so nothing else touches
//! the object during it, and BoringSSL copies every buffer a setter is given before it returns.

use std::ffi::{CStr, c_char, c_int};

/// Declares the type that owns a BoringSSL object.
macro_rules! owned {
    ($(#[$doc:meta])* $name:ident($raw:ident, $free:ident)) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub(crate) struct $name(std::ptr::NonNull<sys::$raw>);

        impl $name {
            /// Takes over the reference BoringSSL returned, or the errors it queued if none.
            fn own(pointer: *mut sys::$raw) -> Result<Self, ErrorStack> {
                std::ptr::NonNull::new(pointer).map(Self).ok_or_else(ErrorStack::take)
            }

            pub(in crate::tls::ffi) const fn raw(&self) -> *mut sys::$raw {
                self.0.as_ptr()
            }
        }

        #[expect(
            unsafe_code,
            reason = "BoringSSL ties the object to no thread, and frees it from whichever drops it"
        )]
        unsafe impl Send for $name {}

        #[expect(
            unsafe_code,
            reason = "what `&self` reaches only reads the object or counts references atomically"
        )]
        unsafe impl Sync for $name {}

        impl Drop for $name {
            #[expect(unsafe_code, reason = "this value owns the one reference it frees")]
            fn drop(&mut self) {
                unsafe { sys::$free(self.raw()) };
            }
        }
    };
}

mod connection;
mod context;
mod error;
mod pipe;
mod x509;

#[cfg(test)]
pub(crate) mod testing;

pub(crate) use connection::{
    CLIENT_HELLO_GROUPS, Connection, DELEGATED_CREDENTIALS, EXTENSION_ORDER, KEY_SHARES,
};
pub(crate) use context::{Context, cipher_name};
pub use error::ErrorStack;
pub(crate) use pipe::{Step, Stream};
pub(crate) use x509::{Certificate, Store};

/// The errors BoringSSL queued, unless `result` is the 1 it returns for success.
fn succeeded(result: c_int) -> Result<(), ErrorStack> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorStack::take())
    }
}

/// A string BoringSSL keeps for as long as the program runs.
#[expect(
    unsafe_code,
    reason = "every caller passes null or a pointer into BoringSSL's constant string tables"
)]
fn constant(text: *const c_char) -> Option<&'static str> {
    let text = (!text.is_null()).then(|| unsafe { CStr::from_ptr(text) });
    text?.to_str().ok()
}
