//! The functions of BoringSSL twinr calls, each linked to the symbol twinr's build of it exports,
//! `TWINR_<name>`. The build checks every declaration here against BoringSSL's headers.
//!
//! They are as unsafe as BoringSSL's C API is: its headers say what each asks of its caller.

macro_rules! opaque {
    ($($name:ident)*) => {
        $(
            #[doc = concat!("BoringSSL's `", stringify!($name), "`, reached only by pointer.")]
            #[repr(C)]
            #[derive(Debug)]
            pub struct $name {
                private: [u8; 0],
            }
        )*
    };
}

macro_rules! functions {
    ($(fn $name:ident($($argument:ident: $kind:ty),* $(,)?) $(-> $result:ty)?;)*) => {
        #[expect(
            unsafe_code,
            reason = "the build asserts that each declaration has the type BoringSSL's header gives it"
        )]
        unsafe extern "C" {
            $(
                #[doc = concat!("BoringSSL's `", stringify!($name), "`.")]
                #[link_name = concat!("TWINR_", stringify!($name))]
                pub fn $name($($argument: $kind),*) $(-> $result)?;
            )*
        }
    };
}

mod bindings;

pub use bindings::*;
