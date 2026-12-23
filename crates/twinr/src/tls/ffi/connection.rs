//! One connection's own settings, and what its handshake agreed.

use std::ffi::{CString, c_int};
use std::net::IpAddr;
use std::sync::Arc;
use std::{ptr, slice};

use twinr_boring_sys as sys;

use super::{Context, ErrorStack, succeeded};

owned! {
    /// The `SSL` of a [`Connection`].
    Ssl(SSL, SSL_free)
}

/// A connection before its handshake. It keeps the context it was made from.
pub(crate) struct Connection {
    ssl: Ssl,
    _context: Arc<Context>,
}

/// A BoringSSL setter that copies a list of 16-bit codepoints into a connection's configuration.
pub(crate) type ListSetter = unsafe extern "C" fn(*mut sys::SSL, *const u16, usize) -> c_int;
/// The ClientHello extensions in order, while extensions are not permuted.
pub(crate) const EXTENSION_ORDER: ListSetter = sys::SSL_set_extension_order;
/// What `supported_groups` sends in place of the groups the connection accepts.
pub(crate) const CLIENT_HELLO_GROUPS: ListSetter = sys::SSL_set1_client_hello_groups;
/// The groups given a key share, in the order of the groups accepted.
pub(crate) const KEY_SHARES: ListSetter = sys::SSL_set1_client_key_shares;
/// The schemes offered for a delegated credential (RFC 9345), which a server's must use.
pub(crate) const DELEGATED_CREDENTIALS: ListSetter = sys::SSL_set1_delegated_credential_schemes;

#[expect(
    unsafe_code,
    reason = "each setter stores numbers, or copies a live buffer or string before it returns; `ssl` is live and borrowed mutably"
)]
impl Connection {
    pub(crate) fn new(context: &Arc<Context>) -> Result<Self, ErrorStack> {
        Ok(Self {
            ssl: Ssl::own(unsafe { sys::SSL_new(context.raw()) })?,
            _context: Arc::clone(context),
        })
    }

    pub(super) const fn raw(&self) -> *mut sys::SSL {
        self.ssl.raw()
    }

    /// Sends `name` as SNI.
    pub(crate) fn set_server_name(&mut self, name: &str) -> Result<(), ErrorStack> {
        let name = CString::new(name).unwrap_or_default();
        succeeded(unsafe { sys::SSL_set_tlsext_host_name(self.raw(), name.as_ptr()) })
    }

    /// Requires the certificate to name `host`, a DNS name or an IP address, in its subject
    /// alternative names. An empty name, which BoringSSL would not check, is refused.
    pub(crate) fn verify_host(&mut self, host: &str) -> Result<(), ErrorStack> {
        let parameters = unsafe { sys::SSL_get0_param(self.raw()) };
        let flags = sys::X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
        unsafe { sys::X509_VERIFY_PARAM_set_hostflags(parameters, flags) };
        let address = match host.parse() {
            Ok(IpAddr::V4(address)) => address.octets().to_vec(),
            Ok(IpAddr::V6(address)) => address.octets().to_vec(),
            Err(_) if host.is_empty() => return Err(ErrorStack::take()),
            Err(_) => {
                let (name, length) = (host.as_ptr().cast(), host.len());
                return succeeded(unsafe {
                    sys::X509_VERIFY_PARAM_set1_host(parameters, name, length)
                });
            }
        };
        let (bytes, length) = (address.as_ptr(), address.len());
        succeeded(unsafe { sys::X509_VERIFY_PARAM_set1_ip(parameters, bytes, length) })
    }

    /// Offers ALPS for the ALPN `protocol`, sending `settings` if the server negotiates it.
    /// Call it once per protocol, in ClientHello order.
    pub(crate) fn add_application_settings(
        &mut self,
        protocol: &[u8],
        settings: &[u8],
    ) -> Result<(), ErrorStack> {
        succeeded(unsafe {
            sys::SSL_add_application_settings(
                self.raw(),
                protocol.as_ptr(),
                protocol.len(),
                settings.as_ptr(),
                settings.len(),
            )
        })
    }

    /// Sends ALPS at 17613 (`0x44cd`), BoringSSL's default, when `new`, else at 17513
    /// (`0x4469`).
    pub(crate) fn set_alps_codepoint(&mut self, new: bool) {
        unsafe { sys::SSL_set_alps_use_new_codepoint(self.raw(), c_int::from(new)) };
    }

    /// Puts a GREASE scheme first in `signature_algorithms` when GREASE is on and `enabled`, the
    /// default; off, GREASE stays everywhere else.
    pub(crate) fn set_grease_signature_algorithm(&mut self, enabled: bool) {
        unsafe { sys::SSL_set_grease_signature_algorithm(self.raw(), c_int::from(enabled)) };
    }

    /// Sends `ids`, the wire-format list without its 16-bit length, in `trust_anchors`; fails
    /// for an ID that is not a relative OID or overruns the list. It does not change how the
    /// certificate is verified.
    pub(crate) fn set_requested_trust_anchors(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        let (list, length) = (ids.as_ptr(), ids.len());
        succeeded(unsafe { sys::SSL_set1_requested_trust_anchors(self.raw(), list, length) })
    }

    /// Offers the TLS 1.3 `suites` in this order; fails for a suite BoringSSL lacks, or a repeat.
    pub(crate) fn set_tls13_ciphers(&mut self, suites: &[u16]) -> Result<(), ErrorStack> {
        let (list, length) = (suites.as_ptr(), suites.len());
        succeeded(unsafe { sys::SSL_set1_tls13_ciphers(self.raw(), list, ptr::null(), length) })
    }

    /// Hands `values` to `setter`, which fails for a list BoringSSL refuses.
    pub(crate) fn set_list(
        &mut self,
        setter: ListSetter,
        values: &[u16],
    ) -> Result<(), ErrorStack> {
        succeeded(unsafe { setter(self.raw(), values.as_ptr(), values.len()) })
    }

    /// Sends `limit` in `record_size_limit` (RFC 8449) and keeps sent records within the
    /// server's; fails for a limit under 16,385.
    pub(crate) fn set_record_size_limit(&mut self, limit: u16) -> Result<(), ErrorStack> {
        succeeded(unsafe { sys::SSL_set_record_size_limit(self.raw(), limit) })
    }

    /// Sends a GREASE ECH extension with a payload of `length` bytes, or of BoringSSL's random
    /// length when zero, picking its AEAD at random per connection when `random_aead`.
    pub(crate) fn set_ech_grease(&mut self, length: u16, random_aead: bool) {
        let random = c_int::from(random_aead);
        unsafe { sys::SSL_set_enable_ech_grease(self.raw(), 1) };
        unsafe { sys::SSL_set_ech_grease_shape(self.raw(), length, random) };
    }
}

#[expect(
    unsafe_code,
    reason = "each getter points into the live SSL, which only `&mut self` can change while the slice borrows it"
)]
impl Connection {
    /// The ALPN protocol the server chose, empty when it chose none.
    pub(super) fn alpn(&self) -> &[u8] {
        let (mut data, mut length) = (ptr::null(), 0);
        unsafe { sys::SSL_get0_alpn_selected(self.raw(), &raw mut data, &raw mut length) };
        if data.is_null() {
            return &[];
        }
        unsafe { slice::from_raw_parts(data, usize::try_from(length).unwrap_or_default()) }
    }

    /// The ALPS settings the peer sent, possibly empty, when ALPS was negotiated.
    pub(super) fn peer_application_settings(&self) -> Option<&[u8]> {
        if unsafe { sys::SSL_has_application_settings(self.raw()) } == 0 {
            return None;
        }
        let (mut data, mut length) = (ptr::null(), 0);
        unsafe {
            sys::SSL_get0_peer_application_settings(self.raw(), &raw mut data, &raw mut length);
        }
        if data.is_null() {
            return Some(&[]);
        }
        Some(unsafe { slice::from_raw_parts(data, length) })
    }

    /// Why the peer's certificate was refused, if it was.
    pub(super) fn refusal(&self) -> Option<&'static str> {
        let result = unsafe { sys::SSL_get_verify_result(self.raw()) };
        let judged = c_int::try_from(result).unwrap_or(sys::X509_V_ERR_INVALID_CALL);
        if [sys::X509_V_OK, sys::X509_V_ERR_INVALID_CALL].contains(&judged) {
            return None;
        }
        super::constant(unsafe { sys::X509_verify_cert_error_string(result) })
    }
}
