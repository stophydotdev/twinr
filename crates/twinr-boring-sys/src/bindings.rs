use std::ffi::{c_char, c_int, c_long, c_uint, c_void};

opaque! {
    BIO BIO_METHOD CBB CRYPTO_BUFFER CRYPTO_BUFFER_POOL EVP_PKEY OPENSSL_STACK SSL SSL_CIPHER
    SSL_CREDENTIAL SSL_CTX SSL_METHOD X509 X509_NAME X509_STORE X509_STORE_CTX X509_VERIFY_PARAM
    stack_st_X509
}

/// Fills a buffer with what the transport received.
pub type BioRead = unsafe extern "C" fn(*mut BIO, *mut c_char, c_int) -> c_int;
/// Takes bytes for the transport to send.
pub type BioWrite = unsafe extern "C" fn(*mut BIO, *const c_char, c_int) -> c_int;
/// Answers a `BIO_CTRL_*` command.
pub type BioControl = unsafe extern "C" fn(*mut BIO, c_int, c_long, *mut c_void) -> c_long;
/// Compresses a certificate message.
pub type Compress = unsafe extern "C" fn(*mut SSL, *mut CBB, *const u8, usize) -> c_int;
/// Inflates a compressed certificate message.
pub type Decompress =
    unsafe extern "C" fn(*mut SSL, *mut *mut CRYPTO_BUFFER, usize, *const u8, usize) -> c_int;
/// Supplies the password of an encrypted PEM block.
pub type Password = unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int;
/// Picks a protocol from the client's ALPN list.
pub type SelectAlpn = unsafe extern "C" fn(
    *mut SSL,
    *mut *const u8,
    *mut u8,
    *const u8,
    c_uint,
    *mut c_void,
) -> c_int;
/// Verifies the chain a context holds.
pub type VerifyChain = unsafe extern "C" fn(*mut X509_STORE_CTX, *mut c_void) -> c_int;
/// Overrides the verdict on one certificate.
pub type VerifyOne = unsafe extern "C" fn(c_int, *mut X509_STORE_CTX) -> c_int;

/// The library code of PEM errors.
pub const ERR_LIB_PEM: u32 = 9;
/// The PEM error for text that holds no more blocks.
pub const PEM_R_NO_START_LINE: u32 = 110;
/// The `BIO` type of one that is neither a file nor a descriptor.
pub const BIO_TYPE_NONE: c_int = 0;
/// The command that flushes a `BIO`.
pub const BIO_CTRL_FLUSH: c_int = 11;
/// The TLS library failed; the reason is on the error queue.
pub const SSL_ERROR_SSL: c_int = 1;
/// The operation needs more bytes from the peer.
pub const SSL_ERROR_WANT_READ: c_int = 2;
/// The transport failed or ended.
pub const SSL_ERROR_SYSCALL: c_int = 5;
/// The peer sent `close_notify`.
pub const SSL_ERROR_ZERO_RETURN: c_int = 6;
/// Lets a write take part of the buffer.
pub const SSL_MODE_ENABLE_PARTIAL_WRITE: u32 = 1;
/// Lets a retried write pass another buffer with the same bytes.
pub const SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: u32 = 2;
/// Sends no `session_ticket` extension.
pub const SSL_OP_NO_TICKET: u32 = 0x4000;
/// Fails a handshake whose certificate does not verify.
pub const SSL_VERIFY_PEER: c_int = 1;
/// The ALPN callback chose a protocol.
pub const SSL_TLSEXT_ERR_OK: c_int = 0;
/// The ALPN callback chose none.
pub const SSL_TLSEXT_ERR_NOACK: c_int = 3;
/// Never matches a host name against the certificate's subject.
pub const X509_CHECK_FLAG_NEVER_CHECK_SUBJECT: c_uint = 0x20;
/// The chain verified.
pub const X509_V_OK: c_int = 0;
/// Memory ran out while verifying.
pub const X509_V_ERR_OUT_OF_MEM: c_int = 17;
/// The only certificate is signed by itself and is no root.
pub const X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: c_int = 18;
/// The certificate names another host.
pub const X509_V_ERR_HOSTNAME_MISMATCH: c_int = 62;
/// No certificate was verified yet.
pub const X509_V_ERR_INVALID_CALL: c_int = 65;

functions! {
    fn BIO_clear_retry_flags(bio: *mut BIO);
    fn BIO_free(bio: *mut BIO) -> c_int;
    fn BIO_get_data(bio: *mut BIO) -> *mut c_void;
    fn BIO_meth_new(kind: c_int, name: *const c_char) -> *mut BIO_METHOD;
    fn BIO_meth_set_ctrl(method: *mut BIO_METHOD, control: Option<BioControl>) -> c_int;
    fn BIO_meth_set_read(method: *mut BIO_METHOD, read: Option<BioRead>) -> c_int;
    fn BIO_meth_set_write(method: *mut BIO_METHOD, write: Option<BioWrite>) -> c_int;
    fn BIO_new(method: *const BIO_METHOD) -> *mut BIO;
    fn BIO_new_mem_buf(data: *const c_void, length: isize) -> *mut BIO;
    fn BIO_set_data(bio: *mut BIO, data: *mut c_void);
    fn BIO_set_init(bio: *mut BIO, init: c_int);
    fn BIO_set_retry_read(bio: *mut BIO);
    fn CBB_add_bytes(builder: *mut CBB, data: *const u8, length: usize) -> c_int;
    fn CRYPTO_BUFFER_free(buffer: *mut CRYPTO_BUFFER);
    fn CRYPTO_BUFFER_new(data: *const u8, length: usize, pool: *mut CRYPTO_BUFFER_POOL) -> *mut CRYPTO_BUFFER;
    fn CRYPTO_chacha_20(out: *mut u8, input: *const u8, length: usize, key: *const u8, nonce: *const u8, counter: u32);
    fn ERR_clear_error();
    fn ERR_get_error() -> u32;
    fn ERR_peek_last_error() -> u32;
    fn ERR_reason_error_string(packed: u32) -> *const c_char;
    fn EVP_PKEY_free(key: *mut EVP_PKEY);
    fn OPENSSL_sk_free(stack: *mut OPENSSL_STACK);
    fn OPENSSL_sk_new_null() -> *mut OPENSSL_STACK;
    fn OPENSSL_sk_num(stack: *const OPENSSL_STACK) -> usize;
    fn OPENSSL_sk_push(stack: *mut OPENSSL_STACK, value: *mut c_void) -> usize;
    fn OPENSSL_sk_value(stack: *const OPENSSL_STACK, index: usize) -> *mut c_void;
    fn PEM_read_bio_X509(bio: *mut BIO, out: *mut *mut X509, password: Option<Password>, data: *mut c_void) -> *mut X509;
    fn SHA256(data: *const u8, length: usize, out: *mut u8) -> *mut u8;
    fn SSL_CIPHER_get_name(cipher: *const SSL_CIPHER) -> *const c_char;
    fn SSL_CREDENTIAL_free(credential: *mut SSL_CREDENTIAL);
    fn SSL_CREDENTIAL_new_delegated() -> *mut SSL_CREDENTIAL;
    fn SSL_CREDENTIAL_set1_cert_chain(credential: *mut SSL_CREDENTIAL, chain: *const *mut CRYPTO_BUFFER, length: usize) -> c_int;
    fn SSL_CREDENTIAL_set1_delegated_credential(credential: *mut SSL_CREDENTIAL, delegated: *const CRYPTO_BUFFER) -> c_int;
    fn SSL_CREDENTIAL_set1_private_key(credential: *mut SSL_CREDENTIAL, key: *const EVP_PKEY) -> c_int;
    fn SSL_CTX_add1_credential(context: *mut SSL_CTX, credential: *const SSL_CREDENTIAL) -> c_int;
    fn SSL_CTX_add_cert_compression_alg(context: *mut SSL_CTX, algorithm: u16, compress: Option<Compress>, decompress: Option<Decompress>) -> c_int;
    fn SSL_CTX_enable_ocsp_stapling(context: *mut SSL_CTX);
    fn SSL_CTX_enable_signed_cert_timestamps(context: *mut SSL_CTX);
    fn SSL_CTX_free(context: *mut SSL_CTX);
    fn SSL_CTX_new(method: *const SSL_METHOD) -> *mut SSL_CTX;
    fn SSL_CTX_set1_curves_list(context: *mut SSL_CTX, names: *const c_char) -> c_int;
    fn SSL_CTX_set_alpn_protos(context: *mut SSL_CTX, protocols: *const u8, length: usize) -> c_int;
    fn SSL_CTX_set_alpn_select_cb(context: *mut SSL_CTX, select: Option<SelectAlpn>, data: *mut c_void);
    fn SSL_CTX_set_cert_store(context: *mut SSL_CTX, store: *mut X509_STORE);
    fn SSL_CTX_set_cert_verify_callback(context: *mut SSL_CTX, verify: Option<VerifyChain>, data: *mut c_void);
    fn SSL_CTX_set_default_verify_paths(context: *mut SSL_CTX) -> c_int;
    fn SSL_CTX_set_grease_enabled(context: *mut SSL_CTX, enabled: c_int);
    fn SSL_CTX_set_max_proto_version(context: *mut SSL_CTX, version: u16) -> c_int;
    fn SSL_CTX_set_min_proto_version(context: *mut SSL_CTX, version: u16) -> c_int;
    fn SSL_CTX_set_mode(context: *mut SSL_CTX, mode: u32) -> u32;
    fn SSL_CTX_set_options(context: *mut SSL_CTX, options: u32) -> u32;
    fn SSL_CTX_set_permute_extensions(context: *mut SSL_CTX, enabled: c_int);
    fn SSL_CTX_set_strict_cipher_list(context: *mut SSL_CTX, names: *const c_char) -> c_int;
    fn SSL_CTX_set_verify(context: *mut SSL_CTX, mode: c_int, callback: Option<VerifyOne>);
    fn SSL_CTX_set_verify_algorithm_prefs(context: *mut SSL_CTX, schemes: *const u16, length: usize) -> c_int;
    fn SSL_CTX_set_verify_algorithm_prefs_with_repeats(context: *mut SSL_CTX, schemes: *const u16, length: usize) -> c_int;
    fn SSL_CTX_use_PrivateKey(context: *mut SSL_CTX, key: *const EVP_PKEY) -> c_int;
    fn SSL_CTX_use_certificate(context: *mut SSL_CTX, certificate: *const X509) -> c_int;
    fn SSL_accept(ssl: *mut SSL) -> c_int;
    fn SSL_add_application_settings(ssl: *mut SSL, protocol: *const u8, protocol_length: usize, settings: *const u8, settings_length: usize) -> c_int;
    fn SSL_do_handshake(ssl: *mut SSL) -> c_int;
    fn SSL_free(ssl: *mut SSL);
    fn SSL_get0_alpn_selected(ssl: *const SSL, protocol: *mut *const u8, length: *mut c_uint);
    fn SSL_get0_param(ssl: *mut SSL) -> *mut X509_VERIFY_PARAM;
    fn SSL_get0_peer_application_settings(ssl: *const SSL, settings: *mut *const u8, length: *mut usize);
    fn SSL_get_cipher_by_value(value: u16) -> *const SSL_CIPHER;
    fn SSL_get_error(ssl: *const SSL, returned: c_int) -> c_int;
    fn SSL_get_verify_result(ssl: *const SSL) -> c_long;
    fn SSL_has_application_settings(ssl: *const SSL) -> c_int;
    fn SSL_new(context: *mut SSL_CTX) -> *mut SSL;
    fn SSL_read(ssl: *mut SSL, buffer: *mut c_void, length: c_int) -> c_int;
    fn SSL_set1_client_hello_groups(ssl: *mut SSL, groups: *const u16, length: usize) -> c_int;
    fn SSL_set1_client_key_shares(ssl: *mut SSL, groups: *const u16, length: usize) -> c_int;
    fn SSL_set1_delegated_credential_schemes(ssl: *mut SSL, schemes: *const u16, length: usize) -> c_int;
    fn SSL_set1_requested_trust_anchors(ssl: *mut SSL, ids: *const u8, length: usize) -> c_int;
    fn SSL_set1_tls13_ciphers(ssl: *mut SSL, suites: *const u16, flags: *const u32, length: usize) -> c_int;
    fn SSL_set_accept_state(ssl: *mut SSL);
    fn SSL_set_alps_use_new_codepoint(ssl: *mut SSL, use_new: c_int);
    fn SSL_set_bio(ssl: *mut SSL, read: *mut BIO, write: *mut BIO);
    fn SSL_set_connect_state(ssl: *mut SSL);
    fn SSL_set_ech_grease_shape(ssl: *mut SSL, length: u16, random_aead: c_int);
    fn SSL_set_enable_ech_grease(ssl: *mut SSL, enabled: c_int);
    fn SSL_set_extension_order(ssl: *mut SSL, kinds: *const u16, length: usize) -> c_int;
    fn SSL_set_grease_signature_algorithm(ssl: *mut SSL, enabled: c_int);
    fn SSL_set_record_size_limit(ssl: *mut SSL, limit: u16) -> c_int;
    fn SSL_set_tlsext_host_name(ssl: *mut SSL, name: *const c_char) -> c_int;
    fn SSL_shutdown(ssl: *mut SSL) -> c_int;
    fn SSL_write(ssl: *mut SSL, buffer: *const c_void, length: c_int) -> c_int;
    fn TLS_method() -> *const SSL_METHOD;
    fn X509_NAME_get_text_by_NID(name: *const X509_NAME, nid: c_int, out: *mut c_char, length: c_int) -> c_int;
    fn X509_STORE_CTX_free(context: *mut X509_STORE_CTX);
    fn X509_STORE_CTX_get0_untrusted(context: *const X509_STORE_CTX) -> *mut stack_st_X509;
    fn X509_STORE_CTX_init(context: *mut X509_STORE_CTX, store: *mut X509_STORE, leaf: *mut X509, chain: *mut stack_st_X509) -> c_int;
    fn X509_STORE_CTX_new() -> *mut X509_STORE_CTX;
    fn X509_STORE_CTX_set_chain(context: *mut X509_STORE_CTX, chain: *mut stack_st_X509);
    fn X509_STORE_CTX_set_error(context: *mut X509_STORE_CTX, error: c_int);
    fn X509_STORE_add_cert(store: *mut X509_STORE, certificate: *const X509) -> c_int;
    fn X509_STORE_free(store: *mut X509_STORE);
    fn X509_STORE_new() -> *mut X509_STORE;
    fn X509_STORE_up_ref(store: *mut X509_STORE) -> c_int;
    fn X509_VERIFY_PARAM_set1_host(parameters: *mut X509_VERIFY_PARAM, name: *const c_char, length: usize) -> c_int;
    fn X509_VERIFY_PARAM_set1_ip(parameters: *mut X509_VERIFY_PARAM, address: *const u8, length: usize) -> c_int;
    fn X509_VERIFY_PARAM_set_hostflags(parameters: *mut X509_VERIFY_PARAM, flags: c_uint);
    fn X509_free(certificate: *mut X509);
    fn X509_get_subject_name(certificate: *const X509) -> *mut X509_NAME;
    fn X509_up_ref(certificate: *mut X509) -> c_int;
    fn X509_verify_cert(context: *mut X509_STORE_CTX) -> c_int;
    fn X509_verify_cert_error_string(error: c_long) -> *const c_char;
    fn d2i_AutoPrivateKey(out: *mut *mut EVP_PKEY, der: *mut *const u8, length: c_long) -> *mut EVP_PKEY;
    fn d2i_X509(out: *mut *mut X509, der: *mut *const u8, length: c_long) -> *mut X509;
}
