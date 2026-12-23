# The patched BoringSSL

Every profile sends its browser's `ClientHello` with no accepted gaps. BoringSSL cannot send Firefox's or Safari's, so twinr builds it with [four patches](../../twinr-boring-sys/patches/), each a switch the profile turns on.

- Firefox, three patches: a fixed extension order, NSS's FFDHE groups in `supported_groups` (offered, never negotiated: with no DHE suite offered, only a `HelloRetryRequest` could pick one), `delegated_credentials` with the credential a server sends checked as RFC 9345 asks, `record_size_limit`, and NSS's ECH GREASE, a payload of fixed length under either AEAD. Certificates compressed with zstd decompress too.
- Safari, one patch: its two ECDHE 3DES suites, a signature algorithm listed twice, and `signature_algorithms` without a GREASE value while GREASE stays on everywhere else.

Chrome needs none: every one bundled sends what BoringSSL sends when it is configured. The `padding` extension of Chrome 100 to 123 and the Kyber draft groups of Chrome 124 to 130 are not built, so `cargo xtask profiles` cannot derive a profile for those releases.

## Why twinr keeps its own HTTP/2 and BoringSSL

Both were tried against the golden captures in 0.2.0, with the request's header names and values taken from each capture, so that only the library differed.

- [`http2`](https://crates.io/crates/http2) 0.5.20 (wreq's fork of `h2`), configured from each profile's SETTINGS order, pseudo-header order, stream dependency, PRIORITY frames and first stream ID, sent different bytes for Chrome 159, Firefox 162 and Safari 27. It acknowledges the server's SETTINGS before sending the connection `WINDOW_UPDATE`, where all three browsers send the `WINDOW_UPDATE` first. It Huffman-encodes every string, where Chrome sends `sec-ch-ua-mobile: ?0` as a raw literal because Huffman is not shorter. It indexes `:path: /` from the static table, where Firefox sends it as a literal without indexing. Its HPACK and window-update policy are not configurable, so twinr's own HTTP/2 stays.
- [`boring2`](https://crates.io/crates/boring2) 4.15.15 builds a BoringSSL (44b3df6) without trust anchor IDs, so it cannot send the `trust_anchors` extension of Chrome 155 to 159 and Opera 142, and it cannot shape Firefox 160 to 162's ECH GREASE to NSS's fixed 240-byte payload. `TlsConnector::new` would refuse those profiles with a `Gap`, so `twinr-boring-sys` stays.
