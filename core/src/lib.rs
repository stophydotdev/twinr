//! twinr: an HTTP client that is indistinguishable from a real browser.
//!
//! One persona describes one browser identity: its TLS `ClientHello`, HTTP/2 frames, header
//! order, client hints, locale and timezone. A session holds exactly one persona and refuses
//! settings that contradict it.
