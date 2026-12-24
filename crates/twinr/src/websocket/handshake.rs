use boring::sha::sha1;
use bytes::Bytes;
use data_encoding::BASE64;
use twinr_h2::Field;

use super::deflate::Agreed;
use super::error::WebSocketError;

const ACCEPT_SUFFIX: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const NO_UPGRADE: WebSocketError = WebSocketError::Handshake("no upgrade to websocket");
const WRONG_ACCEPT: WebSocketError = WebSocketError::Handshake("wrong sec-websocket-accept");
const BAD_EXTENSION: WebSocketError =
    WebSocketError::Handshake("an extension not offered or misconfigured");
const BAD_PROTOCOL: WebSocketError =
    WebSocketError::Handshake("a subprotocol not asked for, or none when one was");

/// What the server's answer settled.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Accepted {
    pub(super) deflate: Option<Agreed>,
    pub(super) protocol: Option<String>,
}

/// Checks that a `101`'s header `fields` switch to a WebSocket and prove the server read `key`.
pub(super) fn upgraded(fields: &[Field], key: &str) -> Result<(), WebSocketError> {
    let upgrade = only(fields, "upgrade", NO_UPGRADE)?;
    if !upgrade.is_some_and(|value| value.eq_ignore_ascii_case(b"websocket")) {
        return Err(NO_UPGRADE);
    }
    let connection = all(fields, "connection").flat_map(|value| value.split(|byte| *byte == b','));
    let mut options = connection.map(<[u8]>::trim_ascii);
    if !options.any(|option| option.eq_ignore_ascii_case(b"upgrade")) {
        return Err(NO_UPGRADE);
    }
    let expected = BASE64.encode(&sha1(format!("{key}{ACCEPT_SUFFIX}").as_bytes()));
    let accept = only(fields, "sec-websocket-accept", WRONG_ACCEPT)?;
    if accept.is_none_or(|accept| accept[..] != *expected.as_bytes()) {
        return Err(WRONG_ACCEPT);
    }
    Ok(())
}

/// Checks an accepting answer's header `fields` against what the handshake sent: whether it
/// `offered` `permessage-deflate`, and the subprotocols it `asked` for.
pub(super) fn accept(
    fields: &[Field],
    offered: bool,
    asked: &[String],
) -> Result<Accepted, WebSocketError> {
    let mut deflate = None;
    for listed in all(fields, "sec-websocket-extensions") {
        let listed = std::str::from_utf8(listed).map_err(|_| BAD_EXTENSION)?;
        for extension in listed.split(',') {
            let agreed = agreed(extension).filter(|_| offered && deflate.is_none());
            deflate = Some(agreed.ok_or(BAD_EXTENSION)?);
        }
    }
    let protocol = only(fields, "sec-websocket-protocol", BAD_PROTOCOL)?;
    let protocol = protocol.map(|chosen| {
        let chosen = asked.iter().find(|asked| asked.as_bytes() == &chosen[..]);
        chosen.cloned().ok_or(BAD_PROTOCOL)
    });
    let protocol = protocol.transpose()?;
    if protocol.is_none() && !asked.is_empty() {
        return Err(BAD_PROTOCOL);
    }
    Ok(Accepted { deflate, protocol })
}

fn all<'a>(fields: &'a [Field], name: &'a str) -> impl Iterator<Item = &'a Bytes> {
    let named = fields.iter().filter(move |field| field.name == name);
    named.map(|field| &field.value)
}

/// The value of header `name`, which a server may send once.
fn only<'a>(
    fields: &'a [Field],
    name: &'a str,
    twice: WebSocketError,
) -> Result<Option<&'a Bytes>, WebSocketError> {
    let mut values = all(fields, name);
    let first = values.next();
    values.next().is_none().then_some(first).ok_or(twice)
}

/// The parameters of `extension` when it is a `permessage-deflate` Chrome accepts: each named at
/// most once, a window of 8 to 15 bits, quoted or not, and no value for the others.
fn agreed(extension: &str) -> Option<Agreed> {
    let mut parts = extension.split(';').map(str::trim);
    if parts.next() != Some("permessage-deflate") {
        return None;
    }
    let mut agreed = Agreed::default();
    let mut seen = Vec::new();
    for part in parts {
        let (name, value) = match part.split_once('=') {
            Some((name, value)) => (name.trim_end(), Some(value.trim_start())),
            None => (part, None),
        };
        if seen.contains(&name) {
            return None;
        }
        seen.push(name);
        match (name, value) {
            ("server_no_context_takeover", None) => agreed.server_resets = true,
            ("client_no_context_takeover", None) => agreed.client_resets = true,
            ("server_max_window_bits", Some(value)) => drop(bits(value)?),
            ("client_max_window_bits", Some(value)) => agreed.client_bits = bits(value)?,
            _ => return None,
        }
    }
    Some(agreed)
}

fn bits(value: &str) -> Option<u8> {
    let quoted = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'));
    let value = quoted.unwrap_or(value);
    let bits: u8 = value.parse().ok().filter(|bits| (8..=15).contains(bits))?;
    (value == bits.to_string()).then_some(bits)
}

/// A decoder for the frames a fuzz target feeds, as the server's `extension` sets it up.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decoder(extension: &str, limit: usize) -> super::decoder::Decoder {
    let inflater = agreed(extension).map(super::deflate::Inflater::new);
    super::decoder::Decoder::new(limit, inflater)
}
