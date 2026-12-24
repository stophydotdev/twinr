//! The WebSocket half of an HTTP/1.1 capture: a page that opens sockets, and the frames the
//! client sends on one after its handshake.

use std::io::{Read, Write};

use boring::base64::encode_block;
use boring::sha::sha1;

use crate::Error;
use crate::http1::Http1Request;

/// The page `GET /websocket` answers with: it opens one socket, then one that asks for
/// subprotocols, and on each sends a short text, the same text again, a text that repeats
/// itself and four binary bytes, then closes with a code and a reason.
pub(crate) const PAGE: &[u8] = b"<!doctype html><title>twinr capture</title><script>
const open = (path, protocols) => new Promise(done => {
  const socket = new WebSocket(location.origin.replace('http', 'ws') + path, protocols);
  socket.onclose = done;
  socket.onopen = () => {
    for (const text of ['hello', 'hello', 'twinr '.repeat(40)]) socket.send(text);
    socket.send(new Uint8Array([0, 1, 2, 255]));
    socket.close(1000, 'done');
  };
});
open('/socket').then(() => open('/chat?room=1', ['chat', 'v2']));
</script>\n";

const ACCEPT_SUFFIX: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const CLOSE: u8 = 0x88;
const MAX_FRAMES: usize = 1 << 20;

/// Accepts the handshake `request` when it is one, with its first subprotocol and
/// `permessage-deflate` if it offers them, then reads into `request.body` every frame up to the
/// client's close and answers that; `unread` holds what came after the head. `false` when the
/// request is no WebSocket handshake.
pub(crate) fn record(
    stream: &mut (impl Read + Write),
    unread: &mut Vec<u8>,
    request: &mut Http1Request,
) -> Result<bool, Error> {
    let Some(key) = request.header("sec-websocket-key") else {
        return Ok(false);
    };
    let accept = encode_block(&sha1(format!("{key}{ACCEPT_SUFFIX}").as_bytes()));
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    let offers = request.header("sec-websocket-extensions");
    if offers.is_some_and(|offers| offers.contains("permessage-deflate")) {
        head.push_str("Sec-WebSocket-Extensions: permessage-deflate\r\n");
    }
    let protocols = request.header("sec-websocket-protocol");
    if let Some(protocol) = protocols.and_then(|listed| listed.split(',').next()) {
        head = format!("{head}Sec-WebSocket-Protocol: {protocol}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()?;
    let mut at = 0;
    while !closes(unread, &mut at)? {
        let mut chunk = [0; 4096];
        let read = stream.read(&mut chunk)?;
        if read == 0 || unread.len() > MAX_FRAMES {
            return Err(Error::Malformed("a WebSocket without a close frame"));
        }
        unread.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
    request.body.0.extend(unread.drain(..at));
    stream.write_all(&[CLOSE, 2, 0x03, 0xe8])?;
    stream.flush()?;
    Ok(true)
}

/// Moves `at` past each whole frame in `unread`, and tells whether the last was a close frame.
fn closes(unread: &[u8], at: &mut usize) -> Result<bool, Error> {
    while let Some(next) = frame(unread.get(*at..).unwrap_or_default())? {
        *at += next.length;
        if next.first == CLOSE {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A client frame: its first byte, its whole length, and its payload unmasked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFrame {
    /// The final flag, the reserved bits and the opcode.
    pub first: u8,
    /// The frame's bytes on the wire, header and mask included.
    pub length: usize,
    /// The payload, unmasked but still compressed if it was.
    pub payload: Vec<u8>,
}

/// The frames in `bytes`, which a client sent after its handshake.
///
/// # Errors
///
/// [`Error::Malformed`] for a frame that is unmasked or cut short.
pub fn frames(bytes: &[u8]) -> Result<Vec<ClientFrame>, Error> {
    let (mut frames, mut left) = (Vec::new(), bytes);
    while !left.is_empty() {
        let next = frame(left)?.ok_or(Error::Malformed("a WebSocket frame cut short"))?;
        left = left.get(next.length..).unwrap_or_default();
        frames.push(next);
    }
    Ok(frames)
}

fn frame(bytes: &[u8]) -> Result<Option<ClientFrame>, Error> {
    let Some((&[first, second], rest)) = bytes.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let (length, rest) = match (second & 0x7f, rest) {
        _ if second & 0x80 == 0 => return Err(Error::Malformed("an unmasked client frame")),
        (127, rest) => {
            let Some((length, rest)) = rest.split_first_chunk() else {
                return Ok(None);
            };
            let length = usize::try_from(u64::from_be_bytes(*length));
            (length.unwrap_or(usize::MAX), rest)
        }
        (126, [high, low, rest @ ..]) => (usize::from(u16::from_be_bytes([*high, *low])), rest),
        (126, _) => return Ok(None),
        (length, rest) => (usize::from(length), rest),
    };
    let Some((mask, rest)) = rest.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let Some(payload) = rest.get(..length) else {
        return Ok(None);
    };
    let unmasked = payload.iter().zip(mask.iter().cycle());
    Ok(Some(ClientFrame {
        first,
        length: bytes.len() - rest.len() + length,
        payload: unmasked.map(|(byte, key)| byte ^ key).collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::frames;

    #[test]
    fn frames_are_split_and_unmasked() {
        let sent = [
            0x81,
            0x82,
            1,
            2,
            3,
            4,
            b'h' ^ 1,
            b'i' ^ 2,
            0x88,
            0x80,
            9,
            9,
            9,
            9,
        ];
        let split = frames(&sent).unwrap();
        assert_eq!(split.len(), 2);
        assert_eq!((split[0].first, split[0].length), (0x81, 8));
        assert_eq!(split[0].payload, b"hi");
        assert_eq!((split[1].first, split[1].length), (0x88, 6));
        assert!(frames(&sent[..5]).is_err());
        assert!(frames(&[0x81, 0]).is_err());
    }
}
