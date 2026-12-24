//! Answers a client whose page opens a `WebSocket` or more on the connection that brought it the page, by
//! the extended `CONNECT` of RFC 8441.

use std::io::{Read, Write};

use bytes::Bytes;
use twinr_h2::frame::{self, Data, ErrorCode, GoAway, Headers, Setting, SettingId, StreamId};

use super::{Body, Client, Step, literal_without_indexing, next_step, send};
use crate::Error;
use crate::websocket;

/// Keeps the browser from asking for `/favicon.ico` between the page and its sockets.
const NO_ICON: &[u8] = b"<link rel=icon href=data:,>\n";

/// The page `GET /large` answers with: one message that takes more than one DATA frame.
const LARGE: &[u8] = b"<!doctype html><title>twinr capture</title><script>
const socket = new WebSocket(location.origin.replace('http', 'ws') + '/large');
socket.onopen = () => { socket.send(new Uint8Array(17000)); socket.close(1000, 'done'); };
</script>\n";

const STATUS_200: u8 = 0x88;
const END_STREAM: u8 = 0x1;
const CLOSE_1000: &[u8] = &[0x88, 2, 0x03, 0xe8];

/// Serves the page, then accepts each WebSocket it opens, reads it to the client's `END_STREAM`
/// and answers with a close frame, until the page's last socket has closed.
pub(super) fn serve(stream: &mut (impl Read + Write), client: &mut Client) -> Result<(), Error> {
    let allowed = Setting::new(SettingId::ENABLE_CONNECT_PROTOCOL, 1);
    send(
        stream,
        [frame::Frame::Settings(allowed.into_iter().collect())],
    )?;
    let last = loop {
        let step = next_step(client, stream)?;
        let ended = ended(client);
        match step {
            Step::Settings => send(stream, [frame::Frame::SettingsAck])?,
            Step::Request(stream_id) => send(stream, answer(client, stream_id))?,
            Step::Frame => {
                let close = ended.map(|stream_id| data(stream_id, CLOSE_1000.to_vec(), true));
                send(stream, close)?;
            }
        }
        if ended.is_some() && matches!(sent(client, ":path"), "/chat?room=1" | "/large") {
            break ended;
        }
    };
    let goaway = GoAway {
        last_stream_id: last,
        code: ErrorCode::NO_ERROR,
        debug: Bytes::new(),
    };
    send(stream, [frame::Frame::GoAway(goaway)])
}

fn answer(client: &Client, stream_id: StreamId) -> Vec<frame::Frame> {
    let mut block = vec![STATUS_200];
    let mut field = |name, value| literal_without_indexing(&mut block, name, value);
    let path = sent(client, ":path");
    let page = if sent(client, ":method") == "CONNECT" {
        if path != "/large" && !sent(client, "sec-websocket-extensions").is_empty() {
            field("sec-websocket-extensions", "permessage-deflate");
        }
        let protocols = sent(client, "sec-websocket-protocol");
        if let Some(protocol) = protocols
            .split(',')
            .next()
            .filter(|first| !first.is_empty())
        {
            field("sec-websocket-protocol", protocol);
        }
        None
    } else {
        field("content-type", "text/html; charset=utf-8");
        field("set-cookie", "twinr=1; Path=/");
        Some(match path {
            "/large" => [LARGE, NO_ICON].concat(),
            _ => [websocket::PAGE, NO_ICON].concat(),
        })
    };
    let headers = frame::Frame::Headers(Headers {
        stream_id,
        priority: None,
        block: block.into(),
        end_stream: false,
        end_headers: true,
        pad_len: None,
    });
    let page = page.map(|page| data(stream_id, page, true));
    [headers].into_iter().chain(page).collect()
}

fn data(stream_id: StreamId, payload: Vec<u8>, end_stream: bool) -> frame::Frame {
    frame::Frame::Data(Data {
        stream_id,
        payload: payload.into(),
        end_stream,
        pad_len: None,
    })
}

/// The latest request's header `name`, or nothing when it has none.
fn sent<'a>(client: &'a Client, name: &str) -> &'a str {
    let mut blocks = client.frames.iter().rev();
    let latest = blocks.find_map(|frame| frame.body.header_block());
    let mut fields = latest.into_iter().flat_map(|block| &block.fields);
    let field = fields.find(|field| field.name == name);
    field.map_or("", |field| field.value.as_str())
}

/// The stream the client's latest frame ended, if that was DATA.
fn ended(client: &Client) -> Option<StreamId> {
    let latest = client.frames.last()?;
    let ends = latest.kind == frame::kind::DATA && latest.flags & END_STREAM != 0;
    StreamId::new(latest.stream_id).filter(|_| ends && matches!(latest.body, Body::Payload(_)))
}
