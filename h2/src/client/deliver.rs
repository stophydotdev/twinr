//! Hands what a stream received to whoever waits on it, and says how the stream goes on.

use tokio::sync::mpsc;

use super::head::{self, Head};
use super::message::{Body, BodyEvent};
use super::stream::{Inbound, Remote};
use super::{Command, Responder, Response};
use crate::Field;
use crate::frame::{Data, ErrorCode, StreamId};

/// How a frame left a stream.
pub(super) enum Outcome {
    Continue(Remote),
    Abandoned,
    Violation(Remote, ErrorCode, &'static str),
}

pub(super) struct Received {
    pub(super) stream_id: StreamId,
    pub(super) fields: Vec<Field>,
    pub(super) end_stream: bool,
    pub(super) head_request: bool,
}

fn malformed(remote: Remote, reason: &'static str) -> Outcome {
    Outcome::Violation(remote, ErrorCode::PROTOCOL_ERROR, reason)
}

pub(super) fn deliver_data(remote: Remote, data: Data) -> Outcome {
    match remote {
        Remote::Streaming(mut inbound) => {
            if let Err(reason) = inbound.count(data.payload.len(), data.end_stream) {
                return malformed(Remote::Streaming(inbound), reason);
            }
            if inbound.events.send(BodyEvent::Data(data.payload)).is_err() {
                return Outcome::Abandoned;
            }
            finish_if(inbound, data.end_stream, None)
        }
        Remote::AwaitingHead(_) => malformed(remote, "DATA before the response head"),
        Remote::Closed => {
            Outcome::Violation(remote, ErrorCode::STREAM_CLOSED, "DATA after END_STREAM")
        }
    }
}

fn finish_if(inbound: Inbound, end_stream: bool, trailers: Option<Vec<Field>>) -> Outcome {
    if !end_stream {
        return Outcome::Continue(Remote::Streaming(inbound));
    }
    inbound.events.send(BodyEvent::End(trailers)).ok();
    Outcome::Continue(Remote::Closed)
}

pub(super) fn deliver_head(
    respond: Responder,
    received: Received,
    commands: Option<mpsc::UnboundedSender<Command>>,
) -> Outcome {
    let (status, headers) = match head::response_head(received.fields) {
        Ok(Head::Final { status, headers }) => (status, headers),
        Ok(Head::Informational) if !received.end_stream => {
            return Outcome::Continue(Remote::AwaitingHead(respond));
        }
        Ok(Head::Informational) => {
            let reason = "informational response ends the stream";
            return malformed(Remote::AwaitingHead(respond), reason);
        }
        Err(reason) => return malformed(Remote::AwaitingHead(respond), reason),
    };
    let no_content = received.head_request || matches!(status, 204 | 304);
    let remaining = match head::content_length(&headers) {
        Ok(_) if no_content => None,
        Ok(length) => length,
        Err(reason) => return malformed(Remote::AwaitingHead(respond), reason),
    };
    let (events, listener) = mpsc::unbounded_channel();
    let mut inbound = Inbound { events, remaining };
    if let Err(reason) = inbound.count(0, received.end_stream) {
        return malformed(Remote::AwaitingHead(respond), reason);
    }
    let Some(commands) = commands else {
        return Outcome::Abandoned;
    };
    let body = Body::new(received.stream_id, listener, commands);
    let response = Response {
        status,
        headers,
        body,
    };
    if respond.send(Ok(response)).is_err() {
        return Outcome::Abandoned;
    }
    finish_if(inbound, received.end_stream, None)
}

pub(super) fn deliver_trailers(mut inbound: Inbound, received: Received) -> Outcome {
    if !received.end_stream {
        return malformed(Remote::Streaming(inbound), "trailers without END_STREAM");
    }
    if let Err(reason) = inbound.count(0, true) {
        return malformed(Remote::Streaming(inbound), reason);
    }
    match head::trailers(received.fields) {
        Ok(trailers) => finish_if(inbound, true, Some(trailers)),
        Err(reason) => malformed(Remote::Streaming(inbound), reason),
    }
}
