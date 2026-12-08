//! Hands what a stream received to whoever waits on it, and says how the stream goes on.

use tokio::sync::mpsc;

use super::head::{self, Head};
use super::message::{Body, BodyEvent};
use super::stream::Remote;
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
}

pub(super) fn deliver_data(remote: Remote, data: Data) -> Outcome {
    match remote {
        Remote::Streaming(body) => {
            if body.send(BodyEvent::Data(data.payload)).is_err() {
                return Outcome::Abandoned;
            }
            finish_if(body, data.end_stream, None)
        }
        Remote::AwaitingHead(_) => Outcome::Violation(
            remote,
            ErrorCode::PROTOCOL_ERROR,
            "DATA before the response head",
        ),
        Remote::Closed => {
            Outcome::Violation(remote, ErrorCode::STREAM_CLOSED, "DATA after END_STREAM")
        }
    }
}

fn finish_if(
    body: mpsc::UnboundedSender<BodyEvent>,
    end_stream: bool,
    trailers: Option<Vec<Field>>,
) -> Outcome {
    if !end_stream {
        return Outcome::Continue(Remote::Streaming(body));
    }
    body.send(BodyEvent::End(trailers)).ok();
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
            return Outcome::Violation(
                Remote::AwaitingHead(respond),
                ErrorCode::PROTOCOL_ERROR,
                reason,
            );
        }
        Err(reason) => {
            return Outcome::Violation(
                Remote::AwaitingHead(respond),
                ErrorCode::PROTOCOL_ERROR,
                reason,
            );
        }
    };
    let Some(commands) = commands else {
        return Outcome::Abandoned;
    };
    let (events, listener) = mpsc::unbounded_channel();
    let body = Body::new(received.stream_id, listener, commands);
    if respond
        .send(Ok(Response {
            status,
            headers,
            body,
        }))
        .is_err()
    {
        return Outcome::Abandoned;
    }
    finish_if(events, received.end_stream, None)
}

pub(super) fn deliver_trailers(
    body: mpsc::UnboundedSender<BodyEvent>,
    received: Received,
) -> Outcome {
    if !received.end_stream {
        let reason = "trailers without END_STREAM";
        return Outcome::Violation(Remote::Streaming(body), ErrorCode::PROTOCOL_ERROR, reason);
    }
    match head::trailers(received.fields) {
        Ok(trailers) => finish_if(body, true, Some(trailers)),
        Err(reason) => {
            Outcome::Violation(Remote::Streaming(body), ErrorCode::PROTOCOL_ERROR, reason)
        }
    }
}
