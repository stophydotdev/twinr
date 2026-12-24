use twinr_h2::frame::ErrorCode;
use twinr_h2::{Error as H2Error, Field, Request, Tunnel};
use url::Url;

use crate::error::Error;
use crate::pool::Route;
use crate::session::{Inner, pseudo_headers};

/// Chrome's `kMaxRetryAttempts` and the try before them: how often a handshake the server left
/// unprocessed goes out again.
const TRIES: usize = 3;

/// What an HTTP/1.1 handshake says that extended `CONNECT` says otherwise, or not at all.
const HTTP1_ONLY: [&[u8]; 4] = [b"host", b"connection", b"upgrade", b"sec-websocket-key"];

/// Opens the WebSocket whose HTTP/1.1 handshake would send `fields` on an HTTP/2 connection the
/// pool already has, or `None` where Chrome dials HTTP/1.1 for it: no open connection's server
/// allows extended `CONNECT`, or the last one that did is gone.
pub(super) async fn open(
    inner: &Inner,
    route: &Route,
    url: &Url,
    fields: &[Field],
) -> Result<Option<Tunnel>, Error> {
    let Some(sent) = inner.persona.headers.websocket_h2 else {
        return Ok(None);
    };
    let (authority, path) = pseudo_headers(url);
    let request = Request {
        headers: lowercased(fields),
        weight: Some(sent.weight),
        ..Request::new("CONNECT", "https", authority, path)
    };
    let mut unprocessed = H2Error::Refused;
    for _ in 0..TRIES {
        let Some(client) = inner.pool.tunneling(route) else {
            return Ok(None);
        };
        let opening = client.open_tunnel(request.clone(), "websocket", sent.max_data);
        unprocessed = match opening.await {
            Ok(tunnel) => return Ok(Some(tunnel)),
            Err(error) if goes_out_again(&error) => error,
            Err(error) => return Err(Error::H2(error)),
        };
    }
    Err(Error::H2(unprocessed))
}

/// Whether `ShouldResendRequest` in Chrome would send a handshake that failed so once more.
fn goes_out_again(error: &H2Error) -> bool {
    let unanswered = matches!(error, H2Error::Refused | H2Error::Closed | H2Error::Io(_));
    let (H2Error::Reset(code) | H2Error::GoAway(code)) = error else {
        return unanswered;
    };
    *code == ErrorCode::HTTP_1_1_REQUIRED
}

fn lowercased(fields: &[Field]) -> Vec<Field> {
    let named = fields
        .iter()
        .map(|field| (field.name.to_ascii_lowercase(), &field.value));
    let kept = named.filter(|(name, _)| !HTTP1_ONLY.contains(&name.as_slice()));
    kept.map(|(name, value)| Field::new(name, value.clone()))
        .collect()
}
