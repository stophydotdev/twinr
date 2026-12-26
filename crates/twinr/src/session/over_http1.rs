use tokio::time::Instant;
use twinr_h2::Field;

use super::{Exchanged, hint_names};
use crate::error::Error;
use crate::http1;
use crate::navigation::Hop;
use crate::network::Track;
use crate::pool::Lease;
use crate::response::{Answer, Body};

/// Sends `hop` with `headers` on `conn`, which `lease` takes back once the response is read.
pub(super) async fn over_http1(
    hop: &Hop,
    (path, headers): (&str, &[Field]),
    (conn, lease): (http1::Conn, Lease),
    (track, sent): (&Track, &mut Option<Instant>),
) -> Result<Exchanged, Error> {
    let upload = hop.upload.as_ref();
    if upload.is_some_and(|upload| upload.len.is_none()) {
        let reason = "a body of unknown length goes only over HTTP/2, as Chrome has it";
        return Err(Error::Conflict(reason.to_owned()));
    }
    let request = http1::encode(&hop.method, path, headers, &hop.body)?;
    track.sent(headers);
    *sent = Some(Instant::now());
    let park = Box::new(move |parked| lease.put(parked));
    let (head, body) = if let Some(body) = upload {
        body.over_http1(conn, (&request, park)).await?
    } else {
        let exchanged = conn.exchange(park, &request, hop.method == "HEAD").await;
        exchanged.map_err(Error::H1)?
    };
    let response = Answer {
        status: head.status,
        headers: head.fields(),
        body: Body::H1(body),
    };
    let hints = hint_names(headers);
    Ok(Exchanged { response, hints })
}
