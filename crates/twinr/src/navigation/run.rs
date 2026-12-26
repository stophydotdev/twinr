use super::changed::going;
use super::{Following, Headed};
use crate::error::Error;
use crate::response::Response;

/// The final response to `request` with its body read, sent again while a gateway fails.
pub(crate) async fn page(mut request: Following<'_>) -> Result<Response, Error> {
    loop {
        let Headed {
            answer,
            charged,
            mut slot,
            mut progress,
            cached,
            storing,
            ..
        } = head(&mut request, false).await?;
        let limits = (request.sending.max_body, request.sending.body_idle);
        let read =
            Response::read(request.hop.url.clone(), answer, limits, (charged, storing)).await;
        let (mut read, encoded_len) = read?;
        progress.encoded_body_len = Some(if cached.is_some() { 0 } else { encoded_len });
        read.cached = cached;
        slot.read(&read);
        drop(slot);
        let sent = going(request.changed.as_deref(), &request.hop);
        let retries = &mut request.retries;
        let done = retries.after_page(sent, &progress, read).await;
        let Some(mut response) = done else {
            continue;
        };
        if let Some(page) = &request.navigation.page {
            page.show(&mut response);
        }
        return Ok(response);
    }
}

/// Sends `request` until a head comes that nothing follows. Its body is buffered by an HTTP/2
/// connection unless it is `streamed`.
pub(super) async fn head(request: &mut Following<'_>, streamed: bool) -> Result<Headed, Error> {
    loop {
        let redirected = request.first.is_some();
        request.navigation.arrive(&request.hop.url, redirected)?;
        let made_up = request.intercepted().await?;
        if made_up.is_none() && request.ask().await? {
            continue;
        }
        let headed = match made_up {
            Some(headed) => Some(headed),
            None => request.send(streamed).await?,
        };
        let Some(mut headed) = headed else {
            continue;
        };
        let Some(next) = headed.next.take() else {
            return Ok(headed);
        };
        request.redirect(headed, next).await?;
    }
}
