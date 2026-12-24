use bytes::BytesMut;

use super::{Conn, Stream};
use crate::http1::Http1Error;
use crate::http1::parse::Head;

impl Conn {
    /// Sends `request`, which asks to switch protocols, and reads the head of the answer, past any
    /// 1xx but `101`. After a `101` the stream and what was read past the head speak the new
    /// protocol.
    ///
    /// # Errors
    ///
    /// As [`exchange`](Self::exchange) fails.
    pub(crate) async fn upgrade(
        mut self,
        request: &[u8],
    ) -> Result<(Head, Box<dyn Stream>, BytesMut), Http1Error> {
        self.send(request).await?;
        let (mut scanned, mut received) = (0, 0);
        let head = loop {
            match Head::take(&mut self.unread, &mut scanned, false)? {
                Some(head) if head.status == 101 || head.status >= 200 => break head,
                Some(_) => (),
                None => received += self.receive(received).await?,
            }
        };
        Ok((head, self.io, self.unread))
    }
}
