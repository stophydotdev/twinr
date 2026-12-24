use std::time::{Duration, SystemTime};

use super::Response;
use crate::verdict::{self, Verdict};

impl Response {
    /// Whether the response is a wall, a refusal, a throttle or an empty shell. Each call reads
    /// up to the first 256 KiB of the body, so keep the answer rather than ask twice; a
    /// `Retry-After` date is measured from the call.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        verdict::verdict(self.status, &self.headers, &self.body)
    }

    /// Whether the status is 2xx and [`verdict`](Self::verdict) is [`Verdict::Ok`].
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status) && self.verdict() == Verdict::Ok
    }

    /// The wait `Retry-After` asks for, whatever the status; `None` if absent or invalid. A date
    /// is measured from this call.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        let asked = self.header("retry-after")?;
        verdict::retry_after(asked, SystemTime::now())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::Response;
    use crate::tests::server::{Reply, Server};

    #[tokio::test]
    async fn only_an_unblocked_2xx_is_a_success_and_any_status_may_ask_to_wait() {
        let server = Server::start(|seen| match seen.path.as_str() {
            "/missing" => Reply::status(404).with("retry-after", "7"),
            "/wall" => Reply::ok("").with("cf-mitigated", "challenge"),
            _ => Reply::ok("page"),
        })
        .await;
        let session = server.session();
        let fetch = async |path| session.get(&server.url(path)).send().await.unwrap();
        let outcome = |page: &Response| (page.is_success(), page.retry_after());
        let asked = Some(Duration::from_secs(7));
        assert_eq!(outcome(&fetch("/").await), (true, None));
        assert_eq!(outcome(&fetch("/missing").await), (false, asked));
        assert_eq!(outcome(&fetch("/wall").await), (false, None));
    }
}
