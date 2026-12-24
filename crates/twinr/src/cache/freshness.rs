use std::time::{Duration, SystemTime};

use twinr_h2::Field;

use super::Entry;
use super::headers::{listed, lists};
use crate::response::values;

impl Entry {
    /// Whether the response may be used at `now` without asking the server, as Chromium's
    /// `HttpResponseHeaders::RequiresValidation` decides it.
    pub(super) fn is_fresh(&self, now: SystemTime) -> bool {
        self.lifetime() > self.age(now)
    }

    /// Whether keeping the response can ever save anything: it is fresh for a while, or it can be
    /// checked with the server, which Chromium does only for a 200.
    pub(super) fn is_useful(&self) -> bool {
        let refused = matches!(self.status, 100..=199 | 206 | 304 | 401 | 407 | 416 | 500..);
        let no_store = lists(&self.headers, "cache-control", "no-store");
        !refused && !no_store && (!self.lifetime().is_zero() || !self.validators(true).is_empty())
    }

    /// The headers that ask the server whether the response still stands. Without `selected`, the
    /// server might choose another response now, so only its `etag` can tell.
    pub(super) fn validators(&self, selected: bool) -> Vec<Field> {
        let named = [
            ("etag", "if-none-match", true),
            ("last-modified", "if-modified-since", selected),
        ];
        let sent = named
            .into_iter()
            .filter(|(.., sent)| *sent && self.status == 200);
        let valued = sent.filter_map(|(kept, asked, _)| {
            let mut kept = self.headers.iter().filter(|field| field.name == kept);
            let value = kept.next().map(|field| field.value.clone())?;
            (!value.is_empty()).then(|| Field::new(asked, value))
        });
        valued.collect()
    }

    /// How long the response stays fresh, Chromium's `GetFreshnessLifetimes`: `max-age`, else
    /// `expires`, else a tenth of its age when it was sent, and forever for a permanent answer.
    fn lifetime(&self) -> Duration {
        let headers = &self.headers;
        let directive = |name| lists(headers, "cache-control", name);
        let legacy = lists(headers, "pragma", "no-cache") && !directive("immutable");
        if directive("no-cache") || directive("no-store") || legacy {
            return Duration::ZERO;
        }
        if let Some(age) = listed(headers, "cache-control").find_map(max_age) {
            return age;
        }
        let date = self.date("date").unwrap_or(self.answered);
        if values(headers, "expires").next().is_some() {
            let expires = self.date("expires");
            let left = expires.and_then(|expires| expires.duration_since(date).ok());
            return left.unwrap_or_default();
        }
        let guessed = matches!(self.status, 200 | 203) && !directive("must-revalidate");
        let modified = self.date("last-modified").filter(|_| guessed);
        if let Some(old) = modified.and_then(|modified| date.duration_since(modified).ok()) {
            return old / 10;
        }
        match self.status {
            300 | 301 | 308 | 410 => Duration::MAX,
            _ => Duration::ZERO,
        }
    }

    /// RFC 9111's `current_age` (section 4.2.3), as Chromium's `GetCurrentAge` computes it.
    fn age(&self, now: SystemTime) -> Duration {
        let since = |later: SystemTime, earlier| later.duration_since(earlier).unwrap_or_default();
        let date = self.date("date").unwrap_or(self.answered);
        let sent = values(&self.headers, "age").next().and_then(seconds);
        let delay = since(self.answered, self.asked);
        let corrected = sent.unwrap_or_default() + delay;
        let apparent = since(self.answered, date);
        apparent.max(corrected) + since(now, self.answered)
    }

    fn date(&self, name: &str) -> Option<SystemTime> {
        let value = values(&self.headers, name).next()?;
        httpdate::parse_http_date(value.trim()).ok()
    }
}

fn max_age(directive: &str) -> Option<Duration> {
    let (name, value) = directive.split_once('=')?;
    let named = name.eq_ignore_ascii_case("max-age");
    named.then(|| seconds(value)).flatten()
}

/// Whole seconds, as many as 32 bits hold when there are more.
fn seconds(value: &str) -> Option<Duration> {
    let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    let seconds = digits.then(|| value.parse().unwrap_or(u32::MAX))?;
    Some(Duration::from_secs(seconds.into()))
}
