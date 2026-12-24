use std::io;

use bytes::Bytes;
use tokio::task::{Id, JoinError};
use tokio::time::Instant;
use url::Url;

use super::frontier::{Queued, origin};
use super::html::{Document, says_nofollow};
use super::robots::Rules;
use super::sitemap::{self, Sitemap};
use super::{Crawl, Page, normalize};
use crate::error::Error;
use crate::response::Response;
use crate::verdict::Verdict;

/// Pages with fewer visible words are never skipped as duplicates: a short page such as an
/// empty search result says too little to tell apart.
const MIN_DEDUP_WORDS: usize = 20;

type Joined = Result<(Id, Event), JoinError>;

/// What a finished request brings back.
pub(super) enum Event {
    Robots(Rules),
    Page(Result<Response, Error>),
    Sitemap(Option<Bytes>),
}

/// What a request in flight is for, and the origin it went to.
pub(super) struct Work {
    pub(super) origin: String,
    pub(super) kind: Kind,
}

pub(super) enum Kind {
    Robots,
    Page(Queued),
    Sitemap(String),
}

impl Crawl {
    /// The next page, or `None` once nothing is queued or in flight, or the page budget is spent.
    /// An `Err` is one page's failure, and the crawl goes on after it.
    pub async fn next(&mut self) -> Option<Result<Page, Error>> {
        let mut page = None;
        while page.is_none() {
            let now = Instant::now();
            self.dispatch(now);
            let joined = self.join(self.wake(now)).await?;
            page = joined.and_then(|joined| self.finish(joined));
        }
        page
    }

    /// The next request to finish, or `None` inside when `wake` came first; `None` when nothing
    /// is in flight or due.
    async fn join(&mut self, wake: Option<Instant>) -> Option<Option<Joined>> {
        if self.tasks.is_empty() {
            tokio::time::sleep_until(wake?).await;
            return Some(None);
        }
        let Some(wake) = wake else {
            return Some(self.tasks.join_next_with_id().await);
        };
        let joined = tokio::time::timeout_at(wake, self.tasks.join_next_with_id()).await;
        Some(joined.ok().flatten())
    }

    /// Sends what may go now: robots.txt files first, then pages, then sitemaps while fewer URLs
    /// are queued than pages are left.
    fn dispatch(&mut self, now: Instant) {
        if self.is_spent() {
            return;
        }
        for origin in self.waiting_origins() {
            self.send_robots(origin, now);
        }
        while let Some(queued) = self.next_page(now) {
            self.send_page(queued, now);
        }
        while let Some(url) = self.next_sitemap(now) {
            self.send_sitemap(url, now);
        }
    }

    fn is_spent(&self) -> bool {
        self.started >= self.settings.max_pages
    }

    /// The origins with URLs or sitemaps queued.
    fn waiting_origins(&self) -> Vec<String> {
        let queued = self.frontier.origins().map(str::to_owned);
        let sitemaps = self.sitemaps.iter().filter_map(|url| Url::parse(url).ok());
        queued.chain(sitemaps.map(|url| origin(&url))).collect()
    }

    fn has_room(&self) -> bool {
        self.tasks.len() < self.settings.concurrency
    }

    fn next_page(&mut self, now: Instant) -> Option<Queued> {
        (self.has_room() && !self.is_spent()).then_some(())?;
        let sites = &self.sites;
        self.frontier.next(|origin| sites.ready(origin, now))
    }

    fn next_sitemap(&mut self, now: Instant) -> Option<String> {
        let budget = self.settings.max_pages.saturating_sub(self.started);
        (self.has_room() && self.frontier.len() < budget).then_some(())?;
        let sites = &self.sites;
        let ready = |url: &String| Url::parse(url).is_ok_and(|url| sites.ready(&origin(&url), now));
        let at = self.sitemaps.iter().position(ready)?;
        self.sitemaps.remove(at)
    }

    fn send_robots(&mut self, origin: String, now: Instant) {
        let due = self.sites.needs_robots(&origin, now) && self.sites.free(&origin, now);
        if !due || !self.has_room() {
            return;
        }
        let url = format!("{origin}/robots.txt");
        let request = self.session.get(&url).limiter(self.sites.limiter.clone());
        let token = self.settings.agent.clone();
        self.sites.fetching_robots(&origin);
        let task = async move {
            let rules = match request.send().await {
                Ok(page) => Rules::answered(page.status, &page.body, token.as_deref()),
                Err(_) => Rules::disallow_all(),
            };
            Event::Robots(rules)
        };
        self.spawn(
            Work {
                origin,
                kind: Kind::Robots,
            },
            now,
            task,
        );
    }

    fn send_sitemap(&mut self, url: String, now: Instant) {
        let Ok(parsed) = Url::parse(&url) else {
            return;
        };
        let request = self.session.get(&url).limiter(self.sites.limiter.clone());
        let task = async move { Event::Sitemap(request.send().await.ok().map(|page| page.body)) };
        let origin = origin(&parsed);
        self.spawn(
            Work {
                origin,
                kind: Kind::Sitemap(url),
            },
            now,
            task,
        );
    }

    fn send_page(&mut self, queued: Queued, now: Instant) {
        let Ok(url) = Url::parse(&queued.url) else {
            return;
        };
        let origin = origin(&url);
        if !self
            .sites
            .rules(&origin)
            .is_some_and(|rules| rules.allows(&url))
        {
            self.stats.skipped.robots += 1;
            return;
        }
        self.started += 1;
        let request = self
            .session
            .get(url.as_str())
            .limiter(self.sites.limiter.clone())
            .follow_redirects(false);
        let task = async move { Event::Page(request.send().await) };
        self.spawn(
            Work {
                origin,
                kind: Kind::Page(queued),
            },
            now,
            task,
        );
    }

    fn spawn(
        &mut self,
        work: Work,
        now: Instant,
        task: impl Future<Output = Event> + Send + 'static,
    ) {
        self.sites.sent(&work.origin, now);
        let id = self.tasks.spawn(task).id();
        self.running.insert(id, work);
    }

    /// The soonest a `Crawl-delay` or `Retry-After` lets a waiting origin send, if later than
    /// `now`, when [`dispatch`](Self::dispatch) last looked.
    fn wake(&self, now: Instant) -> Option<Instant> {
        if self.is_spent() {
            return None;
        }
        let origins = self.waiting_origins();
        let wakes = origins.iter().filter_map(|origin| self.sites.wake(origin));
        wakes.filter(|wake| *wake > now).min()
    }

    fn finish(&mut self, joined: Joined) -> Option<Result<Page, Error>> {
        let id = joined.as_ref().map_or_else(JoinError::id, |(id, _)| *id);
        let Work { origin, kind } = self.running.remove(&id)?;
        self.sites.done(&origin);
        let event = match joined {
            Ok((_, event)) => event,
            Err(failed) => Event::Page(Err(Error::Io(io::Error::other(failed)))),
        };
        match (kind, event) {
            (Kind::Robots, Event::Robots(rules)) => {
                self.robots_read(&origin, rules);
                None
            }
            (Kind::Page(queued), Event::Page(result)) => self.page_read(queued.depth, result),
            (Kind::Sitemap(_), Event::Sitemap(body)) => {
                self.sitemap_read(body);
                None
            }
            (Kind::Robots, _) => {
                self.sites.fetched_robots(&origin, Rules::disallow_all());
                None
            }
            (Kind::Page(_) | Kind::Sitemap(_), _) => None,
        }
    }

    fn robots_read(&mut self, origin: &str, rules: Rules) {
        if self.settings.sitemaps {
            let listed = rules.sitemaps.iter().cloned();
            let urls = listed.chain([format!("{origin}/sitemap.xml")]);
            urls.for_each(|url| self.queue_sitemap(&url));
        }
        self.sites.fetched_robots(origin, rules);
    }

    fn queue_sitemap(&mut self, url: &str) {
        let url = Url::parse(url).ok().and_then(normalize);
        let url = url.filter(|url| self.settings.scope.holds(&self.seeds, url));
        let fresh = url.filter(|url| self.frontier.see_sitemap(url));
        self.sitemaps.extend(fresh.map(String::from));
    }

    fn sitemap_read(&mut self, body: Option<Bytes>) {
        match body.and_then(sitemap::parse) {
            Some(Sitemap::Index(locs)) => locs.iter().for_each(|loc| self.queue_sitemap(loc)),
            Some(Sitemap::Urls(locs)) => {
                let urls = locs
                    .iter()
                    .filter_map(|loc| Url::parse(loc).ok().and_then(normalize));
                urls.for_each(|url| self.enqueue(&url, 0));
            }
            None => {}
        }
    }

    fn page_read(
        &mut self,
        depth: usize,
        result: Result<Response, Error>,
    ) -> Option<Result<Page, Error>> {
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                self.stats.errors += 1;
                return Some(Err(error));
            }
        };
        if (300..400).contains(&response.status) {
            let location = response.header("location");
            let target = location.and_then(|location| response.url.join(location).ok());
            let target = target.and_then(normalize);
            target.inspect(|target| self.enqueue(target, depth));
            return None;
        }
        let verdict = response.verdict();
        let readable = matches!(verdict, Verdict::Ok | Verdict::Hollow)
            && (200..300).contains(&response.status)
            && response
                .header("content-type")
                .is_none_or(|kind| kind.to_ascii_lowercase().contains("html"));
        let document = readable.then(|| {
            Document::read(
                &response.url,
                response.header("content-type"),
                &response.body,
            )
        });
        let final_url = normalize(response.url.clone());
        if let Some(final_url) = &final_url {
            self.frontier.see(final_url);
        }
        if document
            .as_ref()
            .is_some_and(|document| !self.fresh(&document.text))
        {
            self.stats.skipped.duplicate += 1;
            return None;
        }
        self.stats.pages += 1;
        match verdict {
            Verdict::Walled { .. } => self.stats.walled += 1,
            Verdict::Throttled { .. } => self.stats.throttled += 1,
            Verdict::Ok | Verdict::Hollow | Verdict::Refused => {}
        }
        let nofollow = response.values("x-robots-tag").any(says_nofollow);
        let in_scope = final_url.is_some_and(|url| self.settings.scope.holds(&self.seeds, &url));
        let canonical = document
            .as_ref()
            .and_then(|document| document.canonical.clone());
        let links = document
            .filter(|_| in_scope && !nofollow)
            .map(|document| document.links);
        for url in links.into_iter().flatten().filter_map(normalize) {
            self.enqueue(&url, depth + 1);
        }
        Some(Ok(Page {
            response,
            depth,
            canonical,
        }))
    }

    /// Whether `text` is unlike every earlier page's, remembering it; short text always is.
    fn fresh(&mut self, text: &str) -> bool {
        if text.split(' ').count() < MIN_DEDUP_WORDS {
            return true;
        }
        let fingerprint = text.bytes().fold(0xCBF2_9CE4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3)
        });
        self.fingerprints.insert(fingerprint)
    }
}
