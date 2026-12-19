use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::frontier::{Frontier, Queued};
use super::run::Kind;
use super::{Crawl, Settings, Stats};
use crate::error::Error;
use crate::session::Session;

const VERSION: u32 = 1;

#[derive(Serialize)]
struct Saving<'a> {
    version: u32,
    settings: &'a Settings,
    frontier: &'a Frontier,
    in_flight: Vec<&'a Queued>,
    sitemaps: Vec<&'a String>,
    fingerprints: &'a HashSet<u64>,
    stats: Stats,
    started: usize,
}

#[derive(Deserialize)]
struct Saved {
    version: u32,
    settings: Settings,
    frontier: Frontier,
    in_flight: Vec<Queued>,
    sitemaps: VecDeque<String>,
    fingerprints: HashSet<u64>,
    stats: Stats,
    started: usize,
}

impl Crawl {
    /// Writes the crawl to `path` as versioned JSON: its settings, queues, the URLs it has seen,
    /// the text fingerprints and stats. A page or sitemap in flight is saved as still queued.
    /// The file is written beside `path`, synced and renamed over it, so a crash leaves the old
    /// checkpoint or the new one, never half of one.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be written.
    pub async fn save(&self, path: impl AsRef<Path>) -> Result<(), Error> {
        let pages = self.running.values().filter_map(|work| match &work.kind {
            Kind::Page(queued) => Some(queued),
            Kind::Robots | Kind::Sitemap(_) => None,
        });
        let in_flight: Vec<&Queued> = pages.collect();
        let sitemaps = self.running.values().filter_map(|work| match &work.kind {
            Kind::Sitemap(url) => Some(url),
            Kind::Robots | Kind::Page(_) => None,
        });
        let saving = Saving {
            version: VERSION,
            settings: &self.settings,
            frontier: &self.frontier,
            started: self.started - in_flight.len(),
            in_flight,
            sitemaps: sitemaps.chain(&self.sitemaps).collect(),
            fingerprints: &self.fingerprints,
            stats: self.stats,
        };
        let json = serde_json::to_vec(&saving).map_err(io::Error::other)?;
        let path = path.as_ref().to_owned();
        let written = tokio::task::spawn_blocking(move || write_atomically(&path, &json));
        written.await.map_err(io::Error::other)??;
        Ok(())
    }

    /// Picks a crawl up where [`Crawl::save`] left it, on `session`. Every robots.txt is fetched
    /// again before its origin's next page.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the file cannot be read, and [`Error::Checkpoint`] when it is not a
    /// checkpoint this version of twinr writes.
    pub async fn resume(session: &Session, path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref().to_owned();
        let read = tokio::task::spawn_blocking(move || fs::read(path));
        let bytes = read.await.map_err(io::Error::other)??;
        let saved: Saved =
            serde_json::from_slice(&bytes).map_err(|error| Error::Checkpoint(error.to_string()))?;
        if saved.version != VERSION {
            let version = saved.version;
            return Err(Error::Checkpoint(format!(
                "version {version}, not {VERSION}"
            )));
        }
        let mut crawl = Self::new(session, saved.settings);
        crawl.frontier = saved.frontier;
        crawl.frontier.recount();
        saved
            .in_flight
            .into_iter()
            .rev()
            .for_each(|queued| crawl.frontier.put_back(queued));
        crawl.sitemaps = saved.sitemaps;
        crawl.fingerprints = saved.fingerprints;
        crawl.stats = saved.stats;
        crawl.started = saved.started;
        Ok(crawl)
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    let mut file = File::create(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}
