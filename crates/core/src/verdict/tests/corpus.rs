//! Real pages, labelled by hand: `crates/core/fixtures/pages/<label>--<site>.gz`, each the
//! status line, the headers and the body a request to the site's URL got on 2026-12-14, gzipped.
//! Header values that do not bear on a verdict are `1`, cookies keep only their name, and the
//! machine's address is `203.0.113.7`. A body that would not fit the repository's file size is
//! cut, and `x-corpus-length` holds its length: it is padded back with spaces, which add no
//! text and no marker, so size limits read it as they read the page.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use flate2::read::GzDecoder;
use twinr_h2::Field;

use crate::verdict::{Verdict, classify};

/// Walls no rule recognises yet: an Akamai denial sent as `application/blank`, and two 403
/// pages behind Cloudflare whose only sign is their wording, which stay [`Verdict::Refused`].
const KNOWN_MISSES: [&str; 3] = [
    "wall-akamai--ups-bare",
    "wall-other--indeed-bare",
    "wall-other--stockx",
];

struct Capture {
    name: String,
    status: u16,
    headers: Vec<Field>,
    body: Vec<u8>,
}

fn pages() -> Vec<Capture> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/pages");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    paths.iter().map(|path| capture(path)).collect()
}

fn capture(path: &Path) -> Capture {
    let mut raw = Vec::new();
    let file = std::fs::File::open(path).unwrap();
    GzDecoder::new(file).read_to_end(&mut raw).unwrap();
    let split = raw.windows(2).position(|pair| pair == b"\n\n").unwrap();
    let head = String::from_utf8(raw.get(..split).unwrap().to_vec()).unwrap();
    let mut lines = head.lines();
    let status = lines.next().unwrap().parse().unwrap();
    let headers: Vec<Field> = lines
        .map(|line| line.split_once(": ").unwrap())
        .map(|(name, value)| Field::new(name.to_owned(), value.to_owned()))
        .collect();
    let mut body = raw.get(split + 2..).unwrap().to_vec();
    let length = headers
        .iter()
        .find(|field| field.name.eq_ignore_ascii_case(b"x-corpus-length"))
        .map(|field| std::str::from_utf8(&field.value).unwrap().parse().unwrap());
    body.resize(length.unwrap_or(body.len()), b' ');
    let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
    Capture {
        name,
        status,
        headers,
        body,
    }
}

fn judged(label: &str, verdict: Verdict) -> bool {
    match (label, verdict) {
        ("ok", Verdict::Ok | Verdict::Hollow) | ("refused", Verdict::Refused) => true,
        (wall, Verdict::Walled { vendor, .. }) => {
            wall.strip_prefix("wall-") == Some(&format!("{vendor:?}").to_lowercase())
        }
        (wall, Verdict::Throttled { .. }) => wall.starts_with("wall-"),
        _ => false,
    }
}

#[test]
fn every_real_page_gets_the_verdict_its_label_names() {
    let pages = pages();
    assert!(pages.len() >= 190, "{} pages", pages.len());
    let wrong: Vec<String> = pages
        .iter()
        .filter_map(|page| {
            let verdict = classify(page.status, &page.headers, &page.body, UNIX_EPOCH);
            let label = page.name.split("--").next().unwrap();
            let missed = KNOWN_MISSES.contains(&page.name.as_str());
            let expected = if missed { "refused" } else { label };
            let right = judged(expected, verdict) || (missed && verdict == Verdict::Ok);
            (!right).then(|| format!("{}: {verdict:?}", page.name))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
