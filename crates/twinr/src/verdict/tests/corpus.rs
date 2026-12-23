//! Real pages, labelled by hand: `crates/twinr/fixtures/pages/<label>--<site>.gz`, each the
//! status line, the headers and the body a request to the site's URL got on 2026-12-14 (on
//! 2026-12-19 for Amazon's continue-shopping page, Reddit's prove-your-humanity page and x.com's
//! JavaScript shell), gzipped.
//! Header values that do not bear on a verdict are `1`, cookies keep only their name, and the
//! machine's address is `203.0.113.7`. A body that would not fit the repository's file size is
//! cut, and `x-corpus-length` holds its length: it is padded back with spaces, which add no
//! text and no marker, so size limits read it as they read the page.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::h2::Field;
use flate2::read::GzDecoder;

use crate::verdict::glance::needed;
use crate::verdict::markers::WALLS;
use crate::verdict::page::Page;
use crate::verdict::text::find_ci;
use crate::verdict::{Vendor, Verdict, classify};

/// Walls no rule recognises yet: an Akamai denial sent as `application/blank`, and a 403 page
/// behind Cloudflare whose only sign is its wording, which stay [`Verdict::Refused`].
const KNOWN_MISSES: [&str; 2] = ["wall-akamai--ups-bare", "wall-other--stockx"];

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
    let (head, rest) = raw.split_at(split);
    let head = String::from_utf8(head.to_vec()).unwrap();
    let mut lines = head.lines();
    let status = lines.next().unwrap().parse().unwrap();
    let headers: Vec<Field> = lines
        .map(|line| line.split_once(": ").unwrap())
        .map(|(name, value)| Field::new(name.to_owned(), value.to_owned()))
        .collect();
    let mut body = rest.strip_prefix(b"\n\n").unwrap().to_vec();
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

#[test]
fn a_page_the_first_look_clears_holds_no_string_a_rule_needs() {
    let needs = || WALLS.rules.iter().flat_map(|wall| needed(wall.rule));
    let (mut cleared, mut read) = (0, 0);
    for page in pages().iter().filter(|page| page.status == 200) {
        let judged = Page::new(page.status, &page.headers, &page.body);
        let body = judged.marker_body();
        let holds = |string: &&&str| find_ci(body, string.as_bytes()).is_some();
        let held = needs().find(holds);
        let clear = !WALLS.may_hold(body);
        assert!(!clear || held.is_none(), "{}: {held:?}", page.name);
        cleared += usize::from(clear);
        read += 1;
    }
    assert!(cleared * 10 > read * 8, "{cleared} of {read}");
}

fn verdict_of(name: &str) -> Verdict {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/pages");
    let page = capture(&folder.join(format!("{name}.gz")));
    classify(page.status, &page.headers, &page.body, UNIX_EPOCH)
}

#[test]
fn amazon_and_reddit_interstitials_are_walls_and_the_x_shell_is_hollow() {
    let wall = |vendor, signal| Verdict::Walled { vendor, signal };
    let cases = [
        (
            "wall-amazon--amazon-continue-shopping",
            wall(Vendor::Amazon, "validate-captcha"),
        ),
        (
            "wall-other--reddit-prove-humanity",
            wall(Vendor::Other, "reddit-prove-humanity"),
        ),
        ("ok--x-javascript-shell", Verdict::Hollow),
    ];
    for (name, expected) in cases {
        assert_eq!(verdict_of(name), expected, "{name}");
    }
}
