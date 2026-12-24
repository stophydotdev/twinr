use std::fs;

use super::profiles::{directory, golden_os};
use crate::{Browser, Os};

/// Each `<major>.<os>.capture.json` in `profiles/<browser>`: the golden capture of the browser on
/// that OS its OS values were read from.
pub(crate) fn ours(browser: Browser) -> Vec<(u16, Os)> {
    let names = fs::read_dir(directory(browser)).unwrap().map(|entry| {
        let name = entry.unwrap().file_name();
        name.to_string_lossy().into_owned()
    });
    let pairs = names.filter_map(|name| {
        let (major, rest) = name.strip_suffix(".capture.json")?.split_once('.')?;
        let os = Os::ALL.iter().find(|os| os.key() == rest)?;
        Some((major.parse().ok()?, *os))
    });
    pairs.collect()
}

pub(crate) fn os_files(browser: Browser) -> Vec<String> {
    let golden = golden_os(browser);
    let others = Os::ALL.iter().filter(|os| os.key() != golden);
    let pairs = others.flat_map(|&os| browser.versions_for(os).map(move |major| (major, os)));
    pairs
        .map(|(major, os)| format!("{major}.{os}.json"))
        .collect()
}

#[test]
fn every_os_file_has_a_capture_and_every_capture_a_file() {
    for &browser in Browser::ALL {
        let mut captured: Vec<String> = ours(browser)
            .into_iter()
            .map(|(major, os)| format!("{major}.{os}.json"))
            .collect();
        let mut files = os_files(browser);
        captured.sort();
        files.sort();
        assert_eq!(files, captured, "{browser}");
    }
}
