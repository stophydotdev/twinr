//! Feeds arbitrary `set-cookie` lines into a jar, and arbitrary JSON into its import. The first
//! byte picks the response URL. Whatever a jar keeps imports back unchanged, and no `cookie`
//! header it builds can break the header block.

#![no_main]

use libfuzzer_sys::fuzz_target;
use twinr::Cookie;
use twinr::fuzzing::{import, remember};
use url::Url;

const URLS: [&str; 5] = [
    "https://example.com/a/b",
    "https://www.example.co.uk/",
    "https://127.0.0.1/x/",
    "https://[::1]/",
    "https://localhost/",
];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let url = URLS.iter().cycle().nth(usize::from(pick));
    let Some(Ok(url)) = url.map(|url| Url::parse(url)) else {
        return;
    };
    let lines: Vec<&[u8]> = rest.split(|&byte| byte == b'\n').collect();
    let remembered = remember(&url, &lines);
    if let Some(header) = &remembered.header {
        assert!(!header.contains(['\r', '\n', '\0']), "{header:?}");
    }
    reimports(&remembered.cookies);
    if let Ok(cookies) = serde_json::from_slice::<Vec<Cookie>>(rest)
        && let Ok(kept) = import(cookies)
    {
        reimports(&kept);
    }
});

fn reimports(cookies: &[Cookie]) {
    let again = import(cookies.to_vec());
    assert!(
        again.as_ref().is_ok_and(|again| again == cookies),
        "{again:?} != {cookies:?}"
    );
}
