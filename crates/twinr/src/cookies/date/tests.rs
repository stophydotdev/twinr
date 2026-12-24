use std::time::{Duration, SystemTime};

use super::parse;

fn seconds(text: &str) -> Option<u64> {
    let since = |at: SystemTime| at.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    parse(text).map(|at| since(at).as_secs())
}

#[test]
fn a_date_reads_in_every_form_a_page_writes_it() {
    for text in [
        "Sat, 29 Feb 2020 13:07:09 GMT",
        "Sat, 29 Feb 2020 13:07:09 UTC",
        "Sat, 29-Feb-2020 13:07:09 GMT",
        "Saturday, 29-Feb-20 13:07:09 GMT",
        "Sat Feb 29 13:07:09 2020",
        "Sat Feb 29 2020 13:07:09 GMT+0000 (Coordinated Universal Time)",
        "2020 february 29th 13:7:9",
    ] {
        assert_eq!(seconds(text), Some(1_582_981_629), "{text}");
    }
    let httpdate = |at| httpdate::fmt_http_date(SystemTime::UNIX_EPOCH + Duration::from_secs(at));
    for at in (0..4_102_444_800).step_by(86_400 * 13 + 3607) {
        assert_eq!(seconds(&httpdate(at)), Some(at));
    }
}

#[test]
fn an_old_date_is_the_epoch_and_no_date_is_none() {
    assert_eq!(seconds("Thu, 1 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(seconds("Mon, 01 Jan 1601 00:00:00 GMT"), Some(0));
    for text in [
        "",
        "0",
        "-1",
        "Thu, 01 Jan 1970",
        "Sun, 30 Feb 2020 00:00:00 GMT",
        "Sun, 01 Jan 2020 24:00:00 GMT",
        "Sun, 00 Jan 2020 00:00:00 GMT",
        "Sun, 01 Foo 2020 00:00:00 GMT",
        "Sun, 01 Jan 1600 00:00:00 GMT",
        "Sün, 01 Jän 2020 00:00:00",
    ] {
        assert_eq!(seconds(text), None, "{text}");
    }
}
