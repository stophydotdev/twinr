use std::time::{Duration, SystemTime};

use twinr_h2::Field;
use url::Url;

use super::super::{Cookie, CookiePartitionKey, Jar, Priority};

fn cookie(name: &str, domain: &str) -> Cookie {
    Cookie {
        name: name.to_owned(),
        value: "1".to_owned(),
        domain: domain.to_owned(),
        path: "/".to_owned(),
        expires: -1.0,
        http_only: false,
        secure: false,
        same_site: None,
        priority: Priority::Medium,
        partition_key: None,
    }
}

fn names(jar: &Jar) -> Vec<String> {
    jar.export().into_iter().map(|cookie| cookie.name).collect()
}

fn page() -> Url {
    Url::parse("https://example.com/").unwrap()
}

#[test]
fn the_181st_cookie_on_a_domain_purges_the_least_recent_down_to_150() {
    let jar = Jar::default();
    let cookies = (0..181).map(|index| cookie(&format!("c{index}"), "example.com"));
    jar.import(cookies).unwrap();
    let names = names(&jar);
    assert_eq!(
        (names.len(), names.first().map(String::as_str)),
        (150, Some("c31"))
    );
}

#[test]
fn a_domain_purge_takes_low_then_non_secure_then_secure_and_protects_quotas() {
    let jar = Jar::default();
    let mut cookies = Vec::new();
    for index in 0..181 {
        let mut next = cookie(&format!("c{index}"), "example.com");
        next.priority = match index {
            0..=39 => Priority::Low,
            40..=79 => Priority::High,
            _ => Priority::Medium,
        };
        next.secure = index % 2 == 0;
        cookies.push(next);
    }
    jar.import(cookies).unwrap();
    let kept = names(&jar);
    let low = kept
        .iter()
        .filter(|name| name.trim_start_matches('c').parse::<usize>().unwrap() < 40)
        .count();
    assert_eq!(kept.len(), 150);
    assert!(low >= 30, "Low keeps its quota of 30: {low}");
    assert!(
        kept.iter().any(|name| name == "c0"),
        "secure Low survives while non-secure Low goes"
    );
    assert!(
        !kept.iter().any(|name| name == "c1"),
        "the oldest non-secure Low goes first"
    );
    assert!(
        kept.iter().any(|name| name == "c41"),
        "non-secure High is not touched yet"
    );
}

#[test]
fn the_3301st_cookie_in_the_jar_purges_non_secure_before_secure_down_to_3000() {
    let jar = Jar::default();
    let cookies = (0..3301).map(|index| {
        let mut next = cookie(
            &format!("c{index}"),
            &format!("site{}.example", index / 100),
        );
        next.secure = index < 1000;
        next
    });
    jar.import(cookies).unwrap();
    let kept = jar.export();
    assert_eq!(kept.len(), 3000);
    assert_eq!(kept.iter().filter(|cookie| cookie.secure).count(), 1000);
    assert!(!kept.iter().any(|cookie| cookie.name == "c1000"));
}

#[test]
fn a_cookie_sent_recently_outlives_older_ones() {
    let jar = Jar::default();
    let now = SystemTime::now();
    let lines =
        (0..180).map(|index| Field::new("set-cookie", format!("c{index}=1; Path=/p{index}")));
    lines.for_each(|line| jar.remember((&page(), &[line]), (None, false), now));
    let sent = Url::parse("https://example.com/p0").unwrap();
    let context = super::super::Context::SameSite;
    jar.header(&sent, (context, None), now + Duration::from_secs(1));
    let line = Field::new("set-cookie", "new=1".to_owned());
    jar.remember(
        (&page(), &[line]),
        (None, false),
        now + Duration::from_secs(2),
    );
    let kept = names(&jar);
    assert!(kept.iter().any(|name| name == "c0"));
    assert!(!kept.iter().any(|name| name == "c1"));
}

#[test]
fn priority_attribute_is_parsed_and_oversized_cookies_are_refused() {
    let jar = Jar::default();
    let long = "x".repeat(1025);
    let lines = [
        "low=1; Priority=Low".to_owned(),
        "high=1; priority=HIGH".to_owned(),
        format!("plain=1; Priority={long}; Path=/{long}"),
        format!("kept=1; Priority=High; Priority={long}"),
        format!("big={}", "x".repeat(4096)),
        format!("{}=1; Path=/", "n".repeat(4096)),
    ];
    for line in lines {
        jar.remember(
            (&page(), &[Field::new("set-cookie", line)]),
            (None, false),
            SystemTime::now(),
        );
    }
    let priorities: Vec<_> = jar
        .export()
        .into_iter()
        .map(|c| (c.name, c.priority, c.path))
        .collect();
    let expected = [
        ("low".to_owned(), Priority::Low, "/".to_owned()),
        ("high".to_owned(), Priority::High, "/".to_owned()),
        ("plain".to_owned(), Priority::Medium, "/".to_owned()),
        ("kept".to_owned(), Priority::High, "/".to_owned()),
    ];
    assert_eq!(priorities, expected);
}

#[test]
fn imports_refuse_oversized_cookies() {
    let jar = Jar::default();
    let mut big = cookie("big", "example.com");
    big.value = "x".repeat(4094);
    assert!(jar.import([big]).is_err());
    let mut path = cookie("path", "example.com");
    path.path = format!("/{}", "p".repeat(1024));
    assert!(jar.import([path]).is_err());
    let mut edge = cookie("edge", "example.com");
    edge.value = "x".repeat(4092);
    jar.import([edge]).unwrap();
    assert_eq!(names(&jar), ["edge"]);
}

#[test]
fn a_partition_holds_180_cookies_or_10_kib_of_each_site_and_leaves_the_rest_alone() {
    let key = |site: &str| {
        Some(CookiePartitionKey {
            top_level_site: site.to_owned(),
            has_cross_site_ancestor: true,
        })
    };
    let partitioned = |name: String, site: &str| Cookie {
        secure: true,
        partition_key: key(site),
        ..cookie(&name, "example.com")
    };
    let jar = Jar::default();
    let counted = (0..182).map(|index| partitioned(format!("c{index}"), "https://a.test"));
    jar.import(counted).unwrap();
    let kept = names(&jar);
    assert_eq!((kept.len(), kept[0].as_str()), (180, "c2"));
    jar.import([partitioned("elsewhere".to_owned(), "https://b.test")])
        .unwrap();
    jar.import([cookie("plain", "example.com")]).unwrap();
    assert_eq!(names(&jar).len(), 182);
    let large = (0..4).map(|index| Cookie {
        value: "x".repeat(3000),
        ..partitioned(format!("l{index}"), "https://b.test")
    });
    jar.import(large).unwrap();
    let elsewhere = jar.export().into_iter();
    let elsewhere = elsewhere.filter(|cookie| cookie.partition_key == key("https://b.test"));
    let elsewhere: Vec<String> = elsewhere.map(|cookie| cookie.name).collect();
    assert_eq!(elsewhere, ["l1", "l2", "l3"]);
}

#[test]
fn a_crowd_of_partitions_leaves_cookies_in_none_alone() {
    let jar = Jar::default();
    jar.import([cookie("plain", "example.com")]).unwrap();
    let crowd = (0..3301).map(|index| Cookie {
        secure: true,
        partition_key: Some(CookiePartitionKey {
            top_level_site: format!("https://site{index}.com"),
            has_cross_site_ancestor: true,
        }),
        ..cookie("id", "example.org")
    });
    jar.import(crowd).unwrap();
    let kept = names(&jar);
    assert_eq!((kept.len(), kept[0].as_str()), (3001, "plain"));
}
