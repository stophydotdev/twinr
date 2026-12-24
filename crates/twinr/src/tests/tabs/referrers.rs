use crate::tests::server::{Reply, Seen, Server};
use crate::{Load, ReferrerPolicy};

fn pages(seen: &Seen) -> Reply {
    match seen.path.split('?').next().unwrap() {
        "/quiet" => Reply::ok("quiet").with("referrer-policy", "no-referrer"),
        "/moved" => Reply::status(302)
            .with("location", "/landed")
            .with("referrer-policy", "origin"),
        _ => Reply::ok("ok"),
    }
}

fn referrers_sent(server: &Server) -> Vec<String> {
    let origin = server.url("");
    let named = |seen: &Seen| {
        let referer = seen.header("referer").replace(&origin, "");
        format!("{} {referer} {}", seen.path, seen.header("origin"))
    };
    server.seen().iter().skip(1).map(named).collect()
}

#[tokio::test]
async fn a_requests_own_policy_wins_over_its_pages_until_a_redirect_sets_another() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    tab.open(&server.url("/quiet?q=1")).await.unwrap();
    let policy = |name| ReferrerPolicy::from_name(name);
    for (url, name) in [
        ("/page", ""),
        ("/unknown", "bogus"),
        ("/whole", "Unsafe-URL"),
        ("/moved", "same-origin"),
    ] {
        let image = tab.load(Load::Image, url).referrer_policy(policy(name));
        image.send().await.unwrap();
    }
    let sent = [
        "/page - -",
        "/unknown - -",
        "/whole /quiet?q=1 -",
        "/moved /quiet?q=1 -",
        "/landed / -",
    ];
    assert_eq!(referrers_sent(&server), sent);
}

#[tokio::test]
async fn a_link_a_form_and_a_frame_carry_their_elements_policy() {
    let server = Server::start(pages).await;
    let tab = server.session().tab();
    tab.open(&server.url("/start")).await.unwrap();
    let hidden = |shown: &crate::Tab| shown.with_referrer_policy(ReferrerPolicy::NoReferrer);
    let frame = tab.frame().unwrap();
    hidden(&frame).open("/framed").await.unwrap();
    frame.fetch("GET", "/in-frame").send().await.unwrap();
    hidden(&tab).submit("/form", &[("a", "1")]).await.unwrap();
    hidden(&tab).follow("/linked").await.unwrap();
    tab.follow("/plain").await.unwrap();
    let sent = [
        "/framed - -",
        "/in-frame /framed -",
        "/form - null",
        "/linked - -",
        "/plain /linked -",
    ];
    assert_eq!(referrers_sent(&server), sent);
}
