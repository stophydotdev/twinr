use std::time::Duration;

use super::super::gzip;
use super::super::server::{Reply, Server};
use super::bounded;
use crate::{Field, Verdict, verdict};

mod cases;

use cases::{Case, PAGES, WALLS};

fn judged((_, status, headers, html): &Case) -> Verdict {
    let mut fields: Vec<Field> = headers
        .iter()
        .map(|(name, value)| Field::new(*name, *value))
        .collect();
    if !headers.iter().any(|(name, _)| *name == "content-type") {
        fields.push(Field::new("content-type", "text/html; charset=utf-8"));
    }
    verdict(*status, &fields, html.as_bytes())
}

#[test]
fn every_wall_a_fleet_meets_is_told_from_the_page() {
    let missed: Vec<(&str, Verdict)> = WALLS
        .iter()
        .map(|case| (case.0, judged(case)))
        .filter(|(_, judged)| *judged == Verdict::Ok)
        .collect();
    assert!(missed.is_empty(), "taken for pages: {missed:?}");
    let wrong: Vec<(&str, Verdict)> = PAGES
        .iter()
        .map(|case| (case.0, judged(case)))
        .filter(|(_, judged)| *judged != Verdict::Ok)
        .collect();
    assert!(wrong.is_empty(), "taken for walls: {wrong:?}");
}

#[test]
fn throttles_carry_their_wait_and_a_bare_503_is_an_outage() {
    let wait =
        |status, after: &'static str| verdict(status, &[Field::new("retry-after", after)], b"");
    let asked = Some(Duration::from_secs(17));
    assert_eq!(wait(429, " 17 "), Verdict::Throttled { retry_after: asked });
    assert_eq!(wait(503, "17"), Verdict::Throttled { retry_after: asked });
    assert_eq!(wait(429, "later"), Verdict::Throttled { retry_after: None });
    assert_eq!(verdict(503, &[], b""), Verdict::Ok);
}

#[tokio::test]
async fn walls_shells_and_refusals_arrive_as_responses_with_their_verdict_and_body() {
    let challenge = "<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={}</script></body></html>";
    let server = Server::start(move |seen| {
        let html = |reply: Reply| reply.with("content-type", "text/html");
        match seen.path.as_str() {
            "/wall" => html(Reply::ok(gzip(challenge.as_bytes())).with("content-encoding", "gzip")),
            "/shell" => html(Reply::ok(
                r#"<html><body><div id="root"></div><script src="/app.js"></script></body></html>"#,
            )),
            "/forbidden" => html(Reply {
                status: 403,
                ..Reply::ok("<p>no</p>")
            }),
            _ => html(Reply::ok(
                "<html><body><p>The page itself, with words.</p></body></html>",
            )),
        }
    })
    .await;
    let session = server.session();
    let get = |path: &str| bounded(session.get(&server.url(path)).send());
    let wall = get("/wall").await.unwrap();
    assert!(
        matches!(wall.verdict, Verdict::Walled { .. }),
        "{:?}",
        wall.verdict
    );
    assert_eq!(wall.text(), challenge);
    assert_eq!(get("/shell").await.unwrap().verdict, Verdict::Hollow);
    let refused = get("/forbidden").await.unwrap();
    assert_eq!(
        (refused.status, refused.verdict, refused.text().as_ref()),
        (403, Verdict::Refused, "<p>no</p>")
    );
    assert_eq!(get("/").await.unwrap().verdict, Verdict::Ok);
    assert_eq!(
        server.seen().len(),
        4,
        "walls and refusals are not tried again"
    );
}

/// Real pages a scraper saved, from a directory named by `TWINR_SCENARIO_PAGES`: none may be
/// taken for a wall. Without the variable there is nothing to judge.
#[test]
fn saved_real_pages_are_not_walls() {
    let Some(directory) = std::env::var_os("TWINR_SCENARIO_PAGES") else {
        return;
    };
    let mut judged = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "html") {
            continue;
        }
        let html = std::fs::read(&path).unwrap();
        let fields = [Field::new("content-type", "text/html; charset=utf-8")];
        assert_eq!(
            verdict(200, &fields, &html),
            Verdict::Ok,
            "{}",
            path.display()
        );
        judged += 1;
    }
    assert!(judged > 0);
}
