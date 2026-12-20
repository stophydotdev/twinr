use super::chromium_session;
use super::server::{Reply, Seen, Server};
use crate::{Error, RedirectPolicy, Session};

async fn origins() -> (Server, Server) {
    let other = Server::start(|_| Reply::ok("landed")).await;
    let away = other.url("/landed");
    let home = Server::start(move |seen: &Seen| {
        let redirect = |location: &str| Reply::status(302).with("location", location);
        match seen.path.as_str() {
            "/set" => Reply::ok("set").with("set-cookie", "jar=1; Path=/; Secure"),
            "/away" => redirect(&away),
            "/stay" => redirect("/landed"),
            "/broken" => redirect("http://["),
            _ => Reply::ok("landed"),
        }
    })
    .await;
    (home, other)
}

fn session(server: &Server, policy: RedirectPolicy) -> Session {
    let builder = chromium_session(server.roots.clone()).redirect_policy(policy);
    builder.sensitive_header("X-Api-Key").build().unwrap()
}

fn credentials(seen: &Seen) -> String {
    let named = [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-trace",
    ]
    .map(|name| seen.header(name));
    format!(
        "{} {} cookie={}",
        seen.path,
        named.join(" "),
        seen.cookies()
    )
}

#[tokio::test]
async fn a_redirect_to_another_origin_keeps_jar_cookies_but_not_caller_credentials() {
    let (home, other) = origins().await;
    let session = session(&home, RedirectPolicy::Follow);
    session.get(&home.url("/set")).send().await.unwrap();
    for path in ["/away", "/stay"] {
        let request = session
            .get(&home.url(path))
            .header("authorization", "Bearer t")
            .header("proxy-authorization", "Basic p");
        let request = request.header("x-api-key", "k").header("x-trace", "1");
        assert_eq!(request.send().await.unwrap().status, 200);
    }
    let landed: Vec<String> = other.seen().iter().map(credentials).collect();
    assert_eq!(landed, ["/landed - - - 1 cookie=jar=1"]);
    let stayed: Vec<String> = home.seen().iter().skip(2).map(credentials).collect();
    assert_eq!(
        stayed,
        [
            "/stay Bearer t - k 1 cookie=jar=1",
            "/landed Bearer t - k 1 cookie=jar=1"
        ]
    );
}

async fn status(home: &Server, policy: RedirectPolicy, path: &str) -> Result<u16, Error> {
    let page = session(home, policy).get(&home.url(path)).send().await;
    page.map(|page| page.status)
}

#[tokio::test]
async fn each_policy_follows_what_it_names_and_answers_with_the_rest() {
    let (home, other) = origins().await;
    let (same, manual) = (RedirectPolicy::SameOrigin, RedirectPolicy::Manual);
    assert_eq!(status(&home, same, "/stay").await.unwrap(), 200);
    assert_eq!(status(&home, same, "/away").await.unwrap(), 302);
    assert_eq!(status(&home, manual, "/stay").await.unwrap(), 302);
    assert_eq!(status(&home, manual, "/broken").await.unwrap(), 302);
    let broken = status(&home, RedirectPolicy::Follow, "/broken").await;
    assert!(matches!(broken, Err(Error::InvalidUrl(_))), "{broken:?}");
    assert!(other.seen().is_empty());
    let request = session(&home, same)
        .get(&home.url("/away"))
        .redirect_policy(RedirectPolicy::Follow);
    assert_eq!(request.send().await.unwrap().status, 200);
    assert_eq!(other.seen().len(), 1);
}
