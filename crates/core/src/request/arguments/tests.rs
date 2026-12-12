use std::collections::BTreeMap;
use std::time::Duration;

use crate::Error;
use crate::tests::server::{Reply, Server, Then};

async fn echo() -> Server {
    Server::start(|seen| match seen.path.as_str() {
        "/hop" => Reply::status(302).with("location", "/two"),
        "/two" => Reply::status(302).with("location", "/end"),
        "/slow" => Reply::ok("").then(Then::Stall),
        _ => Reply::ok(format!(
            "{} {} type={} auth={} body={}",
            seen.method,
            seen.path,
            seen.header("content-type"),
            seen.header("authorization"),
            String::from_utf8_lossy(&seen.body),
        )),
    })
    .await
}

#[tokio::test]
async fn query_form_json_and_auth_go_out_as_a_browser_sends_them() {
    let server = echo().await;
    let session = server.session();
    let sent = |request: crate::RequestBuilder| async move {
        request.send().await.unwrap().text().into_owned()
    };

    let query = session
        .get(&server.url("/q?a=1"))
        .query([("b", "x y"), ("c", "é&")]);
    assert_eq!(
        sent(query).await,
        "GET /q?a=1&b=x+y&c=%C3%A9%26 type=- auth=- body="
    );

    let form = session
        .post(&server.url("/f"))
        .form([("name", "a b"), ("n", "1")]);
    let form_sent = "POST /f type=application/x-www-form-urlencoded auth=- body=name=a+b&n=1";
    assert_eq!(sent(form).await, form_sent);

    let value = BTreeMap::from([("k", vec![1, 2])]);
    let json = session
        .put(&server.url("/j"))
        .json(&value)
        .basic_auth("ann", Some("pw"));
    let json_sent = r#"PUT /j type=application/json auth=Basic YW5uOnB3 body={"k":[1,2]}"#;
    assert_eq!(sent(json).await, json_sent);

    let typed = session
        .patch(&server.url("/t"))
        .header("content-type", "text/plain");
    let typed = typed.json(&1).bearer_auth("tok");
    assert_eq!(
        sent(typed).await,
        "PATCH /t type=text/plain auth=Bearer tok body=1"
    );

    let raw = session.delete(&server.url("/r")).json(&1).body("raw");
    assert_eq!(sent(raw).await, "DELETE /r type=- auth=- body=raw");
}

#[tokio::test]
async fn a_value_that_does_not_serialize_fails_before_dialing() {
    let server = echo().await;
    let keys = BTreeMap::from([((1, 2), 3)]);
    let failed = server
        .session()
        .post(&server.url("/"))
        .json(&keys)
        .send()
        .await;
    assert!(matches!(failed, Err(Error::InvalidBody(_))), "{failed:?}");
    assert!(server.seen().is_empty());
}

#[tokio::test]
async fn redirects_and_timeout_can_be_set_per_request() {
    let server = echo().await;
    let session = server.session();

    let stopped = session.get(&server.url("/hop")).follow_redirects(false);
    let stopped = stopped.send().await.unwrap();
    assert_eq!(
        (stopped.status, stopped.header("location")),
        (302, Some("/two"))
    );

    let limited = session
        .get(&server.url("/hop"))
        .max_redirects(1)
        .send()
        .await;
    assert!(
        matches!(limited, Err(Error::TooManyRedirects(1))),
        "{limited:?}"
    );

    let ended = session.head(&server.url("/hop")).send().await.unwrap();
    assert_eq!(ended.url.path(), "/end");

    let slow = session
        .get(&server.url("/slow"))
        .timeout(Duration::from_millis(200));
    assert!(matches!(slow.send().await, Err(Error::Timeout)));
}
