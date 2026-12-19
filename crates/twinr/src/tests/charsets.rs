use super::server::{Reply, Seen, Server};

fn page(_: &Seen) -> Reply {
    Reply::ok(&b"<p>\x93\xfa\x96\x7b\x8c\xea</p>"[..])
        .with("content-type", "text/html; charset=shift_jis")
}

#[tokio::test]
async fn a_response_decodes_its_text_by_its_charset() {
    let server = Server::start(page).await;
    let response = server.session().get(&server.url("/")).send().await.unwrap();
    assert_eq!(response.text(), "<p>日本語</p>");
}
