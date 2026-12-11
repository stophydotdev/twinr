use super::{drain, html, links, paths};
use crate::Error;
use crate::crawl::Crawl;
use crate::tests::server::{Quirk, Reply, Server};

#[tokio::test]
async fn a_saved_crawl_resumes_where_it_stopped_and_fetches_robots_txt_again() {
    let server = Server::start_with(Quirk::Plain, |seen| match seen.path.as_str() {
        "/robots.txt" => Reply::ok("User-agent: *\nAllow: /\n"),
        "/" => links(&["/1", "/2", "/3", "/4", "/5"]),
        path => html(format!("<p>{path}</p>")),
    })
    .await;
    let session = server.chrome().build().unwrap();
    let mut crawl = session
        .crawl(&server.url("/"))
        .concurrency(2)
        .build()
        .unwrap();
    let mut first = Vec::new();
    for _ in 0..3 {
        first.push(crawl.next().await.unwrap());
    }
    let path = std::env::temp_dir().join(format!("twinr-crawl-{}.ckpt", server.port));
    crawl.save(&path).await.unwrap();
    let before = crawl.stats();
    drop(crawl);
    let mut temp = path.clone().into_os_string();
    temp.push(".tmp");
    assert!(!std::path::Path::new(&temp).exists());

    let mut resumed = Crawl::resume(&session, &path).await.unwrap();
    assert_eq!(resumed.stats(), before);
    let rest = drain(&mut resumed).await;
    let mut all = paths(&first);
    all.extend(paths(&rest));
    all.sort();
    assert_eq!(all, ["/", "/1", "/2", "/3", "/4", "/5"]);
    assert_eq!(resumed.stats().pages, 6);
    let robots = server
        .seen()
        .iter()
        .filter(|seen| seen.path == "/robots.txt")
        .count();
    assert_eq!(robots, 2);

    let saved = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, saved.replacen("\"version\":1", "\"version\":99", 1)).unwrap();
    let refused = Crawl::resume(&session, &path).await;
    assert!(matches!(refused, Err(Error::Checkpoint(reason)) if reason.contains("99")));
    std::fs::remove_file(&path).unwrap();
}
