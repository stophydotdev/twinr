mod pages;
mod resume;

use super::{Crawl, Page};
use crate::Error;
use crate::tests::server::Reply;

fn html(body: impl Into<String>) -> Reply {
    Reply::ok(body.into()).with("content-type", "text/html; charset=utf-8")
}

fn links(paths: &[&str]) -> Reply {
    let anchors: Vec<String> = paths
        .iter()
        .map(|path| format!(r#"<a href="{path}">{path}</a>"#))
        .collect();
    html(anchors.concat())
}

async fn drain(crawl: &mut Crawl) -> Vec<Result<Page, Error>> {
    let mut all = Vec::new();
    while let Some(page) = crawl.next().await {
        all.push(page);
    }
    all
}

fn paths(pages: &[Result<Page, Error>]) -> Vec<String> {
    let ok = pages.iter().filter_map(|page| page.as_ref().ok());
    let mut paths: Vec<String> = ok.map(|page| page.response.url.path().to_owned()).collect();
    paths.sort();
    paths
}
