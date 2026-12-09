//! Behaviour tests: one realistic response in, one verdict out.

mod datadome;
mod hollow;
mod lookalikes;
mod misses;
mod throttle;
mod truncation;
mod turnstile;
mod vendors;
mod windows;

use std::time::SystemTime;

use crate::{Response, Verdict, classify};

pub(super) const CLOUDFLARE_CHALLENGE: &str = r#"<!DOCTYPE html><html lang="en-US"><head><title>Just a moment...</title><meta http-equiv="refresh" content="390"></head><body><noscript>Enable JavaScript and cookies to continue</noscript><script>(function(){window._cf_chl_opt={cvId:'3',cZone:'example.com',cType:'managed',cRay:'8a1b2c3d4e5f6a7b'};var a=document.createElement('script');a.src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=8a1b2c3d4e5f6a7b';document.head.appendChild(a);})();</script></body></html>"#;

/// The name of the Akamai sensor cookie.
pub(super) const AKAMAI_SENSOR_COOKIE: &str = "_abck";

pub(super) struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    cookies: Vec<&'static str>,
    body: Vec<u8>,
}

impl Reply {
    pub(super) fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            cookies: Vec::new(),
            body: Vec::new(),
        }
    }

    pub(super) fn html(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::status(status)
            .header("content-type", "text/html; charset=utf-8")
            .body(body)
    }

    pub(super) fn header(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.push((name, value));
        self
    }

    pub(super) fn cookie(mut self, name: &'static str) -> Self {
        self.cookies.push(name);
        self
    }

    pub(super) fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub(super) fn verdict_at(&self, now: SystemTime) -> Verdict {
        classify(
            &Response {
                status: self.status,
                headers: &self.headers,
                cookies: &self.cookies,
                body: &self.body,
            },
            now,
        )
    }

    pub(super) fn verdict(&self) -> Verdict {
        self.verdict_at(SystemTime::UNIX_EPOCH)
    }
}

pub(super) fn padding(bytes: usize) -> String {
    "<p>lorem ipsum dolor sit amet</p>\n".repeat(bytes / 34 + 1)
}
