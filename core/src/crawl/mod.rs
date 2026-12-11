//! A crawler over a [`Session`](crate::Session), behind the `crawl` feature.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the frontier that reads these lands next")
)]

mod address;
mod html;
mod robots;
mod sitemap;

pub use address::Scope;
pub use robots::Robots;
