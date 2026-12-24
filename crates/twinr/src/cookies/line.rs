use std::time::{Duration, SystemTime};

use super::{Priority, SameSite, date};

const MAX_ATTRIBUTE: usize = 1024;

#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "three attributes are flags")]
pub(super) struct Line<'a> {
    pub(super) name: &'a str,
    pub(super) value: &'a str,
    pub(super) domain: Option<&'a str>,
    pub(super) path: Option<&'a str>,
    pub(super) max_age: Option<Duration>,
    pub(super) expires: Option<SystemTime>,
    pub(super) secure: bool,
    pub(super) http_only: bool,
    pub(super) partitioned: bool,
    pub(super) same_site: Option<SameSite>,
    pub(super) priority: Priority,
}

impl<'a> Line<'a> {
    pub(super) fn parse(line: &'a str) -> Self {
        let mut parts = line.split(';');
        let pair = parts.next().unwrap_or_default();
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        let mut read = Self {
            name: name.trim(),
            value: value.trim(),
            ..Self::default()
        };
        for part in parts {
            let (key, given) = part.split_once('=').unwrap_or((part, ""));
            read.take(&key.trim().to_ascii_lowercase(), given.trim());
        }
        read
    }

    fn take(&mut self, key: &str, value: &'a str) {
        match key {
            _ if value.len() > MAX_ATTRIBUTE => {}
            "domain" => self.domain = Some(value.strip_prefix('.').unwrap_or(value)),
            "path" => self.path = Some(value),
            "max-age" => self.max_age = lifetime(value).or(self.max_age),
            "expires" => self.expires = date::parse(value).or(self.expires),
            "secure" => self.secure = true,
            "httponly" => self.http_only = true,
            "partitioned" => self.partitioned = true,
            "samesite" => {
                self.same_site = match value.to_ascii_lowercase().as_str() {
                    "strict" => Some(SameSite::Strict),
                    "lax" => Some(SameSite::Lax),
                    "none" => Some(SameSite::None),
                    _ => None,
                }
            }
            "priority" => {
                self.priority = match value.to_ascii_lowercase().as_str() {
                    "low" => Priority::Low,
                    "high" => Priority::High,
                    _ => Priority::Medium,
                }
            }
            _ => {}
        }
    }
}

fn lifetime(value: &str) -> Option<Duration> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if digits.len() < value.len() {
        return Some(Duration::ZERO);
    }
    Some(digits.parse().map_or(Duration::MAX, Duration::from_secs))
}
