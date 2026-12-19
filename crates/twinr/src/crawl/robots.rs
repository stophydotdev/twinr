use std::time::Duration;

use url::Url;

use super::address::escapes;

/// The most of a robots.txt file read, 500 KiB as RFC 9309 lets a crawler stop; rules past it
/// are ignored.
const MAX_ROBOTS_BYTES: usize = 500 * 1024;

/// Whether a crawl obeys robots.txt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Robots {
    /// Fetches each origin's robots.txt before its pages, skips the paths it disallows and waits
    /// its `Crawl-delay` between requests. The default.
    #[default]
    Respect,
    /// Fetches no robots.txt and follows every path in scope.
    Ignore,
}

/// The rules one origin's robots.txt gives one crawler, read as RFC 9309 says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rules {
    patterns: Vec<Rule>,
    /// The `Crawl-delay` of the groups that apply, the first one given.
    pub(crate) crawl_delay: Option<Duration>,
    /// Every `Sitemap:` line, whichever group it sits in.
    pub(crate) sitemaps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    allow: bool,
    pattern: Vec<u8>,
}

#[derive(Default)]
struct File {
    groups: Vec<Group>,
    sitemaps: Vec<String>,
}

#[derive(Default)]
struct Group {
    agents: Vec<String>,
    rules: Vec<Rule>,
    crawl_delay: Option<Duration>,
    ruled: bool,
}

impl Rules {
    /// The rules for an answer with `status` and `body`: a 2xx is parsed, any other 4xx than 429
    /// allows everything, and a 429, a 5xx or anything else disallows everything, as RFC 9309
    /// treats an unreachable robots.txt.
    pub(crate) fn answered(status: u16, body: &[u8], token: Option<&str>) -> Self {
        match status {
            200..=299 => Self::parse(body, token),
            400..=499 if status != 429 => Self::allow_all(),
            _ => Self::disallow_all(),
        }
    }

    /// Rules that allow every path.
    pub(crate) const fn allow_all() -> Self {
        Self {
            patterns: Vec::new(),
            crawl_delay: None,
            sitemaps: Vec::new(),
        }
    }

    /// Rules that disallow every path but `/robots.txt`, for a robots.txt that could not be
    /// fetched.
    pub(crate) fn disallow_all() -> Self {
        let rule = Rule {
            allow: false,
            pattern: b"/".to_vec(),
        };
        Self {
            patterns: vec![rule],
            ..Self::allow_all()
        }
    }

    /// The groups whose `user-agent` is `token`, compared without case, merged; or the `*` groups
    /// when none is. A group's `user-agent` lines run until its first rule, an empty one included, and
    /// only `allow` and `disallow` are rules: a `crawl-delay` or `sitemap` line between two `user-agent` lines
    /// leaves them one group.
    pub(crate) fn parse(body: &[u8], token: Option<&str>) -> Self {
        let body = body.get(..MAX_ROBOTS_BYTES).unwrap_or(body);
        let mut file = File::default();
        let text = String::from_utf8_lossy(body);
        let records = text
            .split(['\n', '\r'])
            .filter_map(|line| line.split('#').next()?.split_once(':'));
        for (key, value) in records {
            file.record(&key.trim().to_ascii_lowercase(), value.trim());
        }
        let token = token.map_or_else(String::new, str::to_ascii_lowercase);
        let named = |group: &&Group| group.agents.contains(&token);
        let any = |group: &&Group| group.agents.iter().any(|agent| agent == "*");
        let groups = file.groups.iter();
        let chosen: Vec<&Group> = if groups.clone().any(|group| named(&group)) {
            groups.filter(named).collect()
        } else {
            groups.filter(any).collect()
        };
        Self {
            patterns: chosen
                .iter()
                .flat_map(|group| group.rules.clone())
                .collect(),
            crawl_delay: chosen.iter().find_map(|group| group.crawl_delay),
            sitemaps: file.sitemaps,
        }
    }

    /// Whether `url`'s path and query may be crawled: the longest matching pattern decides, an
    /// `allow` wins a tie, and no match allows. `/robots.txt` is always allowed.
    pub(crate) fn allows(&self, url: &Url) -> bool {
        if url.path() == "/robots.txt" {
            return true;
        }
        let mut path = escapes(url.path());
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(&escapes(query));
        }
        let matching = self
            .patterns
            .iter()
            .filter(|rule| matches(&rule.pattern, path.as_bytes()));
        let best = matching.max_by_key(|rule| (rule.pattern.len(), rule.allow));
        best.is_none_or(|rule| rule.allow)
    }
}

impl File {
    fn record(&mut self, key: &str, value: &str) {
        match key {
            "user-agent" => self.agent(product_token(value).to_ascii_lowercase()),
            "allow" | "disallow" => self.rule(key == "allow", value),
            "crawl-delay" => self.delay(value),
            "sitemap" if !value.is_empty() => self.sitemaps.push(value.to_owned()),
            _ => {}
        }
    }

    fn rule(&mut self, allow: bool, value: &str) {
        let pattern = escapes(&encode_non_ascii(value)).into_bytes();
        if let Some(group) = self.groups.last_mut() {
            group.ruled = true;
            let rule = (!pattern.is_empty()).then_some(Rule { allow, pattern });
            group.rules.extend(rule);
        }
    }

    fn delay(&mut self, value: &str) {
        let seconds = value.parse::<f64>().ok();
        let delay = seconds.and_then(|seconds| Duration::try_from_secs_f64(seconds).ok());
        if let Some(group) = self.groups.last_mut() {
            group.crawl_delay = group.crawl_delay.or(delay);
        }
    }

    fn agent(&mut self, agent: String) {
        if agent.is_empty() {
            return;
        }
        match self.groups.last_mut().filter(|group| !group.ruled) {
            Some(group) => group.agents.push(agent),
            None => self.groups.push(Group {
                agents: vec![agent],
                ..Group::default()
            }),
        }
    }
}

/// The leading run of letters, `-` and `_` of a `user-agent` value, or `*`.
fn product_token(value: &str) -> &str {
    let end = value
        .find(|char: char| !(char.is_ascii_alphabetic() || matches!(char, '-' | '_' | '*')))
        .unwrap_or(value.len());
    value.get(..end).unwrap_or(value)
}

fn encode_non_ascii(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii() {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// Whether `path` starts with `pattern`, where `*` matches any run of bytes and a final `$`
/// anchors the pattern to the end of the path. Each piece between stars is taken at its first
/// place after the last, which is enough for a pattern with no other wildcard.
fn matches(pattern: &[u8], path: &[u8]) -> bool {
    let (pattern, anchored) = pattern
        .strip_suffix(b"$")
        .map_or((pattern, false), |pattern| (pattern, true));
    let mut pieces = pattern.split(|&byte| byte == b'*');
    let first = pieces.next().unwrap_or_default();
    let Some(mut rest) = path.strip_prefix(first) else {
        return false;
    };
    let pieces: Vec<&[u8]> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else {
        return !anchored || rest.is_empty();
    };
    for piece in middle {
        let Some(at) = find(rest, piece) else {
            return false;
        };
        rest = rest.get(at + piece.len()..).unwrap_or_default();
    }
    if anchored {
        rest.ends_with(last)
    } else {
        find(rest, last).is_some()
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests;
