//! Reading Chromium's `root_store.textproto` and `root_store.certs`: which roots Chrome trusts
//! for TLS at a version, and each one's certificate in DER.

use std::collections::BTreeMap;

/// A `trust_anchors` entry Chrome trusts for TLS at the version asked about.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Trusted {
    pub(super) sha256: String,
    /// `sct_not_after_sec` of the constraint that admits the version: Chrome trusts the root
    /// only for certificates logged before it. twinr reads no SCTs, so it cannot hold a
    /// certificate to it.
    pub(super) logged_before: Option<u64>,
}

/// One `constraints` block: the root counts when every field present holds.
#[derive(Default)]
struct Constraint {
    sct_not_after_sec: Option<u64>,
    min_version: Option<Vec<u32>>,
    max_version_exclusive: Option<Vec<u32>>,
}

impl Constraint {
    fn admits(&self, version: &[u32]) -> bool {
        self.min_version.as_deref().is_none_or(|min| version >= min)
            && (self.max_version_exclusive.as_deref()).is_none_or(|max| version < max)
    }
}

/// A `trust_anchors` block as it is read.
struct Entry {
    sha256: Option<String>,
    constraints: Vec<Constraint>,
    in_constraint: bool,
    tls: bool,
}

impl Entry {
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        let constraint = || format!("{key} outside a constraints block");
        let parsed = || version(value).ok_or_else(|| format!("bad {key}: {value}"));
        match key {
            "sha256_hex" => self.sha256 = Some(value.to_owned()),
            "tls_trust_anchor" => self.tls = value == "true",
            "sct_not_after_sec" => {
                let seconds = value.parse().map_err(|_| format!("bad {key}: {value}"))?;
                self.open().ok_or_else(constraint)?.sct_not_after_sec = Some(seconds);
            }
            "min_version" => self.open().ok_or_else(constraint)?.min_version = Some(parsed()?),
            "max_version_exclusive" => {
                let max = parsed()?;
                self.open().ok_or_else(constraint)?.max_version_exclusive = Some(max);
            }
            "crs_root_id"
            | "ev_policy_oids"
            | "eutl"
            | "trust_anchor_id"
            | "enforce_anchor_expiry"
            | "enforce_anchor_constraints"
                if !self.in_constraint => {}
            _ => {
                return Err(format!(
                    "{key} in trust_anchors: teach xtask roots to honour it"
                ));
            }
        }
        Ok(())
    }

    fn open(&mut self) -> Option<&mut Constraint> {
        self.constraints.last_mut().filter(|_| self.in_constraint)
    }

    fn finish(self, version: &[u32]) -> Result<Option<Trusted>, String> {
        let sha256 = self.sha256.ok_or("trust_anchors without sha256_hex")?;
        let mut admitting = self.constraints.iter().filter(|set| set.admits(version));
        let trusted = match admitting.next() {
            _ if !self.tls => None,
            None if self.constraints.is_empty() => Some(None),
            None => None,
            Some(set) => Some(set.sct_not_after_sec),
        };
        Ok(trusted.map(|logged_before| Trusted {
            sha256,
            logged_before,
        }))
    }
}

/// The dotted version `161.0.8219.0`, or `chrome/VERSION`'s `MAJOR=161` lines, as numbers.
pub(super) fn version(text: &str) -> Option<Vec<u32>> {
    let parts: Vec<&str> = if text.contains('=') {
        let values = text.lines().filter_map(|line| line.split_once('='));
        values.map(|(_, value)| value.trim()).collect()
    } else {
        text.trim().split('.').collect()
    };
    parts.iter().map(|part| part.parse().ok()).collect()
}

/// Every `trust_anchors` entry of `textproto` Chrome at `version` trusts for TLS, in file
/// order. A field xtask cannot honour fails, so a new kind of constraint is never dropped.
pub(super) fn trusted(textproto: &str, version: &[u32]) -> Result<Vec<Trusted>, String> {
    let mut trusted = Vec::new();
    let mut entry: Option<Entry> = None;
    for line in textproto.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(current) = entry.as_mut() else {
            if line == "trust_anchors {" {
                let tls = true;
                let (sha256, constraints, in_constraint) = (None, Vec::new(), false);
                entry = Some(Entry {
                    sha256,
                    constraints,
                    in_constraint,
                    tls,
                });
            }
            continue;
        };
        if line == "}" && current.in_constraint {
            current.in_constraint = false;
        } else if line == "}" {
            let finished = entry.take().map(|entry| entry.finish(version));
            trusted.extend(finished.transpose()?.flatten());
        } else if line.starts_with("constraints") && line.ends_with('{') {
            current.constraints.push(Constraint::default());
            current.in_constraint = true;
        } else {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| format!("bad line: {line}"))?;
            current.set(key.trim(), value.trim().trim_matches('"'))?;
        }
    }
    Ok(trusted)
}

/// Each certificate of `root_store.certs` in DER, keyed by the `# <sha256>` line before it.
pub(super) fn certificates(pem: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut found = BTreeMap::new();
    let mut sha256 = None;
    let mut body: Option<String> = None;
    for line in pem.lines().map(str::trim) {
        let hash = line
            .strip_prefix("# ")
            .filter(|hash| hash.len() == 64 && hash.bytes().all(|digit| digit.is_ascii_hexdigit()));
        match (line, body.as_mut()) {
            ("-----BEGIN CERTIFICATE-----", None) => body = Some(String::new()),
            ("-----END CERTIFICATE-----", Some(text)) => {
                let der = base64(text).ok_or("a certificate is not base64")?;
                let name: String = sha256.take().ok_or("a certificate without # <sha256>")?;
                found.insert(name, der);
                body = None;
            }
            (_, Some(text)) => text.push_str(line),
            (_, None) => {
                if let Some(hash) = hash {
                    sha256 = Some(hash.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(found)
}

/// Standard base64, padded, with any whitespace skipped.
pub(super) fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let mut bits = 0_u32;
    let mut held = 0_u32;
    for symbol in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        let value = match symbol {
            b'A'..=b'Z' => symbol - b'A',
            b'a'..=b'z' => symbol - b'a' + 26,
            b'0'..=b'9' => symbol - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = (bits << 6 | u32::from(value)) & 0x3fff;
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from(bits >> held & 0xff).ok()?);
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests;
