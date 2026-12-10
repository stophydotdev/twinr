use crate::error::Error;
use crate::persona::Persona;

include!(concat!(env!("OUT_DIR"), "/catalog.rs"));

impl std::fmt::Display for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

impl std::fmt::Display for Os {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

impl Browser {
    /// The major versions bundled for this browser, oldest first.
    pub fn versions(self) -> impl Iterator<Item = u16> {
        PROFILES
            .iter()
            .filter(move |(browser, ..)| *browser == self)
            .map(|(_, major, _)| *major)
    }
}

pub(crate) fn persona(browser: Browser, os: Os, version: Option<u16>) -> Result<Persona, Error> {
    let mut bundled = PROFILES.iter().filter(|(of, ..)| *of == browser);
    let profile = match version {
        Some(major) => bundled.find(|(_, bundled, _)| *bundled == major),
        None => bundled.max_by_key(|(_, major, _)| *major),
    };
    let Some((_, _, profile)) = profile else {
        let mut versions = browser.versions();
        let oldest = versions.next().unwrap_or_default();
        return Err(Error::NoProfile {
            browser,
            version: version.unwrap_or_default(),
            oldest,
            newest: versions.last().unwrap_or(oldest),
        });
    };
    let (_, os_values) = OS_VALUES
        .iter()
        .find(|(of, _)| *of == browser)
        .ok_or_else(|| Error::InvalidPersona(format!("no OS values for {browser}")))?;
    Persona::from_profile(profile, os_values, os.key())
}

#[cfg(test)]
mod tests {
    use super::{Browser, Os, persona};
    use crate::Error;

    #[test]
    fn every_bundled_version_loads_on_every_os() {
        let bundled = Browser::ALL
            .iter()
            .flat_map(|&browser| browser.versions().map(move |major| (browser, major)))
            .flat_map(|(browser, major)| Os::ALL.iter().map(move |&os| (browser, major, os)));
        for (browser, major, os) in bundled {
            let loaded = persona(browser, os, Some(major)).unwrap();
            assert_eq!(loaded.name, format!("{browser}-{major}-{os}"));
        }
    }

    #[test]
    fn no_version_picks_the_newest_and_a_missing_one_names_the_range() {
        let newest = Browser::Chrome.versions().max().unwrap();
        let picked = persona(Browser::Chrome, Os::Linux, None).unwrap();
        assert_eq!(picked.name, format!("chrome-{newest}-linux"));
        let missing = persona(Browser::Chrome, Os::Linux, Some(99)).unwrap_err();
        assert!(
            matches!(
                missing,
                Error::NoProfile {
                    version: 99,
                    oldest: 100,
                    ..
                }
            ),
            "{missing:?}"
        );
        assert_eq!(
            missing.to_string(),
            format!("no chrome 99 profile; twinr has chrome 100 to {newest}")
        );
    }
}
