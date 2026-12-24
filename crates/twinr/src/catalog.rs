use crate::error::Error;
use crate::persona::Persona;

pub use agent::Unmatched;
pub(crate) use agent::{Hints, persona as from_user_agent};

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
            .map(|(_, major, ..)| *major)
    }

    /// The major versions bundled for this browser with values captured on `os`, oldest first.
    pub fn versions_for(self, os: Os) -> impl Iterator<Item = u16> {
        OS_VALUES
            .iter()
            .filter(move |(browser, on, ..)| (*browser, *on) == (self, os))
            .map(|(_, _, major, _)| *major)
    }
}

pub(crate) fn persona(browser: Browser, os: Os, version: Option<u16>) -> Result<Persona, Error> {
    let major = version.or_else(|| browser.versions_for(os).last());
    let os_values = OS_VALUES
        .iter()
        .find(|(of, on, bundled, _)| (*of, *on, Some(*bundled)) == (browser, os, major));
    let profile = PROFILES
        .iter()
        .find(|(of, bundled, ..)| (*of, Some(*bundled)) == (browser, major));
    let (Some((.., os_values)), Some((.., profile, page))) = (os_values, profile) else {
        let mut versions = browser.versions_for(os);
        let oldest = versions.next().unwrap_or_default();
        return Err(Error::NoProfile {
            browser,
            os,
            version: major.unwrap_or_default(),
            oldest,
            newest: versions.last().unwrap_or(oldest),
        });
    };
    Persona::from_profile((profile, *page), os_values, os.key())
}

mod agent;

#[cfg(test)]
mod tests {
    use super::{Browser, Os, persona};
    use crate::Error;

    #[test]
    fn every_bundled_version_loads_on_each_os_it_was_captured_on() {
        let pairs = Browser::ALL
            .iter()
            .flat_map(|&browser| Os::ALL.iter().map(move |&os| (browser, os)));
        let bundled = pairs.flat_map(|(browser, os)| {
            let versions = browser.versions_for(os);
            versions.map(move |major| (browser, os, major))
        });
        for (browser, os, major) in bundled {
            let loaded = persona(browser, os, Some(major)).unwrap();
            assert_eq!(loaded.name, format!("{browser}-{major}-{os}"));
        }
    }

    #[test]
    fn no_version_picks_the_newest_on_that_os_and_a_missing_one_names_its_range() {
        let chrome_systems = Os::ALL.iter().filter_map(|&os| {
            let newest = Browser::Chrome.versions_for(os).max()?;
            Some((os, newest))
        });
        for (os, newest) in chrome_systems {
            let picked = persona(Browser::Chrome, os, None).unwrap();
            assert_eq!(picked.name, format!("chrome-{newest}-{os}"));
        }
        let newest = Browser::Chrome.versions().max().unwrap();
        let missing = persona(Browser::Chrome, Os::Linux, Some(99)).unwrap_err();
        assert!(
            matches!(
                missing,
                Error::NoProfile {
                    version: 99,
                    oldest: 155,
                    ..
                }
            ),
            "{missing:?}"
        );
        assert_eq!(
            missing.to_string(),
            format!("no chrome 99 on linux; twinr has chrome on linux 155 to {newest}")
        );
        let uncaptured = persona(Browser::Chrome, Os::Windows, Some(120)).unwrap_err();
        assert_eq!(
            uncaptured.to_string(),
            "no chrome 120 on windows; twinr has chrome on windows 155 to 157"
        );
        let newer = persona(Browser::Chrome, Os::MacOs, Some(159)).unwrap_err();
        assert_eq!(
            newer.to_string(),
            "no chrome 159 on macos; twinr has chrome on macos 155 to 158"
        );
    }
}
