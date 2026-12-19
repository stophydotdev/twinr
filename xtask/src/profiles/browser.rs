/// A browser `cargo xtask profiles`, `capture` and `land` record: where its profiles live and
/// what its captures hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Browser {
    Chrome,
    Firefox,
}

impl Browser {
    /// The browser `args` name first, and the rest; Chrome when the first is not a browser.
    pub(crate) fn take(args: &[String]) -> (Self, &[String]) {
        match args.split_first() {
            Some((name, rest)) if name == "firefox" => (Self::Firefox, rest),
            Some((name, rest)) if name == "chrome" => (Self::Chrome, rest),
            _ => (Self::Chrome, args),
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
        }
    }

    /// The folder of its profiles.
    pub(crate) fn profiles(self) -> String {
        format!("crates/twinr/profiles/{}", self.name())
    }

    /// The profile every other one of the browser derives from, made by hand.
    pub(crate) const fn base(self) -> &'static str {
        match self {
            Self::Chrome => "crates/twinr/profiles/chrome/156.json",
            Self::Firefox => "crates/twinr/profiles/firefox/162.json",
        }
    }

    /// The oldest major twinr captures.
    pub(crate) const fn oldest(self) -> u32 {
        match self {
            Self::Chrome => 100,
            Self::Firefox => 115,
        }
    }

    /// How many navigations an HTTP/2 capture takes: Chrome repeats its navigation with the
    /// client hints the capture server asks for, and Firefox sends none.
    pub(crate) const fn navigations(self) -> usize {
        match self {
            Self::Chrome => 2,
            Self::Firefox => 1,
        }
    }
}
