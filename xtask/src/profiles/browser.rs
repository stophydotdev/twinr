/// A browser `cargo xtask profiles`, `capture` and `land` record: where its profiles live and
/// what its captures hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Browser {
    Chrome,
    Firefox,
    Edge,
    Brave,
    Opera,
}

impl Browser {
    /// The browser `args` name first, and the rest; Chrome when the first is not a browser.
    pub(crate) fn take(args: &[String]) -> (Self, &[String]) {
        match args.split_first() {
            Some((name, rest)) if name == "firefox" => (Self::Firefox, rest),
            Some((name, rest)) if name == "chrome" => (Self::Chrome, rest),
            Some((name, rest)) if name == "edge" => (Self::Edge, rest),
            Some((name, rest)) if name == "brave" => (Self::Brave, rest),
            Some((name, rest)) if name == "opera" => (Self::Opera, rest),
            _ => (Self::Chrome, args),
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Opera => "opera",
        }
    }

    /// Whether it is built on Chromium and launched as Chrome is.
    pub(crate) const fn is_chromium(self) -> bool {
        !matches!(self, Self::Firefox)
    }

    /// The folder of its profiles.
    pub(crate) fn profiles(self) -> String {
        format!("crates/twinr/profiles/{}", self.name())
    }

    /// The profile every other one of the browser derives from, made by hand; Chrome's for a
    /// browser built on Chromium.
    pub(crate) const fn base(self) -> &'static str {
        match self {
            Self::Chrome | Self::Edge | Self::Brave | Self::Opera => {
                "crates/twinr/profiles/chrome/156.json"
            }
            Self::Firefox => "crates/twinr/profiles/firefox/162.json",
        }
    }

    /// The oldest major twinr captures.
    pub(crate) const fn oldest(self) -> u32 {
        match self {
            Self::Chrome => 131,
            Self::Firefox => 115,
            Self::Edge | Self::Brave => 159,
            Self::Opera => 142,
        }
    }

    /// How many navigations an HTTP/2 capture takes: Chrome repeats its navigation with the
    /// client hints the capture server asks for, and Firefox sends none.
    pub(crate) const fn navigations(self) -> usize {
        match self {
            Self::Chrome | Self::Edge | Self::Brave | Self::Opera => 2,
            Self::Firefox => 1,
        }
    }
}
