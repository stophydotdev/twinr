//! [`Locale`] and the `accept-language` value that follows it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// A language tag such as `en-US` or `de`: a 2 or 3 letter language, then optional subtags of 1 to
/// 8 letters or digits, joined by `-`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Locale(String);

impl Locale {
    /// Checks that `tag` is shaped like a language tag.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLocale`] otherwise.
    pub fn new(tag: impl Into<String>) -> Result<Self, Error> {
        let tag = tag.into();
        let mut subtags = tag.split('-');
        let language = subtags.next().unwrap_or_default();
        let language_ok =
            (2..=3).contains(&language.len()) && language.bytes().all(|b| b.is_ascii_alphabetic());
        let rest_ok = subtags.all(|subtag| {
            (1..=8).contains(&subtag.len()) && subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if language_ok && rest_ok {
            Ok(Self(tag))
        } else {
            Err(Error::InvalidLocale(tag))
        }
    }

    /// The tag.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The primary language subtag: `de` for `de-DE`.
    #[must_use]
    pub fn language(&self) -> &str {
        self.0.split('-').next().unwrap_or_default()
    }

    /// Whether an `accept-language` value prefers this locale: its first range is this tag, and
    /// not with `q=0`, which marks a language as not acceptable at all.
    #[must_use]
    pub fn leads(&self, accept_language: &str) -> bool {
        accept_language
            .split(',')
            .next()
            .is_some_and(|first| range(first).eq_ignore_ascii_case(&self.0) && !refused(first))
    }

    /// The `accept-language` this locale sends, shaped like `template`, the value the persona sends
    /// for `persona`: each range naming the persona's locale or its language is swapped for this
    /// locale's, keeping every parameter and the order, and a range that then repeats is dropped.
    pub(crate) fn accept_language(&self, template: &str, persona: &Self) -> String {
        let mut entries: Vec<(&str, &str)> = Vec::new();
        for entry in template.split(',') {
            let name = range(entry);
            let parameters = entry.trim().get(name.len()..).unwrap_or_default();
            let swapped = swap(name, persona, self);
            let repeated = entries
                .iter()
                .any(|(done, _)| done.eq_ignore_ascii_case(swapped));
            entries.extend((!repeated).then_some((swapped, parameters)));
        }
        let entries: Vec<String> = entries
            .iter()
            .map(|(name, parameters)| format!("{name}{parameters}"))
            .collect();
        entries.join(",")
    }
}

/// `name` with `from`'s tag or language replaced by `to`'s.
fn swap<'a>(name: &'a str, from: &Locale, to: &'a Locale) -> &'a str {
    if name.eq_ignore_ascii_case(&from.0) {
        &to.0
    } else if name.eq_ignore_ascii_case(from.language()) {
        to.language()
    } else {
        name
    }
}

/// Whether an `accept-language` entry carries a zero `q`: `0`, `0.`, `0.0` up to `0.000`.
fn refused(entry: &str) -> bool {
    entry.split(';').skip(1).any(|parameter| {
        let Some((name, value)) = parameter.split_once('=') else {
            return false;
        };
        let zero = value.trim().strip_prefix('0').is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix('.')
                    .is_some_and(|digits| digits.bytes().all(|digit| digit == b'0'))
        });
        name.trim().eq_ignore_ascii_case("q") && zero
    })
}

fn range(entry: &str) -> &str {
    entry.split(';').next().unwrap_or_default().trim()
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Locale {
    type Error = Error;

    fn try_from(tag: String) -> Result<Self, Error> {
        Self::new(tag)
    }
}

impl From<Locale> for String {
    fn from(locale: Locale) -> Self {
        locale.0
    }
}

#[cfg(test)]
mod tests {
    use super::Locale;

    fn locale(tag: &str) -> Locale {
        Locale::new(tag).unwrap()
    }

    #[test]
    fn tags_are_checked_for_shape() {
        for good in ["en", "en-US", "de-DE", "zh-Hant-TW", "es-419"] {
            assert!(Locale::new(good).is_ok(), "{good}");
        }
        for bad in ["", "e", "english", "en_US", "en-", "en-US!", "de-DE,de"] {
            assert!(Locale::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn accept_language_follows_the_persona_shape() {
        let us = locale("en-US");
        let chrome = "en-US,en;q=0.9";
        assert_eq!(
            locale("de-DE").accept_language(chrome, &us),
            "de-DE,de;q=0.9"
        );
        assert_eq!(locale("de").accept_language(chrome, &us), "de");
        assert_eq!(
            locale("fr-CA").accept_language("en-US,en;q=0.9,es;q=0.8", &us),
            "fr-CA,fr;q=0.9,es;q=0.8"
        );
    }

    #[test]
    fn leads_reads_the_first_range() {
        assert!(locale("de-DE").leads("de-DE,de;q=0.9"));
        assert!(locale("de-DE").leads("DE-de;q=1"));
        assert!(!locale("de-DE").leads("en-US,de-DE;q=0.9"));
        for refused in ["de-DE;q=0,de;q=0.9", "de-DE; q=0.000", "de-DE;Q=0.0"] {
            assert!(!locale("de-DE").leads(refused), "{refused}");
        }
        assert!(locale("de-DE").leads("de-DE;q=0.001"));
    }
}
