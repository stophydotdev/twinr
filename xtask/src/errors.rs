//! Checks that the Python package declares one exception class per `twinr::Error` variant.
//! Each binding's `match` on `twinr::Error` fails to compile when a variant is added. Node's error
//! classes come from the `ErrorCode` enum its match fills, and `npm test` type-checks its
//! declarations against that enum; Python's classes are written by hand, so this test checks them.

#[cfg(test)]
mod tests {
    const RUST: &str = include_str!("../../crates/core/src/error.rs");
    const PYTHON: &str = include_str!("../../packages/python/python/twinr/errors.py");

    fn variants() -> Vec<&'static str> {
        let body = RUST.split("pub enum Error {").nth(1).unwrap();
        let body = body.split("\n}\n").next().unwrap();
        body.lines().filter_map(variant).collect()
    }

    /// The variant a line of the enum's body opens, such as `NoProfile` for `    NoProfile {`.
    fn variant(line: &str) -> Option<&str> {
        let rest = line.strip_prefix("    ")?;
        let name = rest
            .split(|letter: char| !letter.is_ascii_alphanumeric())
            .next()?;
        name.starts_with(|first: char| first.is_ascii_uppercase())
            .then_some(name)
    }

    #[test]
    fn every_error_variant_has_its_python_class_and_no_more() {
        let variants = variants();
        assert!(variants.len() > 20, "{variants:?}");
        for variant in &variants {
            assert!(
                PYTHON.contains(&format!("\nclass {variant}(Error")),
                "errors.py lacks {variant}"
            );
        }
        let classes = PYTHON.matches("\nclass ").count() - 1;
        assert_eq!(classes, variants.len(), "errors.py has extra classes");
    }
}
