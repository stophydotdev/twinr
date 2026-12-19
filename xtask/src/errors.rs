#[cfg(test)]
mod tests {
    const RUST: &str = include_str!("../../crates/twinr/src/error.rs");
    const NODE_ESM: &str = include_str!("../../packages/node/index.mjs");
    const PYTHON: &str = include_str!("../../packages/python/python/twinr/errors.py");

    fn variants() -> Vec<&'static str> {
        let body = RUST.split("pub enum Error {").nth(1).unwrap();
        let body = body.split("\n}\n").next().unwrap();
        body.lines().filter_map(variant).collect()
    }

    fn variant(line: &str) -> Option<&str> {
        let rest = line.strip_prefix("    ")?;
        let name = rest
            .split(|letter: char| !letter.is_ascii_alphanumeric())
            .next()?;
        name.starts_with(|first: char| first.is_ascii_uppercase())
            .then_some(name)
    }

    #[test]
    fn every_error_variant_has_its_esm_export_and_python_class_and_no_more() {
        let variants = variants();
        assert!(variants.len() > 20, "{variants:?}");
        let exported = NODE_ESM.split("export const {").nth(1).unwrap();
        let exported = exported.split("} = twinr;").next().unwrap();
        for variant in &variants {
            assert!(
                exported.contains(&format!("{variant}Error,")),
                "index.mjs lacks {variant}Error"
            );
            assert!(
                PYTHON.contains(&format!("\nclass {variant}(Error")),
                "errors.py lacks {variant}"
            );
        }
        let classes = PYTHON.matches("\nclass ").count() - 1;
        assert_eq!(classes, variants.len(), "errors.py has extra classes");
    }
}
