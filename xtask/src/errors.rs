//! Checks that the Node and Python packages raise one error class per `twinr::Error` variant.
//! Each binding's own `match` on `twinr::Error` already fails to compile when a variant is added;
//! these tests catch the JavaScript, TypeScript and Python halves.

#[cfg(test)]
mod tests {
    const RUST: &str = include_str!("../../crates/core/src/error.rs");
    const NODE_JS: &str = include_str!("../../packages/node/index.js");
    const NODE_ESM: &str = include_str!("../../packages/node/index.mjs");
    const NODE_TYPES: &str = include_str!("../../packages/node/index.d.ts");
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

    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        let rest = text.split(start).nth(1).unwrap();
        rest.split(end).next().unwrap()
    }

    #[test]
    fn every_error_variant_has_its_class_in_node_and_python_and_no_more() {
        let variants = variants();
        assert!(variants.len() > 20, "{variants:?}");
        let codes = between(NODE_JS, "const CODES = [", "];");
        let exported = between(NODE_ESM, "export const {", "} = twinr;");
        let union = between(NODE_TYPES, "export type AnyTwinrError =", ";");
        let listed = between(PYTHON, "__all__ = [", "]");
        for variant in &variants {
            let class = format!("{variant}Error");
            assert!(
                codes.contains(&format!("\"{variant}\",")),
                "index.js CODES lacks {variant}"
            );
            assert!(
                exported.contains(&format!("{class},")),
                "index.mjs lacks {class}"
            );
            assert!(
                union.contains(&format!("| {class}")),
                "AnyTwinrError lacks {class}"
            );
            let declared = format!("export declare class {class} extends TwinrError");
            assert!(NODE_TYPES.contains(&declared), "index.d.ts lacks {class}");
            assert!(
                PYTHON.contains(&format!("\nclass {variant}(Error")),
                "errors.py lacks {variant}"
            );
            assert!(
                listed.contains(&format!("\"{variant}\",")),
                "errors.py __all__ lacks {variant}"
            );
        }
        assert_eq!(
            codes.matches("\",").count(),
            variants.len(),
            "index.js CODES has extra codes"
        );
        assert_eq!(
            union.matches("| ").count(),
            variants.len(),
            "AnyTwinrError has extra classes"
        );
        let classes = PYTHON.matches("\nclass ").count() - 1;
        assert_eq!(classes, variants.len(), "errors.py has extra classes");
    }
}
