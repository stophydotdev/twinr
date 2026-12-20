//! Checks the file logic of the release scripts, `xtask/notices.py` and `xtask/package.py`, by
//! running it under `python3`, as `cargo xtask ci` and the release workflow run the scripts.

#[cfg(test)]
mod tests {
    use std::process::Command;

    /// Runs `code` with `xtask/` importable and returns what it printed.
    fn python(code: &str) -> String {
        let ran = Command::new("python3")
            .args(["-c", code])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&ran.stderr);
        assert!(ran.status.success(), "{stderr}");
        String::from_utf8(ran.stdout).unwrap()
    }

    #[test]
    fn boringssl_is_pinned_by_the_fetch_script_beside_boring_sys_wherever_it_was_unpacked() {
        let found = python(
            "import notices\n\
             print(notices.boringssl_fetch('/git/checkouts/twinr-abc/92f4753/boring-sys/Cargo.toml'))\n\
             print(notices.boringssl_fetch('/registry/src/index/twinr-boring-sys-5.6.3/Cargo.toml'))",
        );
        let expected = "/git/checkouts/twinr-abc/92f4753/boring-sys/build/fetch.rs\n\
                        /registry/src/index/twinr-boring-sys-5.6.3/build/fetch.rs\n";
        assert_eq!(found, expected);
    }

    #[test]
    fn a_published_crate_matches_its_stage_only_with_every_packaged_file_byte_for_byte() {
        let verdicts = python(
            "import pathlib, tempfile, package\n\
             staged = pathlib.Path(tempfile.mkdtemp())\n\
             (staged / 'Cargo.toml').write_bytes(b'[package]')\n\
             (staged / 'lib.rs').write_bytes(b'fn a() {}')\n\
             published = {'Cargo.toml': b'normalized', 'Cargo.toml.orig': b'[package]', 'lib.rs': b'fn a() {}'}\n\
             packaged = {'Cargo.toml', 'Cargo.toml.orig', 'Cargo.lock', 'lib.rs'}\n\
             print(package.same_as_stage(published, packaged, staged))\n\
             (staged / 'new.rs').write_bytes(b'fn b() {}')\n\
             print(package.same_as_stage(published, packaged | {'new.rs'}, staged))\n\
             print(package.same_as_stage(dict(published, **{'lib.rs': b'fn c() {}'}), packaged, staged))",
        );
        assert_eq!(
            verdicts, "True\nFalse\nFalse\n",
            "the same files; a staged file the crate lacks; a file that differs"
        );
    }
}
