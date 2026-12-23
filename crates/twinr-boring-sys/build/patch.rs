//! Applies a unified diff with no fuzz: every context and removed line must be in the file.

use std::fs;
use std::io;
use std::path::Path;

/// One `@@` block: the lines it expects and those it leaves.
struct Hunk {
    old: Vec<String>,
    new: Vec<String>,
}

/// Applies the diff at `path` to the files under `root`, each named by its `+++ b/` line.
pub(crate) fn apply(root: &Path, path: &Path) -> io::Result<()> {
    let diff = fs::read_to_string(path)?;
    for part in diff.split("\n+++ b/").skip(1) {
        let (name, hunks) = part.split_once('\n').unwrap_or((part, ""));
        let target = root.join(name);
        let mut file: Vec<String> = fs::read_to_string(&target)?
            .lines()
            .map(str::to_owned)
            .collect();
        change(&mut file, hunks).map_err(|header| {
            let path = path.display();
            io::Error::other(format!("{path} does not apply to {name} at {header}"))
        })?;
        fs::write(&target, file.join("\n") + "\n")?;
    }
    Ok(())
}

/// Applies `hunks` to `file` in order, or names the one that does not fit.
fn change(file: &mut Vec<String>, hunks: &str) -> Result<(), String> {
    let mut lines = hunks.lines().peekable();
    let mut from = 0;
    while let Some(header) = lines.next_if(|line| line.starts_with("@@ ")) {
        let hunk = Hunk::read(header, &mut lines).ok_or(header)?;
        let at = hunk.find(file, from).ok_or(header)?;
        from = at + hunk.new.len();
        file.splice(at..at + hunk.old.len(), hunk.new);
    }
    Ok(())
}

impl Hunk {
    /// Reads the block `@@ -12,5 +12,9 @@` starts, where a missing count is one.
    fn read<'a>(header: &str, lines: &mut impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut ranges = header.split_whitespace().skip(1);
        let mut count = || -> Option<usize> {
            let range = ranges.next()?.split_once(',');
            range.map_or(Some(1), |(_, count)| count.parse().ok())
        };
        let (old_lines, new_lines) = (count()?, count()?);
        let (mut old, mut new) = (Vec::new(), Vec::new());
        while old.len() < old_lines || new.len() < new_lines {
            let line = lines.next()?;
            let (kind, text) = line.split_at_checked(1).unwrap_or((" ", ""));
            old.extend((kind != "+").then(|| text.to_owned()));
            new.extend((kind != "-").then(|| text.to_owned()));
        }
        (old.len() == old_lines && new.len() == new_lines).then_some(Self { old, new })
    }

    /// Where the lines this hunk expects are in `file`, at or after `from`; `None` when they are
    /// missing or there twice.
    fn find(&self, file: &[String], from: usize) -> Option<usize> {
        let windows = file.windows(self.old.len()).enumerate().skip(from);
        let mut found = windows.filter(|(_, lines)| *lines == self.old);
        let (at, _) = found.next()?;
        found.next().is_none().then_some(at)
    }
}
