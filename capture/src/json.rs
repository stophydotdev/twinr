//! Folds `serde_json`'s pretty output so short arrays and objects sit on one line.
//!
//! A capture holds a few hundred small values. One per line makes it long to read, noisy to diff, and
//! pushes it past the repository's 3,000-token file limit; one line per header or extension keeps all three in check.

/// The widest line a folded array or object may produce.
const WIDTH: usize = 240;

struct Group {
    lines: Vec<String>,
    foldable: bool,
}

/// Rejoins each multi-line array or object in `pretty` onto one line when every member already sits on
/// one line and the result fits in [`WIDTH`] columns. Only whitespace between tokens changes.
pub(crate) fn fold(pretty: &str) -> String {
    let mut stack = vec![Group {
        lines: Vec::new(),
        foldable: false,
    }];
    for line in pretty.lines() {
        if line.trim_start().starts_with(['}', ']']) && stack.len() > 1 {
            close(&mut stack, line);
        } else if line.ends_with(['{', '[']) {
            stack.push(Group {
                lines: vec![line.to_owned()],
                foldable: true,
            });
        } else if let Some(group) = stack.last_mut() {
            group.lines.push(line.to_owned());
        }
    }
    let mut folded = stack
        .into_iter()
        .flat_map(|group| group.lines)
        .collect::<Vec<_>>()
        .join("\n");
    folded.push('\n');
    folded
}

fn close(stack: &mut Vec<Group>, closing: &str) {
    let Some(mut group) = stack.pop() else {
        return;
    };
    let Some(parent) = stack.last_mut() else {
        return;
    };
    let joined = group
        .foldable
        .then(|| join(&group.lines, closing))
        .filter(|line| line.len() <= WIDTH);
    if let Some(line) = joined {
        parent.lines.push(line);
    } else {
        group.lines.push(closing.to_owned());
        parent.lines.append(&mut group.lines);
        parent.foldable = false;
    }
}

fn join(lines: &[String], closing: &str) -> String {
    let Some((opening, members)) = lines.split_first() else {
        return closing.to_owned();
    };
    let members: Vec<&str> = members.iter().map(|member| member.trim_start()).collect();
    format!("{opening}{}{}", members.join(" "), closing.trim_start())
}

#[cfg(test)]
mod tests {
    use super::fold;

    #[test]
    fn short_containers_fold_and_long_ones_stay_open() {
        let value = serde_json::json!({
            "groups": [29, 23, 24],
            "long": ["a".repeat(150), "b".repeat(150)],
        });
        let pretty = serde_json::to_string_pretty(&value).unwrap();
        let folded = fold(&pretty);
        assert!(folded.contains("\"groups\": [29, 23, 24]"));
        assert!(folded.contains("\"long\": [\n"));
        let reparsed: serde_json::Value = serde_json::from_str(&folded).unwrap();
        assert_eq!(reparsed, value);
    }
}
