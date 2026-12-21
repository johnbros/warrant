//! Golden files (M4c, provisional; `docs/DESIGN.md`, *As built: M4c*),
//! read for their count of values: `warrant_testing::golden` writes them,
//! and `cargo warrant wire` records each one a test links to a wire group
//! with how many values it holds (`crate::wire::GoldenEvidence`).
//!
//! ```text
//! # warrant golden v1: one line per value, `<index> <hex>`. Written by warrant-testing; review a change before committing it.
//! 0 f000000000000000000
//! 1 -
//! ```
//!
//! The header, then one line per value, counted from 0, with its encoding
//! in lowercase hex, `-` for an empty one. `warrant-testing` has no
//! dependencies, so the format is written there and read here, each with
//! its own copy of the header; `warrant-lint/tests/wire.rs` reads files the
//! one wrote with the other.

/// The first line of a golden file, as `warrant_testing::GOLDEN_HEADER`
/// writes it.
pub const GOLDEN_HEADER: &str = "# warrant golden v1: one line per value, `<index> <hex>`. \
    Written by warrant-testing; review a change before committing it.";

/// How many values a golden file holds, or why it is not one: a first line
/// other than [`GOLDEN_HEADER`], or a line that is not the next index and
/// an encoding in lowercase hex (or `-`).
pub fn values(text: &str) -> Result<usize, String> {
    let mut lines = text.lines();
    if lines.next() != Some(GOLDEN_HEADER) {
        return Err("its first line is not a golden file's header".to_owned());
    }
    let mut count = 0;
    for (index, line) in lines.enumerate() {
        let bad = || format!("line {} is not `{index} <hex>`", index + 2);
        let (at, hex) = line.split_once(' ').ok_or_else(bad)?;
        let hex_ok = hex == "-"
            || (!hex.is_empty()
                && hex.len() % 2 == 0
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        if at != index.to_string() || !hex_ok {
            return Err(bad());
        }
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_values() {
        assert_eq!(values(&format!("{GOLDEN_HEADER}\n")), Ok(0));
        assert_eq!(
            values(&format!("{GOLDEN_HEADER}\n0 f0010203\n1 -\n2 00\n")),
            Ok(3)
        );
        assert_eq!(
            values("0 00\n"),
            Err("its first line is not a golden file's header".to_owned())
        );
        for (body, line) in [
            ("1 00\n", 2),
            ("0 0\n", 2),
            ("0 FF\n", 2),
            ("0\n", 2),
            ("0 \n", 2),
            ("0 00\n0 00\n", 3),
        ] {
            assert_eq!(
                values(&format!("{GOLDEN_HEADER}\n{body}")),
                Err(format!("line {line} is not `{} <hex>`", line - 2)),
                "{body:?}"
            );
        }
    }
}
