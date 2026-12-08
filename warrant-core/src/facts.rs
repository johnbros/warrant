//! The facts file (Milestone 2, M2b, #49, provisional): what the lint knows
//! about one compiled unit that the claims snapshot deliberately leaves out,
//! for `cargo warrant diff --consumers` to join across the workspace.
//!
//! The lint writes one beside each unit's own output in cargo's target
//! directory, `<out_dir>/<crate><extra-filename>.warrant-facts`, every time
//! it checks the unit, so cargo's fingerprint for the unit covers it. Facts
//! are never committed or shown: functions are named by rustc's
//! `DefPathHash` (a [`DefHash`]), the identity rustc itself uses for a
//! definition across crates and sessions, and each unit's facts map its own
//! functions' hashes to their snapshot paths. Everything printed from them
//! uses the paths.
//!
//! With each tab shown as `→` and hashes shortened:
//!
//! ```text
//! # warrant facts v1: crate `store` (lib), warrant-lint 0.0.0
//! fn→3f1c…→pricing::quote→effects(db_read)→
//! fn→a07e…→pricing::sales_tax
//! impl→5b2d…→9c40…→inherits
//! call→3f1c…→77e1…
//! snapshot→# warrant claims v6: crate `store` (lib). Written by warrant-lint; do not edit.
//! snapshot→pricing::quote = effects(db_read)
//! ```
//!
//! One record per line, fields separated by tabs (no path, claims or marks
//! contain one), records sorted, without repeats:
//!
//! - `fn <hash> <path>` for every function of the unit, with or without
//!   claims, and, for one with a line in the claims snapshot, two more
//!   fields: that line's claims and marks (empty for none), as the snapshot
//!   writes them. Sorted by hash.
//! - `impl <impl> <trait method>` for each impl method of a trait in the
//!   workspace, followed by `inherits` when the impl has no claims of its
//!   own and is held to the trait method's declared contract.
//! - `call <caller> <callee>`: the caller's body (its closures and `async`
//!   blocks included) names the callee, a function of this unit or of
//!   another workspace member: a call, a method call (resolved to the impl
//!   where instance resolution can), an overloaded operator or implicit
//!   `Deref`, a function passed as a value; and, where the lint computes
//!   them for a function with claims, the destructors it runs and the impls
//!   it reaches through generic code.
//! - `snapshot <line>`, once per line of the unit's rendered claims
//!   snapshot, in order; none when the unit has no snapshot file.
//!
//! The text depends only on the facts: no spans, timestamps or absolute
//! paths, and [`Facts::render`] sorts what it is given.

use std::fmt;

use crate::{Claims, Marks};

/// The version in a facts file's first line. A reader rejects any other,
/// and `cargo-warrant` rechecks a unit whose facts carry another.
pub const FACTS_VERSION: u32 = 1;

/// What a facts file's name ends with, after `<crate><extra-filename>`.
pub const FACTS_EXTENSION: &str = "warrant-facts";

/// rustc's `DefPathHash` of a function: a 128-bit hash, written as 32
/// lowercase hex digits. It depends on the crate's metadata hash, which
/// cargo derives from the machine's paths among other things, so it is only
/// ever compared within one build, never shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DefHash(pub u128);

impl fmt::Display for DefHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl DefHash {
    /// Reads 32 hex digits.
    pub fn parse(text: &str) -> Option<DefHash> {
        if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(text, 16).ok().map(DefHash)
    }
}

/// One function of the unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Its `DefPathHash`.
    pub hash: DefHash,
    /// Its path, as the claims snapshot prints it.
    pub path: String,
    /// Its line in the claims snapshot, if it has one: claims and marks.
    pub line: Option<(Claims, Marks)>,
}

/// An impl method of a trait method in the workspace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImplOf {
    /// The impl method.
    pub impl_fn: DefHash,
    /// The trait method it implements.
    pub trait_fn: DefHash,
    /// The impl has no claims of its own and is held to the trait method's
    /// declared contract (a `#[warrant]` on it, or a default covering it).
    pub inherits: bool,
}

/// What the lint knows about one compiled unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The version of the lint that wrote them.
    pub lint_version: String,
    /// The crate's name.
    pub crate_name: String,
    /// `lib` or `bin`, as in the claims snapshot's file name.
    pub kind: String,
    /// Every function of the unit, with or without claims.
    pub functions: Vec<Function>,
    /// Each impl method of a trait method in the workspace.
    pub impls: Vec<ImplOf>,
    /// `(caller, callee)`.
    pub calls: Vec<(DefHash, DefHash)>,
    /// The unit's rendered claims snapshot, `None` if it has none (its file
    /// would be removed).
    pub snapshot: Option<String>,
}

/// Why [`Facts::parse`] could not read a facts file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactsError {
    /// The first line is not a facts file's header.
    NotAHeader,
    /// The header names another format version.
    Version(u32),
    /// A record that does not read, by line (counted from 1).
    Record(usize),
}

impl fmt::Display for FactsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FactsError::NotAHeader => f.write_str("line 1: not a warrant facts file's header"),
            FactsError::Version(version) => write!(
                f,
                "line 1: the facts are format v{version}, and this reader reads \
                 v{FACTS_VERSION}"
            ),
            FactsError::Record(line) => write!(f, "line {line}: not a facts record"),
        }
    }
}

impl std::error::Error for FactsError {}

impl Facts {
    /// The name of the claims snapshot file the unit's snapshot goes to,
    /// `<crate>.<kind>.claims`.
    pub fn snapshot_file(&self) -> String {
        format!("{}.{}.claims", self.crate_name, self.kind)
    }

    /// The file's text, records sorted and without repeats. Ends with a
    /// newline.
    pub fn render(&self) -> String {
        let mut text = format!(
            "# warrant facts v{FACTS_VERSION}: crate `{}` ({}), warrant-lint {}\n",
            self.crate_name, self.kind, self.lint_version
        );
        let mut functions: Vec<String> = self
            .functions
            .iter()
            .map(|function| {
                let mut record = format!("fn\t{}\t{}", function.hash, function.path);
                if let Some((claims, marks)) = &function.line {
                    record.push_str(&format!("\t{claims}\t{marks}"));
                }
                record
            })
            .collect();
        functions.sort();
        functions.dedup();
        let mut impls = self.impls.clone();
        impls.sort();
        impls.dedup();
        let mut calls = self.calls.clone();
        calls.sort();
        calls.dedup();
        for record in functions {
            text.push_str(&record);
            text.push('\n');
        }
        for ImplOf {
            impl_fn,
            trait_fn,
            inherits,
        } in impls
        {
            text.push_str(&format!("impl\t{impl_fn}\t{trait_fn}"));
            if inherits {
                text.push_str("\tinherits");
            }
            text.push('\n');
        }
        for (caller, callee) in calls {
            text.push_str(&format!("call\t{caller}\t{callee}\n"));
        }
        if let Some(snapshot) = &self.snapshot {
            for line in snapshot.lines() {
                text.push_str("snapshot\t");
                text.push_str(line);
                text.push('\n');
            }
        }
        text
    }

    /// Reads a facts file as [`Facts::render`] writes it, of format
    /// [`FACTS_VERSION`]. Records need not be sorted.
    pub fn parse(text: &str) -> Result<Facts, FactsError> {
        let mut lines = text.lines().enumerate();
        let (_, header) = lines.next().ok_or(FactsError::NotAHeader)?;
        let mut facts = parse_header(header)?;
        let mut snapshot: Option<String> = None;
        for (index, line) in lines {
            let bad = || FactsError::Record(index + 1);
            let fields: Vec<&str> = line.split('\t').collect();
            let hash = |field: &str| DefHash::parse(field).ok_or_else(bad);
            match fields[..] {
                ["fn", hash_field, path] if !path.is_empty() => facts.functions.push(Function {
                    hash: hash(hash_field)?,
                    path: path.to_owned(),
                    line: None,
                }),
                ["fn", hash_field, path, claims, marks] if !path.is_empty() => {
                    let claims = Claims::parse(claims).map_err(|_| bad())?;
                    let marks = if marks.is_empty() {
                        Marks::new()
                    } else {
                        Marks::parse(marks).ok_or_else(bad)?
                    };
                    facts.functions.push(Function {
                        hash: hash(hash_field)?,
                        path: path.to_owned(),
                        line: Some((claims, marks)),
                    });
                }
                ["impl", impl_fn, trait_fn] | ["impl", impl_fn, trait_fn, "inherits"] => {
                    facts.impls.push(ImplOf {
                        impl_fn: hash(impl_fn)?,
                        trait_fn: hash(trait_fn)?,
                        inherits: fields.len() == 4,
                    })
                }
                ["call", caller, callee] => facts.calls.push((hash(caller)?, hash(callee)?)),
                _ => match line.strip_prefix("snapshot\t") {
                    Some(rest) => {
                        let text = snapshot.get_or_insert_with(String::new);
                        text.push_str(rest);
                        text.push('\n');
                    }
                    None => return Err(bad()),
                },
            }
        }
        facts.snapshot = snapshot;
        Ok(facts)
    }
}

/// Reads ``# warrant facts v1: crate `store` (lib), warrant-lint 0.0.0``.
/// The version is checked first, so another version is reported as such
/// even if the rest of its header differs.
fn parse_header(line: &str) -> Result<Facts, FactsError> {
    let (version, rest) = line
        .strip_prefix("# warrant facts v")
        .and_then(|rest| rest.split_once(':'))
        .and_then(|(version, rest)| Some((version.parse::<u32>().ok()?, rest)))
        .ok_or(FactsError::NotAHeader)?;
    if version != FACTS_VERSION {
        return Err(FactsError::Version(version));
    }
    let (crate_name, rest) = rest
        .strip_prefix(" crate `")
        .and_then(|rest| rest.split_once("` ("))
        .ok_or(FactsError::NotAHeader)?;
    let (kind, lint_version) = rest
        .split_once("), warrant-lint ")
        .ok_or(FactsError::NotAHeader)?;
    if crate_name.is_empty() || !matches!(kind, "lib" | "bin") || lint_version.is_empty() {
        return Err(FactsError::NotAHeader);
    }
    Ok(Facts {
        lint_version: lint_version.to_owned(),
        crate_name: crate_name.to_owned(),
        kind: kind.to_owned(),
        ..Facts::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u128) -> DefHash {
        DefHash(n)
    }

    fn sample() -> Facts {
        Facts {
            lint_version: "0.0.0".to_owned(),
            crate_name: "store".to_owned(),
            kind: "lib".to_owned(),
            functions: vec![
                Function {
                    hash: h(2),
                    path: "pricing::sales_tax".to_owned(),
                    line: None,
                },
                Function {
                    hash: h(1),
                    path: "<log::LogLines as std::iter::Iterator>::next".to_owned(),
                    line: Some((Claims::parse("effects(fs)").unwrap(), Marks::new())),
                },
                Function {
                    hash: h(3),
                    path: "orders::Notifier::notify".to_owned(),
                    line: Some((
                        Claims::parse("effects(network)").unwrap(),
                        Marks::parse("trait").unwrap(),
                    )),
                },
            ],
            impls: vec![ImplOf {
                impl_fn: h(4),
                trait_fn: h(3),
                inherits: true,
            }],
            calls: vec![(h(2), h(1)), (h(1), h(2)), (h(2), h(1))],
            snapshot: Some(
                "# header\norders::Notifier::notify = effects(network)  # trait\n".into(),
            ),
        }
    }

    #[test]
    fn renders_sorted_and_reads_back() {
        let text = sample().render();
        assert_eq!(
            text,
            "# warrant facts v1: crate `store` (lib), warrant-lint 0.0.0\n\
             fn\t00000000000000000000000000000001\t<log::LogLines as std::iter::Iterator>::next\teffects(fs)\t\n\
             fn\t00000000000000000000000000000002\tpricing::sales_tax\n\
             fn\t00000000000000000000000000000003\torders::Notifier::notify\teffects(network)\ttrait\n\
             impl\t00000000000000000000000000000004\t00000000000000000000000000000003\tinherits\n\
             call\t00000000000000000000000000000001\t00000000000000000000000000000002\n\
             call\t00000000000000000000000000000002\t00000000000000000000000000000001\n\
             snapshot\t# header\n\
             snapshot\torders::Notifier::notify = effects(network)  # trait\n"
        );
        let read = Facts::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.functions.len(), 3);
        assert_eq!(read.calls.len(), 2);
        assert_eq!(read.snapshot_file(), "store.lib.claims");
        assert_eq!(read.snapshot, sample().snapshot);
    }

    #[test]
    fn no_snapshot_and_no_records() {
        let facts = Facts {
            lint_version: "1.2.3".to_owned(),
            crate_name: "app".to_owned(),
            kind: "bin".to_owned(),
            ..Facts::default()
        };
        let text = facts.render();
        assert_eq!(
            text,
            "# warrant facts v1: crate `app` (bin), warrant-lint 1.2.3\n"
        );
        assert_eq!(Facts::parse(&text).unwrap(), facts);
    }

    #[test]
    fn errors() {
        assert_eq!(Facts::parse(""), Err(FactsError::NotAHeader));
        assert_eq!(
            Facts::parse("# warrant claims v6: crate `a` (lib)"),
            Err(FactsError::NotAHeader)
        );
        assert_eq!(
            Facts::parse("# warrant facts v0: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(0))
        );
        assert_eq!(
            Facts::parse("# warrant facts v2: anything\n"),
            Err(FactsError::Version(2))
        );
        let header = "# warrant facts v1: crate `a` (lib), warrant-lint 0.0.0\n";
        for record in [
            "fn\t1\tf",
            "fn\t00000000000000000000000000000001\t",
            "fn\t00000000000000000000000000000001\tf\tnot claims\t",
            "fn\t00000000000000000000000000000001\tf\tpure\tnot marks",
            "impl\t00000000000000000000000000000001",
            "call\t00000000000000000000000000000001\tx",
            "other",
        ] {
            assert_eq!(
                Facts::parse(&format!("{header}{record}\n")),
                Err(FactsError::Record(2)),
                "{record}"
            );
        }
        assert_eq!(
            FactsError::Version(2).to_string(),
            "line 1: the facts are format v2, and this reader reads v1"
        );
    }
}
