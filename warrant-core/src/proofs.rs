//! The proofs file (M3c, provisional; `docs/DESIGN.md`, *Proven by a
//! verifier*): which functions of one crate a verifier, Flux, proved free of
//! panics, each with the fingerprint of what it proved ([`crate::fingerprint`]),
//! committed beside the claims snapshot as `<dir>/<crate>.<lib|bin>.proofs`.
//!
//! ```text
//! # warrant proofs v1: crate `fx` (lib). Written by cargo warrant prove; do not edit.
//! # verifier: flux 0123456789abcdef0123456789abcdef01234567
//! # settings: check-overflow=strict, no-panic
//! # pointer width: 64
//! lerp = verified  # fp 1f2e3d4c5b6a7980
//! mul_fx = verified, requires  # fp 6561cdd6d92b0638
//! raw::read_table = trusted  # fp 0a1b2c3d4e5f6071
//! ```
//!
//! The header names the verifier and the git commit it was built from (a
//! pin: Flux's daily tags are deleted), the settings it ran with and the
//! pointer width of the target it checked. Each line is a function, by the
//! path its line in the claims snapshot has, and the verifier's verdict:
//!
//! - `verified`: proved free of panics for every argument;
//! - `verified, requires`: proved free of panics for the arguments its
//!   Flux signature allows, so a call to it is discharged only in a caller
//!   that has a fresh proof of its own;
//! - `trusted`: not proved: the verifier takes its signature on trust
//!   (`#[flux::trusted]`), and proofs of its callers rest on that. Listed
//!   in the risk map as *asserted by flux*; nothing in its own body is
//!   discharged.
//!
//! The lint honours an entry only while its fingerprint is the function's
//! (an entry whose fingerprint differs, or for a function the crate no
//! longer has, is stale, and `cargo warrant check` fails on it). Builds and
//! `check` only read this file; `cargo warrant prove` writes it, with
//! [`ProofsFile::render`].
//!
//! The text depends only on the header and the set of entries: lines are
//! sorted by path, settings by name.

use std::collections::BTreeMap;
use std::fmt;

use crate::fingerprint::Digest;

/// The version in a proofs file's first line.
pub const PROOFS_VERSION: u32 = 1;

/// What a proofs file's name ends with, after `<crate>.<lib|bin>`.
pub const PROOFS_EXTENSION: &str = "proofs";

/// What a proofs file's first line says after its version and crate.
const HEADER_END: &str = ". Written by cargo warrant prove; do not edit.";

/// What separates an entry's verdict from its fingerprint.
const FP_MARK: &str = "  # fp ";

/// The name of the proofs file of `crate_name`'s `kind` (`lib` or `bin`)
/// target: `<crate>.<kind>.proofs`, beside its claims snapshot.
pub fn proofs_file_name(crate_name: &str, kind: &str) -> String {
    format!("{crate_name}.{kind}.{PROOFS_EXTENSION}")
}

/// Whether `text` is a git commit as a proofs file's header and
/// `dylint.toml`'s pin write it: 40 or 64 lowercase hex digits (SHA-1 or
/// SHA-256), never abbreviated, so it names one commit for good.
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A verifier whose proofs Warrant reads. Only Flux, for now (#47).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verifier {
    /// Flux, run with `no-panic` and strict overflow checks.
    Flux,
}

impl Verifier {
    /// Every verifier.
    pub const ALL: [Verifier; 1] = [Verifier::Flux];

    /// Its name, as `dylint.toml`'s `verifier`, a proofs file's header and
    /// the snapshot's `by(...)` mark write it.
    pub const fn name(self) -> &'static str {
        match self {
            Verifier::Flux => "flux",
        }
    }

    /// The verifier named `name`.
    pub fn from_name(name: &str) -> Option<Verifier> {
        Verifier::ALL.into_iter().find(|v| v.name() == name)
    }
}

impl fmt::Display for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the verifier says of one function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// Proved free of panics for every argument.
    Verified,
    /// Proved free of panics for the arguments its signature allows: a call
    /// to it is discharged only in a caller with a fresh proof of its own.
    Requires,
    /// Taken on trust (`#[flux::trusted]`), not proved.
    Trusted,
}

impl Verdict {
    /// How an entry writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Verdict::Verified => "verified",
            Verdict::Requires => "verified, requires",
            Verdict::Trusted => "trusted",
        }
    }

    /// Reads [`Verdict::as_str`].
    pub fn parse(text: &str) -> Option<Verdict> {
        [Verdict::Verified, Verdict::Requires, Verdict::Trusted]
            .into_iter()
            .find(|verdict| verdict.as_str() == text)
    }

    /// Whether the verifier proved the function (with or without a
    /// precondition), so that a fresh entry discharges its body's panics.
    pub const fn is_proof(self) -> bool {
        matches!(self, Verdict::Verified | Verdict::Requires)
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a proofs file's header says: what proved its entries.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProofsHeader {
    /// The verifier.
    pub verifier: Verifier,
    /// The git commit it was built from: 40 or 64 lowercase hex digits.
    pub commit: String,
    /// The settings it ran with, `name` or `name=value`, sorted by name,
    /// each name once.
    pub settings: Vec<String>,
    /// The pointer width of the target it checked: 16, 32 or 64.
    pub pointer_width: u32,
}

/// Settings whose values are known to be ordered, weakest first: a move
/// up is stronger, a move down weaker. Any other change to a setting is
/// taken as weaker: unknown is not safe.
const ORDERED_SETTINGS: [(&str, &[&str]); 1] = [("check-overflow", &["none", "lazy", "strict"])];

impl ProofsHeader {
    /// The settings by name, with their values (`None` for a flag).
    fn settings_by_name(&self) -> BTreeMap<&str, Option<&str>> {
        self.settings
            .iter()
            .map(|setting| match setting.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (setting.as_str(), None),
            })
            .collect()
    }

    /// How this header's proofs are weaker than `base`'s, one reason each,
    /// empty if they are not: a setting dropped, added or changed other
    /// than up a known order ([`ORDERED_SETTINGS`]: `check-overflow` from
    /// `lazy` to `strict` is stronger), or another pointer width (a proof
    /// for one width says nothing about another). Another verifier commit
    /// is not weaker by itself: `cargo warrant prove --check` reruns the
    /// verifier for that.
    pub fn weaker_than(&self, base: &ProofsHeader) -> Vec<String> {
        let mut reasons = Vec::new();
        if self.verifier != base.verifier {
            reasons.push(format!(
                "verifier {} -> {}",
                base.verifier.name(),
                self.verifier.name()
            ));
        }
        let (old, new) = (base.settings_by_name(), self.settings_by_name());
        let names: std::collections::BTreeSet<&str> =
            old.keys().chain(new.keys()).copied().collect();
        let spell = |name: &str, value: Option<&str>| match value {
            Some(value) => format!("{name}={value}"),
            None => name.to_owned(),
        };
        for name in names {
            match (old.get(name), new.get(name)) {
                (Some(before), None) => {
                    reasons.push(format!("setting dropped: {}", spell(name, *before)));
                }
                (None, Some(after)) => {
                    reasons.push(format!("setting added: {}", spell(name, *after)));
                }
                (Some(before), Some(after)) if before != after => {
                    let rank = |value: Option<&str>| {
                        let (_, order) = ORDERED_SETTINGS.iter().find(|(n, _)| *n == name)?;
                        order.iter().position(|known| Some(*known) == value)
                    };
                    let stronger = matches!(
                        (rank(*before), rank(*after)),
                        (Some(before), Some(after)) if after > before
                    );
                    if !stronger {
                        reasons.push(format!(
                            "setting {} -> {}",
                            spell(name, *before),
                            spell(name, *after)
                        ));
                    }
                }
                _ => {}
            }
        }
        if self.pointer_width != base.pointer_width {
            reasons.push(format!(
                "pointer width {} -> {}",
                base.pointer_width, self.pointer_width
            ));
        }
        reasons
    }

    /// The settings as the header writes them: comma-separated.
    pub fn settings_text(&self) -> String {
        self.settings.join(", ")
    }
}

/// One function's entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProofEntry {
    /// The function's path, as its line in the claims snapshot prints it.
    pub path: String,
    /// What the verifier says of it.
    pub verdict: Verdict,
    /// Its fingerprint when the verifier checked it.
    pub fingerprint: Digest,
}

impl fmt::Display for ProofEntry {
    /// The entry's line, without the newline.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} = {}{FP_MARK}{}",
            self.path, self.verdict, self.fingerprint
        )
    }
}

/// A whole proofs file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofsFile {
    /// The crate the header names.
    pub crate_name: String,
    /// `lib` or `bin`.
    pub kind: String,
    /// What proved the entries.
    pub header: ProofsHeader,
    /// The entries, sorted by path, each path once.
    pub entries: Vec<ProofEntry>,
}

/// Why [`ProofsFile::parse`] could not read a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofsError {
    /// The line it is about, counted from 1.
    pub line: usize,
    /// What is wrong with it.
    pub kind: ProofsErrorKind,
}

/// What [`ProofsError`] found wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofsErrorKind {
    /// The first line is not a proofs file's header.
    NotAHeader,
    /// The header names a version this reader does not read.
    Version(u32),
    /// The second line does not name a verifier Warrant reads and its
    /// commit.
    Verifier,
    /// The third line is not the settings, sorted, each name once.
    Settings,
    /// The fourth line is not a pointer width.
    PointerWidth,
    /// A line that is not `path = verdict  # fp <16 hex digits>`.
    NotAnEntry,
    /// Entries not sorted by path.
    NotSorted,
    /// Two entries for one path.
    Repeated(String),
}

impl fmt::Display for ProofsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

impl fmt::Display for ProofsErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProofsErrorKind::NotAHeader => write!(
                f,
                "not a proofs file's header, which reads ``# warrant proofs v{PROOFS_VERSION}: \
                 crate `name` (lib){HEADER_END}``"
            ),
            ProofsErrorKind::Version(version) => write!(
                f,
                "the proofs file is format v{version}, and this reader reads v{PROOFS_VERSION}; \
                 rerun `cargo warrant prove` with a matching cargo-warrant"
            ),
            ProofsErrorKind::Verifier => f.write_str(
                "expected `# verifier: flux <commit>`, the commit as 40 or 64 lowercase hex \
                 digits",
            ),
            ProofsErrorKind::Settings => f.write_str(
                "expected `# settings: ` and the settings, `name` or `name=value`, sorted by \
                 name, each once, separated by `, `",
            ),
            ProofsErrorKind::PointerWidth => {
                f.write_str("expected `# pointer width: ` and 16, 32 or 64")
            }
            ProofsErrorKind::NotAnEntry => f.write_str(
                "not an entry, `path = verified`, `path = verified, requires` or `path = \
                 trusted`, then `  # fp ` and 16 hex digits",
            ),
            ProofsErrorKind::NotSorted => f.write_str("entries must be sorted by path"),
            ProofsErrorKind::Repeated(path) => write!(f, "a second entry for `{path}`"),
        }
    }
}

impl std::error::Error for ProofsError {}

/// Whether `name` is a setting's name or value: lowercase letters, digits,
/// `-` and `_`, not empty.
fn is_word(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl ProofsFile {
    /// The file's name, `<crate>.<kind>.proofs`.
    pub fn file_name(&self) -> String {
        proofs_file_name(&self.crate_name, &self.kind)
    }

    /// The entry for `path`, if there is one.
    pub fn entry(&self, path: &str) -> Option<&ProofEntry> {
        self.entries
            .binary_search_by(|entry| entry.path.as_str().cmp(path))
            .ok()
            .map(|index| &self.entries[index])
    }

    /// The file's text: the header's four lines, then one line per entry,
    /// sorted by path (the first of two entries for one path is kept).
    /// Ends with a newline. What `cargo warrant prove` writes.
    pub fn render(&self) -> String {
        let mut entries: Vec<&ProofEntry> = self.entries.iter().collect();
        entries.sort();
        entries.dedup_by(|a, b| a.path == b.path);
        let mut settings = self.header.settings.clone();
        settings.sort();
        let settings = if settings.is_empty() {
            String::new()
        } else {
            format!(" {}", settings.join(", "))
        };
        let mut text = format!(
            "# warrant proofs v{PROOFS_VERSION}: crate `{}` ({}){HEADER_END}\n\
             # verifier: {} {}\n\
             # settings:{settings}\n\
             # pointer width: {}\n",
            self.crate_name,
            self.kind,
            self.header.verifier,
            self.header.commit,
            self.header.pointer_width
        );
        for entry in entries {
            text.push_str(&entry.to_string());
            text.push('\n');
        }
        text
    }

    /// Reads a proofs file as [`ProofsFile::render`] writes it. Anything
    /// else is an error, with its line: a header out of order, settings not
    /// sorted, entries not sorted or repeated.
    pub fn parse(text: &str) -> Result<ProofsFile, ProofsError> {
        let mut lines = text.lines().enumerate().map(|(i, line)| (i + 1, line));
        let error = |line, kind| ProofsError { line, kind };
        let (_, first) = lines.next().ok_or(error(1, ProofsErrorKind::NotAHeader))?;
        let (crate_name, kind) = parse_first_line(first)?;

        let (number, line) = lines.next().unwrap_or((2, ""));
        let (verifier, commit) = line
            .strip_prefix("# verifier: ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(name, commit)| Some((Verifier::from_name(name)?, commit)))
            .filter(|(_, commit)| is_commit(commit))
            .ok_or(error(number, ProofsErrorKind::Verifier))?;

        let (number, line) = lines.next().unwrap_or((3, ""));
        let settings: Vec<String> = match line.strip_prefix("# settings:") {
            Some("") => Vec::new(),
            Some(rest) => {
                let list = rest
                    .strip_prefix(' ')
                    .ok_or(error(number, ProofsErrorKind::Settings))?;
                list.split(", ").map(str::to_owned).collect()
            }
            None => return Err(error(number, ProofsErrorKind::Settings)),
        };
        let names: Vec<&str> = settings
            .iter()
            .map(|s| s.split_once('=').map_or(s.as_str(), |(name, _)| name))
            .collect();
        let well_formed = settings
            .iter()
            .all(|setting| match setting.split_once('=') {
                Some((name, value)) => is_word(name) && is_word(value),
                None => is_word(setting),
            });
        if !well_formed || names.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(error(number, ProofsErrorKind::Settings));
        }

        let (number, line) = lines.next().unwrap_or((4, ""));
        let pointer_width = line
            .strip_prefix("# pointer width: ")
            .and_then(|width| width.parse::<u32>().ok())
            .filter(|width| matches!(width, 16 | 32 | 64))
            .ok_or(error(number, ProofsErrorKind::PointerWidth))?;

        let mut entries: Vec<ProofEntry> = Vec::new();
        for (number, line) in lines {
            let entry = parse_entry(line).ok_or(error(number, ProofsErrorKind::NotAnEntry))?;
            if let Some(last) = entries.last() {
                if last.path == entry.path {
                    return Err(error(number, ProofsErrorKind::Repeated(entry.path)));
                }
                if last.path > entry.path {
                    return Err(error(number, ProofsErrorKind::NotSorted));
                }
            }
            entries.push(entry);
        }
        Ok(ProofsFile {
            crate_name,
            kind,
            header: ProofsHeader {
                verifier,
                commit: commit.to_owned(),
                settings,
                pointer_width,
            },
            entries,
        })
    }
}

/// Reads ``# warrant proofs v1: crate `fx` (lib). Written by cargo warrant
/// prove; do not edit.`` as `(crate, kind)`; the version is checked first.
fn parse_first_line(line: &str) -> Result<(String, String), ProofsError> {
    let error = |kind| ProofsError { line: 1, kind };
    let (version, rest) = line
        .strip_prefix("# warrant proofs v")
        .and_then(|rest| rest.split_once(':'))
        .filter(|(version, _)| !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|(version, rest)| Some((version.parse::<u32>().ok()?, rest)))
        .ok_or(error(ProofsErrorKind::NotAHeader))?;
    if version != PROOFS_VERSION {
        return Err(error(ProofsErrorKind::Version(version)));
    }
    let (crate_name, kind) = rest
        .strip_prefix(" crate `")
        .and_then(|rest| rest.split_once("` ("))
        .and_then(|(name, rest)| Some((name, rest.strip_suffix(HEADER_END)?)))
        .and_then(|(name, rest)| Some((name, rest.strip_suffix(')')?)))
        .filter(|(name, kind)| {
            !name.is_empty() && !name.contains('`') && matches!(*kind, "lib" | "bin")
        })
        .ok_or(error(ProofsErrorKind::NotAHeader))?;
    Ok((crate_name.to_owned(), kind.to_owned()))
}

/// Reads an entry's line, `path = verdict  # fp <hex>`.
fn parse_entry(line: &str) -> Option<ProofEntry> {
    let (body, fingerprint) = line.split_once(FP_MARK)?;
    let (path, verdict) = body.rsplit_once(" = ")?;
    if path.is_empty() || path.contains("  #") {
        return None;
    }
    Some(ProofEntry {
        path: path.to_owned(),
        verdict: Verdict::parse(verdict)?,
        fingerprint: Digest::parse(fingerprint)
            .filter(|digest| digest.to_string() == fingerprint)?,
    })
}

/// `path`, a function of crate `krate` as rustc prints it from another
/// crate (`fx::lut::read`, `<fx::Q8 as std::ops::Mul>::mul`), as `krate`
/// prints it itself, the way its snapshot and proofs files have it
/// (`lut::read`, `<Q8 as std::ops::Mul>::mul`): `krate::` removed wherever
/// it starts a path, that is, at the start or after a character that can't
/// be part of a path (`<`, a space, `(`, `[`, `&`, `*`, `,`).
pub fn local_path(path: &str, krate: &str) -> String {
    let prefix = format!("{krate}::");
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    let mut at_start = true;
    while !rest.is_empty() {
        if at_start && let Some(after) = rest.strip_prefix(&prefix) {
            rest = after;
            continue;
        }
        let c = rest.chars().next().expect("not empty");
        at_start = !(c.is_alphanumeric() || c == '_' || c == ':');
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sample() -> ProofsFile {
        ProofsFile {
            crate_name: "fx".to_owned(),
            kind: "lib".to_owned(),
            header: ProofsHeader {
                verifier: Verifier::Flux,
                commit: COMMIT.to_owned(),
                settings: vec!["no-panic".to_owned(), "check-overflow=strict".to_owned()],
                pointer_width: 64,
            },
            entries: vec![
                ProofEntry {
                    path: "raw::read_table".to_owned(),
                    verdict: Verdict::Trusted,
                    fingerprint: Digest(0x0a1b_2c3d_4e5f_6071),
                },
                ProofEntry {
                    path: "mul_fx".to_owned(),
                    verdict: Verdict::Requires,
                    fingerprint: Digest(0x6561_cdd6_d92b_0638),
                },
                ProofEntry {
                    path: "lerp".to_owned(),
                    verdict: Verdict::Verified,
                    fingerprint: Digest(0x1f2e_3d4c_5b6a_7980),
                },
            ],
        }
    }

    const SAMPLE: &str = "\
# warrant proofs v1: crate `fx` (lib). Written by cargo warrant prove; do not edit.
# verifier: flux 0123456789abcdef0123456789abcdef01234567
# settings: check-overflow=strict, no-panic
# pointer width: 64
lerp = verified  # fp 1f2e3d4c5b6a7980
mul_fx = verified, requires  # fp 6561cdd6d92b0638
raw::read_table = trusted  # fp 0a1b2c3d4e5f6071
";

    #[test]
    fn renders_sorted_and_reads_back() {
        let file = sample();
        assert_eq!(file.render(), SAMPLE);
        assert_eq!(file.file_name(), "fx.lib.proofs");
        let read = ProofsFile::parse(SAMPLE).unwrap();
        assert_eq!(read.render(), SAMPLE);
        assert_eq!(read.header.settings, ["check-overflow=strict", "no-panic"]);
        assert_eq!(read.entry("mul_fx").unwrap().verdict, Verdict::Requires);
        assert_eq!(read.entry("lerp").unwrap().verdict, Verdict::Verified);
        assert!(read.entry("gone").is_none());
        assert!(Verdict::Requires.is_proof() && !Verdict::Trusted.is_proof());
    }

    #[test]
    fn no_settings_and_no_entries() {
        let mut file = sample();
        file.header.settings.clear();
        file.entries.clear();
        let text = file.render();
        assert!(text.contains("\n# settings:\n"), "{text}");
        assert_eq!(ProofsFile::parse(&text).unwrap(), file);
    }

    #[test]
    fn rejects_what_render_does_not_write() {
        let error = |text: &str| ProofsFile::parse(text).unwrap_err();
        let replace = |from: &str, to: &str| SAMPLE.replacen(from, to, 1);
        assert_eq!(error("").kind, ProofsErrorKind::NotAHeader);
        assert_eq!(
            error(&replace("proofs v1", "proofs v2")).kind,
            ProofsErrorKind::Version(2)
        );
        assert_eq!(
            error(&replace("(lib)", "(example)")).kind,
            ProofsErrorKind::NotAHeader
        );
        let short = replace(COMMIT, "0123456");
        assert_eq!(error(&short).line, 2);
        assert_eq!(
            error(&replace("flux ", "kani ")).kind,
            ProofsErrorKind::Verifier
        );
        assert_eq!(
            error(&replace(
                "check-overflow=strict, no-panic",
                "no-panic, check-overflow=strict"
            ))
            .kind,
            ProofsErrorKind::Settings
        );
        assert_eq!(
            error(&replace(
                "check-overflow=strict, no-panic",
                "no-panic, no-panic"
            ))
            .kind,
            ProofsErrorKind::Settings
        );
        assert_eq!(
            error(&replace("check-overflow=strict", "Check=x")).kind,
            ProofsErrorKind::Settings
        );
        assert_eq!(
            error(&replace("width: 64", "width: 48")).kind,
            ProofsErrorKind::PointerWidth
        );
        let bad = error(&replace("= verified  #", "= proven  #"));
        assert_eq!((bad.line, bad.kind), (5, ProofsErrorKind::NotAnEntry));
        assert_eq!(
            error(&replace("fp 1f2e3d4c5b6a7980", "fp 1F2E3D4C5B6A7980")).kind,
            ProofsErrorKind::NotAnEntry
        );
        assert_eq!(
            error(&replace("lerp", "zz")).kind,
            ProofsErrorKind::NotSorted
        );
        assert_eq!(
            error(&replace("mul_fx", "lerp")).kind,
            ProofsErrorKind::Repeated("lerp".to_owned())
        );
        assert_eq!(
            error(&replace("lerp", "")).kind,
            ProofsErrorKind::NotAnEntry
        );
        // The message names the line and what is expected.
        assert_eq!(
            error(&replace("width: 64", "width: 48")).to_string(),
            "line 4: expected `# pointer width: ` and 16, 32 or 64"
        );
    }

    #[test]
    fn weaker_settings() {
        let header = |settings: &[&str], width| ProofsHeader {
            verifier: Verifier::Flux,
            commit: COMMIT.to_owned(),
            settings: settings.iter().map(|s| (*s).to_owned()).collect(),
            pointer_width: width,
        };
        let base = header(&["check-overflow=strict", "no-panic"], 64);
        assert!(base.weaker_than(&base).is_empty());
        // Another commit is not weaker by itself.
        let mut other = base.clone();
        other.commit = "f".repeat(40);
        assert!(other.weaker_than(&base).is_empty());
        assert_eq!(
            header(&["check-overflow=lazy", "no-panic"], 64).weaker_than(&base),
            ["setting check-overflow=strict -> check-overflow=lazy"]
        );
        // Up a known order is stronger, so not listed.
        assert!(
            base.weaker_than(&header(&["check-overflow=lazy", "no-panic"], 64))
                .is_empty()
        );
        assert_eq!(
            header(&["check-overflow=strict"], 64).weaker_than(&base),
            ["setting dropped: no-panic"]
        );
        // A setting added can't be ranked: unknown is not safe.
        assert_eq!(
            header(&["check-overflow=strict", "no-panic", "x"], 32).weaker_than(&base),
            ["setting added: x", "pointer width 64 -> 32"]
        );
        assert_eq!(
            header(&["check-overflow=fast", "no-panic"], 64).weaker_than(&base),
            ["setting check-overflow=strict -> check-overflow=fast"]
        );
    }

    #[test]
    fn local_paths() {
        assert_eq!(local_path("fx::lut::read", "fx"), "lut::read");
        assert_eq!(
            local_path("<fx::Q8 as std::ops::Mul>::mul", "fx"),
            "<Q8 as std::ops::Mul>::mul"
        );
        assert_eq!(
            local_path("<u32 as fx::Fixed>::lerp", "fx"),
            "<u32 as Fixed>::lerp"
        );
        assert_eq!(
            local_path("<fx::W<fx::Q8, &fx::Q8> as fx::T>::m", "fx"),
            "<W<Q8, &Q8> as T>::m"
        );
        // Another crate whose name ends the same is left alone.
        assert_eq!(
            local_path("<afx::Q8 as fx::T>::m", "fx"),
            "<afx::Q8 as T>::m"
        );
        assert_eq!(local_path("std::fx::f", "fx"), "std::fx::f");
    }
}
