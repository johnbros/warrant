//! The wire file (M4a, provisional; `docs/DESIGN.md`, *Milestone 4*): for
//! each version constant a `wire(version = PATH)` claim names, the
//! fingerprint of the code that writes or reads the encoding under it,
//! committed beside the claims snapshot as `<dir>/<crate>.<lib|bin>.wire`
//! in the crate that defines the constant.
//!
//! ```text
//! # warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.
//! version codec::PROTOCOL_VERSION = 3, fp 426f95157b008742
//!   roots: codec::decode_frame, codec::encode_frame
//!   fn codec::decode_frame 3f1d0c79f8891707
//!   fn codec::encode_frame 7ea474de35932e30
//!   fn types::bytes::put_u32 0a0eb511b329db7e
//!   macro codec::put 21624d3ff29c327c
//!   type types::Frame 0324c2505498e7af
//!   const codec::TAG_JOIN 4b7a3d2e29b989f0
//!   end core::<u32>::to_le_bytes
//!   package adler2 2.0.1 registry
//!   open types::Sink::write: dynamic dispatch, or a generic parameter whose type is not known, in codec::encode_save
//!   # kept from fp 0123456789abcdef
//! ```
//!
//! Every function naming one constant is a *root* of its *wire group*, and
//! the group's fingerprint is [`crate::fingerprint::Joined::closure`] over
//! all its roots, in the workspace scope, leaving out the constant itself.
//! A block lists the constant, its value and the fingerprint, the roots,
//! then what the fingerprint is computed from: the members, each with its
//! kind and own digest, in the order `fn`, `macro`, `type`, `const`,
//! `static`, each sorted by name; the written ends; the packages; the open
//! ends with why each is open and, for a call that resolved to no one
//! function, the members it is in, whose generic parameter or `dyn` value
//! left it so (#108). Items are named by their crate, then their
//! path in it (`codec::<Dir as std::clone::Clone>::clone`). A block may end
//! with `# kept from fp <hex>`: the fingerprint changed under the same
//! version and a person said the bytes did not (`cargo warrant wire
//! --keep`), or a further version constant was added with nothing raised
//! (#115), naming the fingerprint the version was first recorded with.
//! Blocks are sorted by constant and separated by a blank line.
//!
//! A group may have further version constants (#106), each named by an
//! `also = PATH` of a root's `wire(...)` claim, the union over its roots:
//! a rules version written into the header beside the layout's, or the
//! constant of another group whose bytes it embeds, which brings that
//! group's own further constants with it. The title lists them, sorted,
//! with their values: `version codec::FORMAT = 1 (also codec::RULES = 7,
//! codec::STATE = 2), fp ...`. Like the group's own constant, they are
//! left out of its fingerprint, and raising one of them is a bump. A file
//! with such a title is format v2, so that a reader of v1 refuses it
//! rather than misread it; a file with none is still written as v1, and
//! both are read.
//!
//! From M4b, a file may end with *evidence lines*, one for each
//! `roundtrip(PATH)` or `canonical(PATH)` claim on an encoder of the crate
//! (the file is then the encoder crate's, whether or not it defines a
//! version constant), after a blank line if there are blocks, sorted by
//! encoder, then decoder, then property (`roundtrip` first):
//!
//! ```text
//! roundtrip codec::encode_frame -> codec::decode_frame: tested by `codec::tests::listed`, `frames::roundtrip_frames`
//! canonical codec::encode_frame -> codec::decode_frame: not tested
//! ```
//!
//! A claim is *tested* when a test of the workspace runs
//! `warrant_testing::roundtrip` or `warrant_testing::canonical` with
//! closures that reach both functions (the facts' `tested` records); the
//! tests are named by their crate (the test target's) and path, sorted.
//! Whether they pass is `cargo test`'s answer ([`evidence`]).
//!
//! From M4c, after those, *golden lines*, one for each golden file a test
//! links to a group, sorted by constant, then file:
//!
//! ```text
//! golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: 3 values, by `frames::golden_frames`
//! ```
//!
//! A test links a golden file to a group when it runs
//! `warrant_testing::golden` with a string literal for the file and an
//! encode closure that reaches one of the group's roots (the facts'
//! `golden` records); the file is named by its path from the workspace
//! root, with how many values it holds as `cargo warrant wire` read it
//! (`no file`, `not a golden file` when it could not), and the tests by
//! their crate and path ([`golden`]).
//!
//! Golden bytes test what an encoder writes, so after a group's golden
//! lines come its *outside lines*, one for each member, end, package and
//! open end of its block that no root a golden call covers reaches (a
//! decoder, and what only the decoder calls), in the block's order:
//!
//! ```text
//! outside golden codec::PROTOCOL_VERSION: fn codec::decode_frame
//! outside golden codec::PROTOCOL_VERSION: end core::<[_]>::first
//! ```
//!
//! A group with no golden line has none. A kept block with a golden line
//! that counts values and no outside lines is *tested* rather than
//! *asserted* ([`WireFile::level`]); `diff` counts a kept change as covered
//! when such a file is byte-identical at both revisions and every member
//! that changed is inside, at each revision that has it.
//!
//! `cargo warrant wire` writes the files ([`write`]), `cargo warrant check`
//! compares them with what the code is now ([`check`]), and `diff` and
//! `risk` read them at a revision ([`WireFile::parse`]). The text depends
//! only on the groups.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::check::Diagnostic;
use crate::facts::{CodecProperty, DefHash, Facts, Keyed};
use crate::fingerprint::{Digest, Joined, Kind, NO_CRATE, Origins, WideClosure};

/// The highest version in a wire file's first line this reader reads, and
/// the one written when a block has further version constants (#106).
pub const WIRE_VERSION: u32 = 2;

/// The version written when no block has further version constants: the
/// files M4a and M4b wrote, unchanged.
pub const WIRE_VERSION_PLAIN: u32 = 1;

/// What a wire file's name ends with, after `<crate>.<lib|bin>`.
pub const WIRE_EXTENSION: &str = "wire";

/// What a wire file's first line says after its version and crate.
const HEADER_END: &str = ". Written by cargo-warrant; do not edit.";

/// What starts a block's mark of a kept fingerprint.
const KEPT: &str = "# kept from fp ";

/// Why an open end is open, as the file says after it.
const OPEN_TRAIT: &str = "dynamic dispatch, or a generic parameter whose type is not known";
const OPEN_VALUE: &str = "a call through a function value";
const OPEN_CRATE: &str = "no version identifies its code (a path dependency outside the workspace)";

/// One version constant's group, as a block of a wire file says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The constant, by crate and path (`codec::PROTOCOL_VERSION`).
    pub constant: String,
    /// Its value, in decimal.
    pub version: String,
    /// The group's further version constants (#106), by crate and path,
    /// each with its value; sorted by name.
    pub also: Vec<(String, String)>,
    /// The group's fingerprint.
    pub fingerprint: Digest,
    /// The roots, by crate and path, sorted.
    pub roots: Vec<String>,
    /// The members: kind, name by crate and path, own digest; in file
    /// order.
    pub members: Vec<(Kind, String, Digest)>,
    /// The written ends, as the file names them, sorted.
    pub ends: Vec<String>,
    /// The packages, `<name> <version> <source>`, sorted.
    pub packages: Vec<String>,
    /// The open ends, `<name>: <why>[, in <members>]`, sorted.
    pub open: Vec<String>,
    /// The fingerprint the version was first recorded with, when a changed
    /// one was kept under it: by a person (`--keep`), or by `wire` when an
    /// `also` constant was added with nothing raised (#115).
    pub kept_from: Option<Digest>,
}

/// A wire file: the blocks of the version constants one crate defines,
/// and the evidence for the codec claims on its encoders (M4b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFile {
    /// The crate.
    pub crate_name: String,
    /// `lib` or `bin`.
    pub kind: String,
    /// Its blocks, sorted by constant.
    pub blocks: Vec<Block>,
    /// Its evidence lines, sorted by encoder, decoder, then property.
    pub evidence: Vec<Evidence>,
    /// Its golden lines (M4c), sorted by constant, then file.
    pub golden: Vec<GoldenEvidence>,
    /// Its outside lines (M4c), sorted by constant, each group's in its
    /// block's order.
    pub outside: Vec<Outside>,
}

/// One outside line (M4c): a member of a group with golden lines that no
/// root a golden call covers reaches, as [`member_lines`] names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Outside {
    /// The group's constant.
    pub constant: String,
    /// The member: `fn codec::decode_frame`, `end core::<[_]>::first`,
    /// `package adler2 2.0.1 registry`, `open types::Sink::write`.
    pub member: String,
}

impl Outside {
    /// The line, without its newline.
    pub fn render(&self) -> String {
        format!("{OUTSIDE}{}: {}", self.constant, self.member)
    }

    /// Reads a line [`Outside::render`] wrote; `None` if it is not one.
    fn parse(line: &str) -> Option<Outside> {
        let (constant, member) = line.strip_prefix(OUTSIDE)?.split_once(": ")?;
        (!constant.is_empty() && !member.is_empty() && !constant.contains(' ')).then(|| Outside {
            constant: constant.to_owned(),
            member: member.to_owned(),
        })
    }
}

/// What starts an outside line (M4c).
const OUTSIDE: &str = "outside golden ";

/// The names of a block's members, ends, packages and open ends, in its
/// order, as outside lines and `diff` name them: `fn codec::encode_frame`,
/// `end core::<u32>::to_le_bytes`, `package adler2 2.0.1 registry`, and
/// `open types::Sink::write`, an open end by its name alone (where it is
/// says which members are, and they are named themselves).
pub fn member_lines(block: &Block) -> Vec<String> {
    block
        .members
        .iter()
        .map(|(kind, name, _)| format!("{kind} {name}"))
        .chain(block.ends.iter().map(|end| format!("end {end}")))
        .chain(
            block
                .packages
                .iter()
                .map(|package| format!("package {package}")),
        )
        .chain(block.open.iter().map(|open| {
            let name = open
                .split_once(": ")
                .map_or(open.as_str(), |(name, _)| name);
            format!("open {name}")
        }))
        .collect()
}

/// What changed between two blocks for one constant, as [`member_lines`]
/// names it: `(changed, added, removed)`, a member whose own digest moved
/// changed, and the rest added or removed.
pub fn changed_members(old: &Block, new: &Block) -> (Vec<String>, Vec<String>, Vec<String>) {
    let digests = |block: &Block| -> BTreeMap<String, Option<Digest>> {
        let mut map: BTreeMap<String, Option<Digest>> = member_lines(block)
            .into_iter()
            .map(|line| (line, None))
            .collect();
        for (kind, name, digest) in &block.members {
            map.insert(format!("{kind} {name}"), Some(*digest));
        }
        map
    };
    let (was, now) = (digests(old), digests(new));
    let order = member_lines(new);
    let changed = order
        .iter()
        .filter(|line| {
            was.get(*line)
                .is_some_and(|digest| Some(digest) != now.get(*line))
        })
        .cloned()
        .collect();
    let added = order
        .iter()
        .filter(|line| !was.contains_key(*line))
        .cloned()
        .collect();
    let removed = member_lines(old)
        .into_iter()
        .filter(|line| !now.contains_key(line))
        .collect();
    (changed, added, removed)
}

/// One codec claim's evidence line (M4b): the claim, and the tests that
/// run Warrant's check over its encoder and decoder.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Evidence {
    /// The encoder, by crate and path.
    pub encoder: String,
    /// The decoder, by crate and path.
    pub decoder: String,
    /// The claim.
    pub property: CodecProperty,
    /// The tests, by their test target's crate and path, sorted; none for
    /// a claim nothing tests.
    pub tests: Vec<String>,
}

/// One golden file's line (M4c): the group whose roots a test's
/// `warrant_testing::golden` call reaches, the file, how many values it
/// holds, and the tests.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoldenEvidence {
    /// The group's version constant, by crate and path.
    pub constant: String,
    /// The golden file, by its path from the workspace root.
    pub path: String,
    /// What the file held when `cargo warrant wire` read it.
    pub values: GoldenValues,
    /// The tests, by their test target's crate and path, sorted; at least
    /// one.
    pub tests: Vec<String>,
}

/// What a golden file held when it was read (M4c).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GoldenValues {
    /// A golden file with this many values.
    Count(usize),
    /// No file at the path.
    Missing,
    /// A file that is not a golden file.
    Unread,
}

impl fmt::Display for GoldenValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GoldenValues::Count(1) => f.write_str("1 value"),
            GoldenValues::Count(count) => write!(f, "{count} values"),
            GoldenValues::Missing => f.write_str(GOLDEN_MISSING),
            GoldenValues::Unread => f.write_str(GOLDEN_UNREAD),
        }
    }
}

impl GoldenValues {
    /// Reads [`GoldenValues`]'s `Display`.
    fn parse(text: &str) -> Option<GoldenValues> {
        match text {
            GOLDEN_MISSING => Some(GoldenValues::Missing),
            GOLDEN_UNREAD => Some(GoldenValues::Unread),
            "1 value" => Some(GoldenValues::Count(1)),
            _ => {
                let count: usize = text.strip_suffix(" values")?.parse().ok()?;
                (count != 1 && count.to_string() == text[..text.len() - 7])
                    .then_some(GoldenValues::Count(count))
            }
        }
    }

    /// What a file's text says: its count of values, or that it is not a
    /// golden file; [`GoldenValues::Missing`] for `None`.
    pub fn of(text: Option<&str>) -> GoldenValues {
        match text.map(crate::golden::values) {
            None => GoldenValues::Missing,
            Some(Ok(count)) => GoldenValues::Count(count),
            Some(Err(_)) => GoldenValues::Unread,
        }
    }

    /// Whether it backs a kept fingerprint: a golden file with values.
    pub fn backs(self) -> bool {
        matches!(self, GoldenValues::Count(count) if count > 0)
    }
}

/// What a golden line says of a path with no file.
const GOLDEN_MISSING: &str = "no file";

/// What a golden line says of a file that is not a golden file.
const GOLDEN_UNREAD: &str = "not a golden file";

impl GoldenEvidence {
    /// What the line is about: ``golden codec::PROTOCOL_VERSION
    /// `codec/golden/frames.hex` ``.
    pub fn subject(&self) -> String {
        format!("golden {} `{}`", self.constant, self.path)
    }

    /// The line named in prose: `` `codec/golden/frames.hex` under
    /// `codec::PROTOCOL_VERSION` ``.
    pub fn named(&self) -> String {
        format!("`{}` under `{}`", self.path, self.constant)
    }

    /// What the file held and who checks it: ``3 values, by
    /// `frames::golden_frames` ``.
    pub fn state(&self) -> String {
        let tests: Vec<String> = self.tests.iter().map(|test| format!("`{test}`")).collect();
        format!("{}, by {}", self.values, tests.join(", "))
    }

    /// The line, without its newline.
    pub fn render(&self) -> String {
        format!("{}: {}", self.subject(), self.state())
    }

    /// The order lines are sorted in, and what identifies a line.
    fn key(&self) -> (&str, &str) {
        (&self.constant, &self.path)
    }

    /// Reads a line [`GoldenEvidence::render`] wrote; `None` if it is not
    /// one.
    fn parse(line: &str) -> Option<GoldenEvidence> {
        let rest = line.strip_prefix("golden ")?;
        let (constant, rest) = rest.split_once(" `")?;
        let (path, rest) = rest.split_once("`: ")?;
        let (values, tests) = rest.split_once(", by ")?;
        let values = GoldenValues::parse(values)?;
        let tests: Option<Vec<String>> = tests
            .split(", ")
            .map(|test| {
                let test = test.strip_prefix('`')?.strip_suffix('`')?;
                (!test.is_empty()).then(|| test.to_owned())
            })
            .collect();
        let tests = tests?;
        let mut sorted = tests.clone();
        sorted.sort();
        sorted.dedup();
        (!constant.is_empty() && is_golden_path(path) && sorted == tests).then(|| GoldenEvidence {
            constant: constant.to_owned(),
            path: path.to_owned(),
            values,
            tests,
        })
    }
}

/// Whether `path` can name a golden file in a golden line: a path from the
/// workspace root, its parts between `/`, none of them empty, `.` or `..`,
/// and no backquote.
pub fn is_golden_path(path: &str) -> bool {
    !path.contains('`')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Each file's evidence lines (M4b) and golden lines (M4c), by file name
/// (`codec.lib.wire`), as [`evidence`] and [`golden`] compute them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidences {
    /// The codec claims' evidence lines.
    pub codec: BTreeMap<String, Vec<Evidence>>,
    /// The golden lines.
    pub golden: BTreeMap<String, Vec<GoldenEvidence>>,
    /// The outside lines.
    pub outside: BTreeMap<String, Vec<Outside>>,
}

impl Evidences {
    /// None at all.
    pub fn new() -> Evidences {
        Evidences::default()
    }

    /// Whether there are no lines.
    pub fn is_empty(&self) -> bool {
        self.codec.is_empty() && self.golden.is_empty() && self.outside.is_empty()
    }

    /// The files with lines.
    fn files(&self) -> BTreeSet<&String> {
        self.codec
            .keys()
            .chain(self.golden.keys())
            .chain(self.outside.keys())
            .collect()
    }
}

impl Evidence {
    /// What the line is about: `roundtrip codec::encode_frame ->
    /// codec::decode_frame`.
    pub fn subject(&self) -> String {
        format!("{} {} -> {}", self.property, self.encoder, self.decoder)
    }

    /// Whether a test backs it.
    pub fn tested(&self) -> bool {
        !self.tests.is_empty()
    }

    /// What backs it: ``tested by `frames::roundtrip_frames` `` or `not
    /// tested`.
    pub fn state(&self) -> String {
        if self.tests.is_empty() {
            return NOT_TESTED.to_owned();
        }
        let tests: Vec<String> = self.tests.iter().map(|test| format!("`{test}`")).collect();
        format!("{TESTED_BY}{}", tests.join(", "))
    }

    /// The line, without its newline.
    pub fn render(&self) -> String {
        format!("{}: {}", self.subject(), self.state())
    }

    /// The order lines are sorted in, and what identifies a line.
    fn key(&self) -> (&str, &str, CodecProperty) {
        (&self.encoder, &self.decoder, self.property)
    }

    /// Reads a line [`Evidence::render`] wrote; `None` if it is not one.
    fn parse(line: &str) -> Option<Evidence> {
        let (property, rest) = line.split_once(' ')?;
        let property = CodecProperty::parse(property)?;
        let (subject, tests) = match rest.strip_suffix(&format!(": {NOT_TESTED}")) {
            Some(subject) => (subject, Vec::new()),
            None => {
                let (subject, tests) = rest.rsplit_once(&format!(": {TESTED_BY}"))?;
                let tests: Option<Vec<String>> = tests
                    .split(", ")
                    .map(|test| {
                        let test = test.strip_prefix('`')?.strip_suffix('`')?;
                        (!test.is_empty()).then(|| test.to_owned())
                    })
                    .collect();
                (subject, tests?)
            }
        };
        let (encoder, decoder) = subject.split_once(" -> ")?;
        if encoder.is_empty() || decoder.is_empty() {
            return None;
        }
        let mut sorted = tests.clone();
        sorted.sort();
        sorted.dedup();
        (sorted == tests).then(|| Evidence {
            encoder: encoder.to_owned(),
            decoder: decoder.to_owned(),
            property,
            tests,
        })
    }
}

/// What an evidence line says of a claim no test backs.
const NOT_TESTED: &str = "not tested";

/// What starts an evidence line's list of tests.
const TESTED_BY: &str = "tested by ";

/// Why [`WireFile::parse`] could not read a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireError {
    /// The line it is about, counted from 1.
    pub line: usize,
    /// What is wrong with it.
    pub kind: WireErrorKind,
}

/// What [`WireError`] found wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireErrorKind {
    /// The first line is not a wire file's header.
    NotAHeader,
    /// The header names a version this reader does not read.
    Version(u32),
    /// A line that is not `version <constant> = <value>[ (also <constant>
    /// = <value>, ...)], fp <hex>`.
    NotAVersion,
    /// A block whose second line is not its roots.
    NoRoots,
    /// A line in a block that is none of the lines a block has.
    NotALine,
    /// Two blocks for one constant.
    Repeated(String),
    /// A line that starts with `roundtrip` or `canonical` and is not an
    /// evidence line (M4b).
    NotEvidence,
    /// A line that starts with `golden` and is not a golden line (M4c).
    NotGolden,
    /// A line that starts with `outside golden` and is not an outside line
    /// (M4c).
    NotOutside,
    /// Two evidence lines for one claim (M4b), or golden lines for one
    /// group and file (M4c).
    RepeatedEvidence(String),
}

impl fmt::Display for WireErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireErrorKind::NotAHeader => write!(
                f,
                "not a wire file's header, which reads ``# warrant wire v{WIRE_VERSION_PLAIN}: \
                 crate `name` (lib){HEADER_END}``"
            ),
            WireErrorKind::Version(version) => write!(
                f,
                "the wire file is format v{version}, and this reader reads v{WIRE_VERSION_PLAIN} \
                 to v{WIRE_VERSION}"
            ),
            WireErrorKind::NotAVersion => f.write_str(
                "a block starts with `version <constant> = <value>, fp <16 hex digits>`, its \
                 further version constants after the value, sorted: `<value> (also <constant> = \
                 <value>, ...)`",
            ),
            WireErrorKind::NoRoots => f.write_str("a block's second line is `  roots: ...`"),
            WireErrorKind::NotALine => f.write_str(
                "not a line of a block: a member (`  <kind> <name> <digest>`), `  end`, \
                 `  package`, `  open`, or `  # kept from fp <digest>`",
            ),
            WireErrorKind::Repeated(constant) => {
                write!(f, "a second block for `{constant}`")
            }
            WireErrorKind::NotEvidence => f.write_str(
                "an evidence line reads ``<roundtrip|canonical> <encoder> -> <decoder>: tested by \
                 `<test>`, ...`` or `...: not tested`, its tests sorted",
            ),
            WireErrorKind::NotGolden => f.write_str(
                "a golden line reads ``golden <constant> `<file>`: <n> values, by `<test>`, ...``, \
                 its tests sorted, or `no file` or `not a golden file` for the count",
            ),
            WireErrorKind::NotOutside => {
                f.write_str("an outside line reads `outside golden <constant>: <member>`")
            }
            WireErrorKind::RepeatedEvidence(subject) => {
                write!(f, "a second evidence line for `{subject}`")
            }
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

impl std::error::Error for WireError {}

/// The order members are listed in: `fn`, `macro`, `type`, `const`,
/// `static`.
fn kind_rank(kind: Kind) -> u8 {
    match kind {
        Kind::Fn => 0,
        Kind::Macro => 1,
        Kind::Type => 2,
        Kind::Const => 3,
        Kind::Static => 4,
    }
}

/// An item's name in a wire file: its crate, then its path in the crate.
pub fn name(crate_name: &str, path: &str) -> String {
    format!("{crate_name}::{path}")
}

/// An end's name in a wire file: its path, which starts with its crate
/// when rustc prints it so, or its crate then its path
/// (`core::<u32>::to_le_bytes`).
fn end_name(crate_name: &str, path: &str) -> String {
    if path
        .strip_prefix(crate_name)
        .is_some_and(|rest| rest.starts_with("::"))
    {
        path.to_owned()
    } else {
        name(crate_name, path)
    }
}

/// Compares two versions as integers, written in decimal ([`crate::facts`]'s
/// `wire` record). Text that is not an integer compares as text, after
/// every integer.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let read = |text: &str| -> Option<(bool, u128)> {
        let negative = text.starts_with('-');
        let digits = text.strip_prefix('-').unwrap_or(text);
        digits.parse::<u128>().ok().map(|n| (negative && n != 0, n))
    };
    match (read(a), read(b)) {
        (Some((an, a)), Some((bn, b))) => match (an, bn) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => a.cmp(&b),
            (true, true) => b.cmp(&a),
        },
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// What a block's title holds: the constant, its value, the further
/// constants with theirs, and the fingerprint.
type Title = (String, String, Vec<(String, String)>, Digest);

impl Block {
    /// The block for a group's closure: `constant` with `version`, its
    /// further version constants `also` (#106), its `roots`' names, and
    /// what `closure` is computed from.
    pub fn of(
        constant: String,
        version: String,
        also: BTreeMap<String, String>,
        roots: BTreeSet<String>,
        closure: &WideClosure,
    ) -> Block {
        let mut members: Vec<(Kind, String, Digest)> = closure
            .members
            .iter()
            .map(|member| {
                (
                    member.kind,
                    name(&member.crate_name, &member.path),
                    member.digest,
                )
            })
            .collect();
        members.sort_by(|a, b| (kind_rank(a.0), &a.1, a.2).cmp(&(kind_rank(b.0), &b.1, b.2)));
        members.dedup();
        let ends: BTreeSet<String> = closure
            .ends
            .iter()
            .map(|(krate, path)| end_name(krate, path))
            .collect();
        let packages: BTreeSet<String> = closure
            .packages
            .iter()
            .map(|package| format!("{} {} {}", package.name, package.version, package.source))
            .collect();
        let mut open: BTreeSet<String> = closure
            .open
            .iter()
            .map(|key @ (krate, path)| {
                let why = if krate == NO_CRATE {
                    format!("{path}: {OPEN_VALUE}")
                } else {
                    format!("{}: {OPEN_TRAIT}", end_name(krate, path))
                };
                match closure.open_in.get(key) {
                    Some(members) if !members.is_empty() => format!(
                        "{why}, in {}",
                        members.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    _ => why,
                }
            })
            .collect();
        open.extend(
            closure
                .unidentified
                .iter()
                .map(|krate| format!("{krate}: {OPEN_CRATE}")),
        );
        Block {
            constant,
            version,
            also: also.into_iter().collect(),
            fingerprint: closure.fingerprint,
            roots: roots.into_iter().collect(),
            members,
            ends: ends.into_iter().collect(),
            packages: packages.into_iter().collect(),
            open: open.into_iter().collect(),
            kept_from: None,
        }
    }

    /// The block's version and its further version constants (#106):
    /// `1`, or `1 (also codec::RULES = 7, codec::STATE = 2)`.
    pub fn version_text(&self) -> String {
        if self.also.is_empty() {
            return self.version.clone();
        }
        let also: Vec<String> = self
            .also
            .iter()
            .map(|(name, value)| format!("{name} = {value}"))
            .collect();
        format!("{} (also {})", self.version, also.join(", "))
    }

    /// The block's first line: `version <constant> = <value>, fp <hex>`,
    /// with the further version constants after the value.
    pub fn title(&self) -> String {
        format!(
            "version {} = {}, fp {}",
            self.constant,
            self.version_text(),
            self.fingerprint
        )
    }

    /// Reads a line [`Block::title`] wrote: the constant, its value, the
    /// further constants and the fingerprint. `None` if it is not one, or
    /// its further constants are not sorted or repeat one.
    fn parse_title(line: &str) -> Option<Title> {
        let (constant, rest) = line.strip_prefix("version ")?.split_once(" = ")?;
        let (version, fp) = rest.rsplit_once(", fp ")?;
        let fingerprint = Digest::parse(fp)?;
        let (version, also) = match version.split_once(" (also ") {
            None => (version, Vec::new()),
            Some((version, list)) => {
                let mut rest = list.strip_suffix(')')?;
                let mut also: Vec<(String, String)> = Vec::new();
                loop {
                    let (name, after) = rest.split_once(" = ")?;
                    let (value, next) = match after.split_once(", ") {
                        Some((value, next)) => (value, Some(next)),
                        None => (after, None),
                    };
                    if name.is_empty() || !crate::facts::is_integer(value) {
                        return None;
                    }
                    if also.last().is_some_and(|(last, _)| last.as_str() >= name) {
                        return None;
                    }
                    also.push((name.to_owned(), value.to_owned()));
                    match next {
                        Some(next) => rest = next,
                        None => break,
                    }
                }
                (version, also)
            }
        };
        if constant.is_empty()
            || !crate::facts::is_integer(version)
            || also.iter().any(|(name, _)| name == constant)
        {
            return None;
        }
        Some((constant.to_owned(), version.to_owned(), also, fingerprint))
    }

    /// The block's text, each line ending in a newline.
    pub fn render(&self) -> String {
        let mut text = format!("{}\n  roots: {}\n", self.title(), self.roots.join(", "));
        for (kind, name, digest) in &self.members {
            text.push_str(&format!("  {kind} {name} {digest}\n"));
        }
        for end in &self.ends {
            text.push_str(&format!("  end {end}\n"));
        }
        for package in &self.packages {
            text.push_str(&format!("  package {package}\n"));
        }
        for open in &self.open {
            text.push_str(&format!("  open {open}\n"));
        }
        if let Some(kept) = self.kept_from {
            text.push_str(&format!("  {KEPT}{kept}\n"));
        }
        text
    }

    /// The crates the block names its roots and members by: their first
    /// segments.
    pub fn crates(&self) -> BTreeSet<&str> {
        self.roots
            .iter()
            .chain(self.members.iter().map(|(_, name, _)| name))
            .filter_map(|name| name.split("::").next())
            .collect()
    }
}

/// What moved between two blocks for one constant, each line completing
/// nothing: `changed: fn codec::encode_frame`, `added: fn types::be::put_u32`,
/// `end removed: core::<u32>::to_le_bytes`. The members whose own digest
/// moved, then those added or removed (which is how a retargeted `use`
/// shows), then the roots, ends, packages and open ends added or removed.
pub fn moved(old: &Block, new: &Block) -> Vec<String> {
    let mut lines = Vec::new();
    let members = |block: &Block| -> BTreeMap<(u8, String, Kind), Digest> {
        block
            .members
            .iter()
            .map(|(kind, name, digest)| ((kind_rank(*kind), name.clone(), *kind), *digest))
            .collect()
    };
    let (was, now) = (members(old), members(new));
    for (key, digest) in &now {
        if was.get(key).is_some_and(|old| old != digest) {
            lines.push(format!("changed: {} {}", key.2, key.1));
        }
    }
    for key in now.keys().filter(|key| !was.contains_key(*key)) {
        lines.push(format!("added: {} {}", key.2, key.1));
    }
    for key in was.keys().filter(|key| !now.contains_key(*key)) {
        lines.push(format!("removed: {} {}", key.2, key.1));
    }
    let mut sets = |what: &str, old: &[String], new: &[String]| {
        let (old, new): (BTreeSet<&String>, BTreeSet<&String>) =
            (old.iter().collect(), new.iter().collect());
        for added in new.difference(&old) {
            lines.push(format!("{what} added: {added}"));
        }
        for removed in old.difference(&new) {
            lines.push(format!("{what} removed: {removed}"));
        }
    };
    sets("root", &old.roots, &new.roots);
    sets("end", &old.ends, &new.ends);
    sets("package", &old.packages, &new.packages);
    // Open ends by name and reason, the `, in ...` note left out (#114):
    // one whose note alone changed is neither added nor removed, and gets
    // a line of its own.
    let open = |block: &Block| -> BTreeMap<String, (String, Option<String>)> {
        block
            .open
            .iter()
            .map(|line| {
                let (end, members) = open_parts(line);
                (end.to_owned(), (line.clone(), members.map(str::to_owned)))
            })
            .collect()
    };
    let (was, now) = (open(old), open(new));
    for (end, (line, _)) in &now {
        if !was.contains_key(end) {
            lines.push(format!("open end added: {line}"));
        }
    }
    for (end, (line, _)) in &was {
        if !now.contains_key(end) {
            lines.push(format!("open end removed: {line}"));
        }
    }
    for (end, (_, members)) in &now {
        let Some((_, before)) = was.get(end) else {
            continue;
        };
        if before == members {
            continue;
        }
        lines.push(match (before, members) {
            (None, Some(members)) => format!("open end {end}, now in {members}"),
            (Some(before), Some(members)) => {
                format!("open end {end}, now in {members} (was in {before})")
            }
            (Some(before), None) => {
                format!("open end {end}, now in no member it names (was in {before})")
            }
            (None, None) => unreachable!("the notes differ"),
        });
    }
    lines
}

/// An open end's line, `<name>: <why>[, in <members>]`, split into the
/// end and its reason, and the members the note names (#108), if any.
/// The note is not hashed, so `diff` compares open ends without it (#114).
pub fn open_parts(line: &str) -> (&str, Option<&str>) {
    for why in [OPEN_TRAIT, OPEN_VALUE, OPEN_CRATE] {
        let end = format!(": {why}");
        if line.ends_with(&end) {
            return (line, None);
        }
        if let Some(at) = line.find(&format!("{end}, in ")) {
            let split = at + end.len();
            return (&line[..split], Some(&line[split + ", in ".len()..]));
        }
    }
    // A reason this tool does not write (a file written by hand): the
    // last note.
    match line.rfind(", in ") {
        Some(at) => (&line[..at], Some(&line[at + ", in ".len()..])),
        None => (line, None),
    }
}

impl WireFile {
    /// The file's name, `<crate>.<kind>.wire`.
    pub fn file_name(crate_name: &str, kind: &str) -> String {
        format!("{crate_name}.{kind}.{WIRE_EXTENSION}")
    }

    /// The file's text: the header, then each block, with a blank line
    /// between blocks, then the evidence lines (M4b) and the golden lines
    /// (M4c), after a blank line if there are blocks. Ends with a newline.
    pub fn render(&self) -> String {
        let version = if self.blocks.iter().any(|block| !block.also.is_empty()) {
            WIRE_VERSION
        } else {
            WIRE_VERSION_PLAIN
        };
        let mut text = format!(
            "# warrant wire v{version}: crate `{}` ({}){HEADER_END}\n",
            self.crate_name, self.kind
        );
        for (index, block) in self.blocks.iter().enumerate() {
            if index > 0 {
                text.push('\n');
            }
            text.push_str(&block.render());
        }
        if !self.blocks.is_empty()
            && !(self.evidence.is_empty() && self.golden.is_empty() && self.outside.is_empty())
        {
            text.push('\n');
        }
        for evidence in &self.evidence {
            text.push_str(&evidence.render());
            text.push('\n');
        }
        for golden in &self.golden {
            text.push_str(&golden.render());
            text.push('\n');
        }
        for outside in &self.outside {
            text.push_str(&outside.render());
            text.push('\n');
        }
        text
    }

    /// Reads a file [`WireFile::render`] wrote.
    pub fn parse(text: &str) -> Result<WireFile, WireError> {
        let error = |line: usize, kind: WireErrorKind| WireError { line, kind };
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line));
        let (_, header) = lines
            .next()
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        let (version, rest) = header
            .strip_prefix("# warrant wire v")
            .and_then(|rest| rest.split_once(':'))
            .and_then(|(version, rest)| Some((version.parse::<u32>().ok()?, rest)))
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        if !(WIRE_VERSION_PLAIN..=WIRE_VERSION).contains(&version) {
            return Err(error(1, WireErrorKind::Version(version)));
        }
        let (crate_name, kind) = rest
            .strip_prefix(" crate `")
            .and_then(|rest| rest.strip_suffix(HEADER_END))
            .and_then(|rest| rest.split_once("` ("))
            .and_then(|(crate_name, kind)| Some((crate_name, kind.strip_suffix(')')?)))
            .filter(|(crate_name, kind)| !crate_name.is_empty() && matches!(*kind, "lib" | "bin"))
            .ok_or_else(|| error(1, WireErrorKind::NotAHeader))?;
        let mut file = WireFile {
            crate_name: crate_name.to_owned(),
            kind: kind.to_owned(),
            blocks: Vec::new(),
            evidence: Vec::new(),
            golden: Vec::new(),
            outside: Vec::new(),
        };
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut lines = lines.peekable();
        while let Some((number, line)) = lines.next() {
            if line.is_empty() {
                continue;
            }
            if line.starts_with("roundtrip ") || line.starts_with("canonical ") {
                let evidence = Evidence::parse(line)
                    .ok_or_else(|| error(number, WireErrorKind::NotEvidence))?;
                if file.evidence.iter().any(|e| e.key() == evidence.key()) {
                    return Err(error(
                        number,
                        WireErrorKind::RepeatedEvidence(evidence.subject()),
                    ));
                }
                file.evidence.push(evidence);
                continue;
            }
            if line.starts_with("golden ") {
                let golden = GoldenEvidence::parse(line)
                    .ok_or_else(|| error(number, WireErrorKind::NotGolden))?;
                if file.golden.iter().any(|g| g.key() == golden.key()) {
                    return Err(error(
                        number,
                        WireErrorKind::RepeatedEvidence(golden.subject()),
                    ));
                }
                file.golden.push(golden);
                continue;
            }
            if line.starts_with(OUTSIDE) {
                let outside =
                    Outside::parse(line).ok_or_else(|| error(number, WireErrorKind::NotOutside))?;
                if file.outside.contains(&outside) {
                    return Err(error(
                        number,
                        WireErrorKind::RepeatedEvidence(outside.render()),
                    ));
                }
                file.outside.push(outside);
                continue;
            }
            let (constant, version, also, fingerprint) = Block::parse_title(line)
                .ok_or_else(|| error(number, WireErrorKind::NotAVersion))?;
            if !seen.insert(constant.clone()) {
                return Err(error(number, WireErrorKind::Repeated(constant)));
            }
            let (number, roots) = lines
                .next()
                .and_then(|(number, line)| Some((number, line.strip_prefix("  roots: ")?)))
                .ok_or_else(|| error(number + 1, WireErrorKind::NoRoots))?;
            if roots.is_empty() {
                return Err(error(number, WireErrorKind::NoRoots));
            }
            let mut block = Block {
                constant,
                version,
                also,
                fingerprint,
                roots: roots.split(", ").map(str::to_owned).collect(),
                members: Vec::new(),
                ends: Vec::new(),
                packages: Vec::new(),
                open: Vec::new(),
                kept_from: None,
            };
            while let Some(&(number, line)) = lines.peek() {
                let Some(body) = line.strip_prefix("  ") else {
                    break;
                };
                lines.next();
                let bad = || error(number, WireErrorKind::NotALine);
                if block.kept_from.is_some() {
                    return Err(bad());
                }
                if let Some(kept) = body.strip_prefix(KEPT) {
                    block.kept_from = Some(Digest::parse(kept).ok_or_else(bad)?);
                } else if let Some(end) = body.strip_prefix("end ") {
                    block.ends.push(end.to_owned());
                } else if let Some(package) = body.strip_prefix("package ") {
                    block.packages.push(package.to_owned());
                } else if let Some(open) = body.strip_prefix("open ") {
                    block.open.push(open.to_owned());
                } else {
                    let (kind, rest) = body.split_once(' ').ok_or_else(bad)?;
                    let kind = Kind::parse(kind).ok_or_else(bad)?;
                    let (name, digest) = rest.rsplit_once(' ').ok_or_else(bad)?;
                    let digest = Digest::parse(digest).ok_or_else(bad)?;
                    if name.is_empty() {
                        return Err(bad());
                    }
                    block.members.push((kind, name.to_owned(), digest));
                }
            }
            file.blocks.push(block);
        }
        file.blocks.sort_by(|a, b| a.constant.cmp(&b.constant));
        file.evidence.sort_by(|a, b| a.key().cmp(&b.key()));
        file.golden.sort_by(|a, b| a.key().cmp(&b.key()));
        file.outside.sort_by(|a, b| a.constant.cmp(&b.constant));
        Ok(file)
    }

    /// The block for `constant`, if the file has one.
    pub fn block(&self, constant: &str) -> Option<&Block> {
        self.blocks.iter().find(|block| block.constant == constant)
    }

    /// The golden lines of `constant`'s group (M4c).
    pub fn golden_of(&self, constant: &str) -> Vec<&GoldenEvidence> {
        self.golden
            .iter()
            .filter(|golden| golden.constant == constant)
            .collect()
    }

    /// The outside lines of `constant`'s group (M4c): the members no root
    /// a golden call covers reaches.
    pub fn outside_of(&self, constant: &str) -> Vec<&str> {
        self.outside
            .iter()
            .filter(|outside| outside.constant == constant)
            .map(|outside| outside.member.as_str())
            .collect()
    }

    /// The level of `block`, one of this file's, in the risk map: a kept
    /// block with a golden line that counts values and no outside lines is
    /// *tested* (M4c): the map does not know which members the keep
    /// changed, so golden bytes must reach them all. Otherwise as
    /// [`Block::level`] says.
    pub fn level(&self, block: &Block) -> Level {
        if block.kept_from.is_some()
            && self
                .golden_of(&block.constant)
                .iter()
                .any(|golden| golden.values.backs())
            && self.outside_of(&block.constant).is_empty()
        {
            Level::Tested
        } else {
            block.level()
        }
    }
}

/// One wire group, computed from the facts of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The version constant's hash.
    pub hash: DefHash,
    /// Its crate.
    pub crate_name: String,
    /// The wire file of the crate that defines it, `<crate>.<kind>.wire`;
    /// `None` when it is no item of a unit of the run (a constant of a
    /// crate outside the workspace).
    pub file: Option<String>,
    /// The block the file should hold.
    pub block: Block,
    /// What each root reaches on its own (M4c), as [`member_lines`] names
    /// it: by the root's hash.
    pub reach: BTreeMap<DefHash, BTreeSet<String>>,
    /// The members whose text holds a `cfg` (#124), as [`member_lines`]
    /// names them.
    pub cfg: BTreeSet<String>,
}

/// The wire groups of a run's units, by constant: every root naming one
/// constant, with the fingerprint over all of them in the workspace scope,
/// `origins` saying what the crates of its ends are. Each group's further
/// version constants (#106) are the union of those its roots name with
/// `also`, with, for each that is another group's constant, that group's
/// own, transitively: naming the format a group embeds brings every number
/// that versions it. They are left out of the fingerprint, as the group's
/// own constant is. Sorted by constant.
pub fn groups(units: &[Facts], origins: &Origins) -> Vec<Group> {
    let joined = Joined::new(units);
    struct Found<'a> {
        crate_name: &'a str,
        path: &'a str,
        value: &'a str,
        roots: BTreeSet<DefHash>,
    }
    let mut found: BTreeMap<DefHash, Found> = BTreeMap::new();
    for unit in units {
        for root in &unit.wire {
            found
                .entry(root.constant)
                .or_insert_with(|| Found {
                    crate_name: &root.crate_name,
                    path: &root.path,
                    value: &root.value,
                    roots: BTreeSet::new(),
                })
                .roots
                .insert(root.root);
        }
    }
    // Each constant named, by hash: its name as its own unit names it, if
    // it is an item of one (another crate may print a path through a
    // re-export), and its value.
    let mut constants: BTreeMap<DefHash, (String, String)> = BTreeMap::new();
    let records = units
        .iter()
        .flat_map(|unit| unit.wire.iter().chain(&unit.also));
    for record in records {
        constants.entry(record.constant).or_insert_with(|| {
            let (krate, path) = joined
                .item(record.constant)
                .map(|(krate, item)| (krate, item.path.as_str()))
                .unwrap_or((&record.crate_name, &record.path));
            (name(krate, path), record.value.clone())
        });
    }
    // The constants each root names with `also`.
    let mut also_of_root: BTreeMap<DefHash, BTreeSet<DefHash>> = BTreeMap::new();
    for unit in units {
        for also in &unit.also {
            also_of_root
                .entry(also.root)
                .or_default()
                .insert(also.constant);
        }
    }
    // Each group's own `also` constants, the union over its roots.
    let direct: BTreeMap<DefHash, BTreeSet<DefHash>> = found
        .iter()
        .map(|(hash, found)| {
            let also: BTreeSet<DefHash> = found
                .roots
                .iter()
                .filter_map(|root| also_of_root.get(root))
                .flatten()
                .copied()
                .filter(|also| also != hash)
                .collect();
            (*hash, also)
        })
        .collect();
    let mut groups: Vec<Group> = found
        .iter()
        .map(|(&hash, found)| {
            // With the constants of each group named, transitively.
            let mut also: BTreeSet<DefHash> = BTreeSet::new();
            let mut work: Vec<DefHash> = direct[&hash].iter().copied().collect();
            while let Some(next) = work.pop() {
                if next == hash || !also.insert(next) {
                    continue;
                }
                if let Some(more) = direct.get(&next) {
                    work.extend(more.iter().copied());
                }
            }
            let mut left_out = also.clone();
            left_out.insert(hash);
            let roots: Vec<DefHash> = found.roots.iter().copied().collect();
            let closure = joined.closure(&roots, &left_out, origins);
            let names: BTreeSet<String> = roots
                .iter()
                .filter_map(|root| joined.item(*root))
                .map(|(krate, item)| name(krate, &item.path))
                .collect();
            // The constant's own unit: the library, if the crate has both.
            let file = units
                .iter()
                .filter(|unit| unit.items.iter().any(|item| item.hash == hash))
                .map(|unit| (unit.kind != "lib", &unit.crate_name, &unit.kind))
                .min()
                .map(|(_, krate, kind)| WireFile::file_name(krate, kind));
            let (crate_name, path) = joined
                .item(hash)
                .map(|(krate, item)| (krate, item.path.as_str()))
                .unwrap_or((found.crate_name, found.path));
            let also: BTreeMap<String, String> = also
                .iter()
                .filter_map(|also| constants.get(also).cloned())
                .collect();
            // Each root's own reach, for the outside lines (M4c).
            let reach: BTreeMap<DefHash, BTreeSet<String>> = roots
                .iter()
                .map(|root| {
                    let alone = joined.closure(&[*root], &left_out, origins);
                    let block = Block::of(
                        String::new(),
                        String::new(),
                        BTreeMap::new(),
                        BTreeSet::new(),
                        &alone,
                    );
                    (*root, member_lines(&block).into_iter().collect())
                })
                .collect();
            Group {
                hash,
                crate_name: crate_name.to_owned(),
                file,
                block: Block::of(
                    name(crate_name, path),
                    found.value.to_owned(),
                    also,
                    names,
                    &closure,
                ),
                reach,
                cfg: closure
                    .members
                    .iter()
                    .filter(|member| member.cfg)
                    .map(|member| {
                        format!("{} {}", member.kind, name(&member.crate_name, &member.path))
                    })
                    .collect(),
            }
        })
        .collect();
    groups.sort_by(|a, b| a.block.constant.cmp(&b.block.constant));
    groups
}

/// The evidence lines of a run (M4b): for each `codec` record of `units`
/// (the run's units, not test units), the claim, with the tests of
/// `tests` (the test units of the run's test pass) whose `tested` records
/// name its property, its encoder and its decoder by crate and key. Each in
/// the wire file of the encoder's unit. The encoder is named by its unit's
/// path for it, the decoder by its own unit's when it is an item of one
/// (another crate may print its path through a re-export), and each test
/// by its test target's crate and its path there.
pub fn evidence(units: &[Facts], tests: &[Facts]) -> Evidences {
    let mut paths: BTreeMap<DefHash, (&str, &str)> = BTreeMap::new();
    for unit in units {
        for function in &unit.functions {
            paths
                .entry(function.hash)
                .or_insert((&unit.crate_name, &function.path));
        }
    }
    let mut found: BTreeMap<String, Vec<Evidence>> = BTreeMap::new();
    for unit in units.iter().filter(|unit| unit.kind != "test") {
        for claim in &unit.codec {
            let encoder = match paths.get(&claim.encoder) {
                Some((krate, path)) => name(krate, path),
                None => claim.encoder_key.clone(),
            };
            let decoder = match paths.get(&claim.decoder) {
                Some((krate, path)) => name(krate, path),
                None => name(&claim.decoder_keyed.crate_name, &claim.decoder_path),
            };
            let by: BTreeSet<String> = tests
                .iter()
                .flat_map(|test| {
                    test.tested
                        .iter()
                        .filter(|tested| {
                            tested.property == claim.property
                                && tested.encoder.crate_name == unit.crate_name
                                && tested.encoder.key == claim.encoder_key
                                && tested.decoder == claim.decoder_keyed
                        })
                        .map(|tested| name(&test.crate_name, &tested.test))
                })
                .collect();
            found
                .entry(WireFile::file_name(&unit.crate_name, &unit.kind))
                .or_default()
                .push(Evidence {
                    encoder,
                    decoder,
                    property: claim.property,
                    tests: by.into_iter().collect(),
                });
        }
    }
    for lines in found.values_mut() {
        lines.sort_by(|a, b| a.key().cmp(&b.key()));
        lines.dedup_by(|a, b| a.key() == b.key());
    }
    Evidences {
        codec: found,
        ..Evidences::default()
    }
}

/// The golden lines of a run (M4c): for each group of `groups` and each
/// golden file the `golden` records of `tests` (the test units of the
/// run's test pass) link to one of its roots, matched by crate and key to
/// the `wire` records of `units`, the file with what `read` says it holds
/// (its path from the workspace root in, its text out, `None` if there is
/// no file) and the tests, by their test target's crate and path. Each in
/// the wire file of the group's constant; a group with no file is left
/// out (`write` refuses it). With them, each such group's outside lines:
/// what of its block no root a golden call covers reaches on its own
/// ([`Group::reach`]).
pub fn golden(
    groups: &[Group],
    units: &[Facts],
    tests: &[Facts],
    read: &dyn Fn(&str) -> Option<String>,
) -> (
    BTreeMap<String, Vec<GoldenEvidence>>,
    BTreeMap<String, Vec<Outside>>,
) {
    let mut roots: BTreeMap<Keyed, BTreeSet<(DefHash, DefHash)>> = BTreeMap::new();
    for unit in units.iter().filter(|unit| unit.kind != "test") {
        for root in &unit.wire {
            roots
                .entry(Keyed {
                    crate_name: unit.crate_name.clone(),
                    key: root.key.clone(),
                })
                .or_default()
                .insert((root.constant, root.root));
        }
    }
    let mut found: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    // The roots golden calls cover, by group.
    let mut covered: BTreeMap<DefHash, BTreeSet<DefHash>> = BTreeMap::new();
    for test in tests {
        for record in &test.golden {
            for (constant, root) in roots.get(&record.root).into_iter().flatten() {
                for group in groups.iter().filter(|group| group.hash == *constant) {
                    let Some(file) = &group.file else {
                        continue;
                    };
                    covered.entry(group.hash).or_default().insert(*root);
                    found
                        .entry((
                            file.clone(),
                            group.block.constant.clone(),
                            record.path.clone(),
                        ))
                        .or_default()
                        .insert(name(&test.crate_name, &record.test));
                }
            }
        }
    }
    let mut lines: BTreeMap<String, Vec<GoldenEvidence>> = BTreeMap::new();
    for ((file, constant, path), tests) in found {
        let values = GoldenValues::of(read(&path).as_deref());
        lines.entry(file).or_default().push(GoldenEvidence {
            constant,
            path,
            values,
            tests: tests.into_iter().collect(),
        });
    }
    let mut outside: BTreeMap<String, Vec<Outside>> = BTreeMap::new();
    for group in groups {
        let (Some(covered), Some(file)) = (covered.get(&group.hash), &group.file) else {
            continue;
        };
        let inside: BTreeSet<&String> = covered
            .iter()
            .filter_map(|root| group.reach.get(root))
            .flatten()
            .collect();
        let lines: Vec<Outside> = member_lines(&group.block)
            .into_iter()
            .filter(|member| !inside.contains(member))
            .map(|member| Outside {
                constant: group.block.constant.clone(),
                member,
            })
            .collect();
        if !lines.is_empty() {
            outside.entry(file.clone()).or_default().extend(lines);
        }
    }
    (lines, outside)
}

/// How a group's versions moved from a block a file holds to the block of
/// the code as it is (#106): its own constant and its further ones, each
/// `(name, was, is)`, lowered or raised; the further constants named now
/// and not then, or then and not now, each `(name, value)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Versioning {
    /// The constants whose value went down.
    pub lowered: Vec<(String, String, String)>,
    /// The constants whose value went up.
    pub raised: Vec<(String, String, String)>,
    /// The further constants the group names now and did not.
    pub added: Vec<(String, String)>,
    /// The further constants the group named and does not now.
    pub removed: Vec<(String, String)>,
}

impl Versioning {
    /// How `new`'s versions moved from `old`'s. The group's own constant
    /// first, then the further ones by name.
    pub fn of(old: &Block, new: &Block) -> Versioning {
        let mut versioning = Versioning::default();
        let mut compare = |name: &str, was: &str, is: &str| match compare_versions(is, was) {
            Ordering::Less => {
                versioning
                    .lowered
                    .push((name.to_owned(), was.to_owned(), is.to_owned()))
            }
            Ordering::Greater => {
                versioning
                    .raised
                    .push((name.to_owned(), was.to_owned(), is.to_owned()))
            }
            Ordering::Equal => {}
        };
        compare(&new.constant, &old.version, &new.version);
        let was: BTreeMap<&String, &String> = old.also.iter().map(|(n, v)| (n, v)).collect();
        let is: BTreeMap<&String, &String> = new.also.iter().map(|(n, v)| (n, v)).collect();
        for (name, value) in &is {
            match was.get(name) {
                Some(old) => compare(name, old, value),
                None => versioning.added.push(((*name).clone(), (*value).clone())),
            }
        }
        for (name, value) in &was {
            if !is.contains_key(name) {
                versioning.removed.push(((*name).clone(), (*value).clone()));
            }
        }
        versioning
    }

    /// Whether it counts as a bump: a constant raised, or a further one
    /// named that was not, recorded at its value.
    pub fn bumped(&self) -> bool {
        !self.raised.is_empty() || !self.added.is_empty()
    }

    /// What changed, one phrase each, in order: `version 3 -> 4`, `also
    /// codec::RULES 7 -> 8`, `also codec::RULES = 7 added`, `also
    /// codec::RULES = 7 removed`; lowered ones as raised ones. `constant`
    /// is the group's own.
    pub fn changes(&self, constant: &str) -> Vec<String> {
        let moved = |(name, was, is): &(String, String, String)| {
            if name == constant {
                format!("version {was} -> {is}")
            } else {
                format!("also {name} {was} -> {is}")
            }
        };
        self.lowered
            .iter()
            .chain(&self.raised)
            .map(moved)
            .chain(
                self.added
                    .iter()
                    .map(|(name, value)| format!("also {name} = {value} added")),
            )
            .chain(
                self.removed
                    .iter()
                    .map(|(name, value)| format!("also {name} = {value} removed")),
            )
            .collect()
    }
}

/// The error for a version lowered: the first constant of `versioning`
/// lowered, the others in notes. `constant` is the group's own; `place`
/// the file; `base` the revision compared with, if not the working tree.
fn lowered_error(
    constant: &str,
    versioning: &Versioning,
    place: &str,
    base: Option<&Base>,
) -> Diagnostic {
    let record = record_place(place, base);
    let (name, was, is) = &versioning.lowered[0];
    let whose = if name == constant {
        String::new()
    } else {
        format!(" for the group of `{constant}`")
    };
    let mut notes = vec![
        "a number that old peers or old files may already hold would be reused for another \
         encoding"
            .to_owned(),
    ];
    for (other, was, is) in &versioning.lowered[1..] {
        notes.push(format!(
            "lowered too: `{other}` is {is}, and the file records {was}"
        ));
    }
    Diagnostic {
        message: format!("`{name}` is {is}, lower than the {was} `{record}` records{whose}"),
        at: None,
        notes,
        helps: vec![match base {
            None => format!(
                "raise `{name}` above {was}; if a bump was undone, restore `{place}` from git \
                 instead"
            ),
            Some(base) => format!(
                "raise `{name}` above {was}; if `{0}` raised it since this branch left it, merge \
                 `{0}` first",
                base.rev
            ),
        }],
    }
}

/// The error for a fingerprint changed with no version raised: what moved,
/// that the text a `cfg` leaves out counts, if a member that changed holds
/// one ([`cfg_note`]), the help to bump or keep, and, when every member that changed belongs
/// to another group whose root this one reaches (#106), a help saying so
/// ([`envelope_help`]).
fn changed_error(
    old: &Block,
    new: &Block,
    place: &str,
    base: Option<&Base>,
    groups: &[Group],
    blocks: &dyn Fn(&str) -> Option<Block>,
) -> Diagnostic {
    let constant = &new.constant;
    let mut helps = bump_helps(constant, place, base);
    helps.extend(envelope_help(old, new, groups, blocks));
    let mut notes = moved(old, new);
    notes.extend(cfg_note(old, new, groups));
    let since = base.map_or(String::new(), |base| format!(" since `{}`", base.rev));
    Diagnostic {
        message: format!(
            "the code that encodes under `{constant}` changed{since} and it is still {}",
            old.version_text()
        ),
        at: None,
        notes,
        helps,
    }
}

/// When a member that changed or was added holds a `cfg` (#124), that its
/// text counts whole: the change may be in code this build leaves out.
fn cfg_note(old: &Block, new: &Block, groups: &[Group]) -> Option<String> {
    let group = groups
        .iter()
        .find(|group| group.block.constant == new.constant)?;
    let (changed, added, _) = changed_members(old, new);
    let holding: Vec<String> = changed
        .iter()
        .chain(&added)
        .filter(|member| group.cfg.contains(*member))
        .map(|member| format!("`{member}`"))
        .collect();
    let holds = match holding.len() {
        0 => return None,
        1 => "holds",
        _ => "hold",
    };
    Some(format!(
        "{} {holds} a `cfg`: the code it leaves out of this build counts too, since a build \
         with it may write other bytes under the same version",
        holding.join(", ")
    ))
}

/// When every member of a group that moved from `old` to `new` (changed,
/// added or removed) also belongs to another group whose roots it reaches,
/// which is how a format that embeds another's bytes looks (an envelope
/// calling the inner format's encoder), a help naming each such group:
/// that its bump would count for this group, if this one names its
/// constant with `also`, or that this one could (#106). A member belongs
/// to a group when the group lists it now or in its file (`blocks`, by
/// constant), or it is one of the group's version constants. A helper
/// two groups share is no reason: the other group's roots must be among
/// this one's members.
fn envelope_help(
    old: &Block,
    new: &Block,
    groups: &[Group],
    blocks: &dyn Fn(&str) -> Option<Block>,
) -> Vec<String> {
    let names = |block: &Block| -> BTreeMap<String, Digest> {
        block
            .members
            .iter()
            .map(|(_, name, digest)| (name.clone(), *digest))
            .collect()
    };
    let (was, now) = (names(old), names(new));
    let moved: BTreeSet<&String> = now
        .iter()
        .filter(|(name, digest)| was.get(*name) != Some(*digest))
        .map(|(name, _)| name)
        .chain(was.keys().filter(|name| !now.contains_key(*name)))
        .collect();
    if moved.is_empty() {
        return Vec::new();
    }
    let mut helps = Vec::new();
    for group in groups {
        let other = &group.block;
        if other.constant == new.constant || !other.roots.iter().any(|root| now.contains_key(root))
        {
            continue;
        }
        let mut holds: BTreeSet<String> = other.members.iter().map(|m| m.1.clone()).collect();
        if let Some(recorded) = blocks(&other.constant) {
            holds.extend(recorded.members.iter().map(|m| m.1.clone()));
            holds.extend(recorded.also.iter().map(|(name, _)| name.clone()));
        }
        holds.insert(other.constant.clone());
        holds.extend(other.also.iter().map(|(name, _)| name.clone()));
        if !moved.iter().all(|name| holds.contains(*name)) {
            continue;
        }
        let constant = &other.constant;
        helps.push(if new.also.iter().any(|(name, _)| name == constant) {
            format!(
                "every member that changed belongs to the group of `{constant}` too, which this \
                 group names with `also`: bump `{constant}`, and the bump counts for this group"
            )
        } else {
            format!(
                "every member that changed belongs to the group of `{constant}` too, whose roots \
                 this group reaches: if these bytes embed that format, add `also = {constant}` \
                 to this group's `wire(...)` claims, so that its bump counts for this group"
            )
        });
    }
    helps
}

/// The helps for a fingerprint changed under the same version: bump or
/// keep, and, when the record compared with is the working tree's, that a
/// version raised on a branch not merged yet need not rise again (#123).
fn bump_helps(constant: &str, place: &str, base: Option<&Base>) -> Vec<String> {
    match base {
        None => vec![
            format!(
                "bump `{constant}` and run `cargo warrant wire`, or, if the bytes really are the \
                 same (a refactor, a rename), run `cargo warrant wire --keep {constant}`; then \
                 commit `{place}`"
            ),
            format!(
                "if this branch already raised `{constant}` and is not merged yet, run `cargo \
                 warrant wire --base <rev>` instead, with the revision it will merge into (such \
                 as `origin/main`): it compares with the record committed there"
            ),
        ],
        Some(Base { rev, .. }) => vec![format!(
            "bump `{constant}` and run `cargo warrant wire --base {rev}` again, or, if the bytes \
             really are the same as at `{rev}` (a refactor, a rename), add `--keep {constant}`; \
             then commit `{place}`"
        )],
    }
}

/// The record `cargo warrant wire --base <rev>` compares with (#123): the
/// wire files committed at a revision.
#[derive(Clone, Copy, Debug)]
pub struct Base<'a> {
    /// The revision, as given.
    pub rev: &'a str,
    /// The commit it names, in full.
    pub commit: &'a str,
    /// The snapshot directory its own `dylint.toml` names.
    pub dir: &'a str,
    /// Its wire files, `(file name, text)`.
    pub files: &'a [(String, String)],
}

impl Base<'_> {
    /// What `wire` says first: the revision compared with, and its commit.
    fn heading(&self) -> String {
        let commit = self.commit.get(..12).unwrap_or(self.commit);
        let named = if self.commit.starts_with(self.rev) {
            format!("`{}`", self.rev)
        } else {
            format!("`{}` ({commit})", self.rev)
        };
        if self.files.is_empty() {
            format!("compared with {named}, which has no wire files")
        } else {
            format!("compared with the wire files committed at {named}")
        }
    }
}

/// How an error names the record at `place`, `<dir>/<file>`: with the
/// revision and its own directory, as git does, when it is a base's.
fn record_place(place: &str, base: Option<&Base>) -> String {
    match base {
        None => place.to_owned(),
        Some(base) => {
            let file = place.rsplit('/').next().unwrap_or(place);
            format!("{}:{}/{file}", base.rev, base.dir)
        }
    }
}

/// What [`write`] did with one group or block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The same version and fingerprint: nothing to write.
    Unchanged,
    /// A group with no block: written.
    Added,
    /// A version raised or a further one named (#106): written, with the
    /// members as they are now. Or a further one no longer named, with the
    /// same fingerprint: written.
    Written {
        /// What changed: [`Versioning::changes`].
        changes: Vec<String>,
        /// Whether it counts as a bump ([`Versioning::bumped`]).
        bumped: bool,
    },
    /// The same version and another fingerprint, kept (`--keep`): written,
    /// marked kept from the fingerprint first recorded.
    Kept {
        /// The fingerprint the version was first recorded with.
        from: Digest,
    },
    /// A block with no group: removed.
    Removed,
    /// Not written: the reason, as an error.
    Refused(Diagnostic),
}

/// What [`write`] did with one evidence line (M4b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceOutcome {
    /// The same tests, or still none.
    Unchanged,
    /// A claim with no line: written.
    Added,
    /// Other tests: written, with what the file recorded.
    Changed {
        /// The line's state as the file recorded it.
        was: String,
    },
    /// A line with no claim: removed.
    Removed,
}

/// What [`write`] decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Written {
    /// The revision compared with, when it is not the files replaced
    /// (`--base`, #123), as [`Written`]'s text says first.
    pub base: Option<String>,
    /// The files to write, by name, with their new text, or `None` to
    /// remove one; only those that change.
    pub files: Vec<(String, Option<String>)>,
    /// What happened to each group or block: its file, its constant and
    /// version as now, and the outcome. By file, then constant.
    pub outcomes: Vec<(String, String, String, Outcome)>,
    /// What happened to each evidence line (M4b): its file, the line as
    /// now (as the file had it, when removed), and the outcome. By file,
    /// then line.
    pub evidence: Vec<(String, Evidence, EvidenceOutcome)>,
    /// What happened to each golden line (M4c), as for `evidence`.
    pub golden: Vec<(String, GoldenEvidence, EvidenceOutcome)>,
    /// The groups whose outside lines changed (M4c): file, constant, and
    /// how many there are now and were. By file, then constant.
    pub outside: Vec<(String, String, usize, usize)>,
    /// Notes: a `--keep` that kept nothing.
    pub notes: Vec<String>,
}

impl Written {
    /// Whether a group was refused.
    pub fn refused(&self) -> bool {
        self.outcomes
            .iter()
            .any(|(.., outcome)| matches!(outcome, Outcome::Refused(_)))
    }
}

/// What `cargo warrant wire` writes, against the files it is about to
/// replace (`existing`, `(file name, text)` in the snapshot directory
/// `dir`), keeping the changed fingerprints of the constants in `keep`,
/// with the evidence lines and golden lines `evidence` (M4b, M4c), which
/// are written as they are: there is nothing to refuse. Fails on a file that does not read, a
/// `keep` naming no group, or a group whose constant is no item of a unit
/// of the run (all before anything is decided).
pub fn write(
    groups: &[Group],
    evidence: &Evidences,
    existing: &[(String, String)],
    dir: &str,
    keep: &[String],
) -> Result<Written, String> {
    write_against(groups, evidence, existing, dir, keep, None)
}

/// [`write`], comparing with the record committed at a revision (`base`,
/// `cargo warrant wire --base <rev>`, #123) instead of with the files it is
/// about to replace: what is written is what `write` would write had the
/// base's files been put back first. So a version raised since the base is
/// written plainly, whatever the working tree's block says, and a mark the
/// base's own block has is kept while its version is. The files replaced
/// still say two things: a keep already recorded in them, of the
/// fingerprint as it is now under the base's version, stands without a new
/// `--keep`; and a group refused keeps its block there (the base's, if
/// there is none). One that does not read is written again.
pub fn write_against(
    groups: &[Group],
    evidence: &Evidences,
    existing: &[(String, String)],
    dir: &str,
    keep: &[String],
    base: Option<&Base>,
) -> Result<Written, String> {
    // The files compared with, and those replaced.
    let mut files: BTreeMap<String, WireFile> = BTreeMap::new();
    let (record, record_dir) = match base {
        None => (existing, dir.to_owned()),
        Some(base) => (base.files, format!("{}:{}", base.rev, base.dir)),
    };
    for (name, text) in record {
        let file =
            WireFile::parse(text).map_err(|error| format!("`{record_dir}/{name}`: {error}"))?;
        files.insert(name.clone(), file);
    }
    let replaced: BTreeMap<&String, WireFile> = existing
        .iter()
        .filter_map(|(name, text)| Some((name, WireFile::parse(text).ok()?)))
        .collect();
    for constant in keep {
        if !groups.iter().any(|group| group.block.constant == *constant) {
            let known: Vec<String> = groups
                .iter()
                .map(|group| format!("`{}`", group.block.constant))
                .collect();
            return Err(format!(
                "`--keep {constant}` names no version constant a `wire(...)` claim names; they \
                 are: {}",
                if known.is_empty() {
                    "none".to_owned()
                } else {
                    known.join(", ")
                }
            ));
        }
    }
    if let Some(group) = groups.iter().find(|group| group.file.is_none()) {
        return Err(format!(
            "the version constant `{}` is not an item of a workspace crate checked in this run, \
             so no wire file can record its group; name a constant the workspace defines",
            group.block.constant
        ));
    }
    // A constant's block, in whichever file holds it.
    let recorded = |constant: &str| -> Option<Block> {
        files
            .values()
            .find_map(|file| file.block(constant))
            .cloned()
    };
    let mut written = Written {
        base: base.map(Base::heading),
        ..Written::default()
    };
    let mut new_files: BTreeMap<String, Vec<Block>> = BTreeMap::new();
    for group in groups {
        let file = group.file.clone().expect("checked above");
        let place = format!("{dir}/{file}");
        let new = &group.block;
        let constant = new.constant.clone();
        let old = files.get(&file).and_then(|f| f.block(&constant));
        let kept = keep.contains(&constant);
        // The block the working tree holds, when another is compared with.
        let working = base.and_then(|_| replaced.get(&file)?.block(&constant));
        let refused = |old: &Block, error| {
            let block = working.unwrap_or(old);
            (block.clone(), Outcome::Refused(error))
        };
        // Whether a further constant named with nothing raised kept the
        // group's mark (#115).
        let mut carried = false;
        let (block, outcome) = match old {
            None => (new.clone(), Outcome::Added),
            Some(old) => {
                let versioning = Versioning::of(old, new);
                let written = || Outcome::Written {
                    changes: versioning.changes(&constant),
                    bumped: versioning.bumped(),
                };
                if !versioning.lowered.is_empty() {
                    refused(old, lowered_error(&constant, &versioning, &place, base))
                } else if !versioning.raised.is_empty() {
                    // A real bump: old bytes are refused from now on, and
                    // the mark goes.
                    (new.clone(), written())
                } else if versioning.bumped() {
                    // A further constant named with nothing raised (#115):
                    // a keep in all but name. The mark is carried forward,
                    // or, if the fingerprint changed, made from the one
                    // before.
                    let mut block = new.clone();
                    block.kept_from = old
                        .kept_from
                        .or((old.fingerprint != new.fingerprint).then_some(old.fingerprint));
                    let mut outcome = written();
                    if let (Some(from), Outcome::Written { changes, .. }) =
                        (block.kept_from, &mut outcome)
                    {
                        changes.push(format!("kept from fp {from}, as nothing was raised"));
                        carried = true;
                    }
                    (block, outcome)
                } else if old.fingerprint == new.fingerprint {
                    // The members are the same; keep the mark.
                    let mut block = new.clone();
                    block.kept_from = old.kept_from;
                    let outcome = if versioning.removed.is_empty() {
                        Outcome::Unchanged
                    } else {
                        written()
                    };
                    (block, outcome)
                } else {
                    let from = old.kept_from.unwrap_or(old.fingerprint);
                    let mut block = new.clone();
                    block.kept_from = Some(from);
                    // With a base, a keep made since it stands (#123).
                    if kept || working == Some(&block) {
                        (block, Outcome::Kept { from })
                    } else {
                        let error = changed_error(old, new, &place, base, groups, &recorded);
                        refused(old, error)
                    }
                }
            }
        };
        if kept && !carried && !matches!(outcome, Outcome::Kept { .. }) {
            written.notes.push(format!(
                "`--keep {constant}` kept nothing: {}",
                match &outcome {
                    Outcome::Unchanged => "its fingerprint did not change",
                    Outcome::Added => "it had no block, so it is written as it is",
                    Outcome::Written { bumped: true, .. } => {
                        "its version was bumped, so it is written as it is"
                    }
                    Outcome::Written { .. } => "its fingerprint did not change",
                    _ => "its version is lower than the one recorded",
                }
            ));
        }
        written
            .outcomes
            .push((file.clone(), constant, new.version_text(), outcome));
        new_files.entry(file).or_default().push(block);
    }
    // Blocks with no group are removed.
    for (name, file) in &files {
        for block in &file.blocks {
            let grouped = groups.iter().any(|group| {
                group.file.as_deref() == Some(name.as_str())
                    && group.block.constant == block.constant
            });
            if !grouped {
                written.outcomes.push((
                    name.clone(),
                    block.constant.clone(),
                    block.version_text(),
                    Outcome::Removed,
                ));
            }
        }
    }
    // So are those written since the base, which has none.
    if base.is_some() {
        for (name, file) in &replaced {
            for block in &file.blocks {
                if written
                    .outcomes
                    .iter()
                    .all(|(file, constant, ..)| (file, constant) != (*name, &block.constant))
                {
                    written.outcomes.push((
                        (*name).clone(),
                        block.constant.clone(),
                        block.version_text(),
                        Outcome::Removed,
                    ));
                }
            }
        }
    }
    written
        .outcomes
        .sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    // The evidence lines, as they are now, against the file's.
    let all: BTreeSet<&String> = files.keys().chain(evidence.files()).collect();
    for name in &all {
        let name = *name;
        let old: &[GoldenEvidence] = files.get(name).map_or(&[], |file| &file.golden);
        let new: &[GoldenEvidence] = evidence.golden.get(name).map_or(&[], Vec::as_slice);
        for line in new {
            let outcome = match old.iter().find(|o| o.key() == line.key()) {
                None => EvidenceOutcome::Added,
                Some(o) if o == line => EvidenceOutcome::Unchanged,
                Some(o) => EvidenceOutcome::Changed { was: o.state() },
            };
            written.golden.push((name.clone(), line.clone(), outcome));
        }
        for line in old
            .iter()
            .filter(|o| !new.iter().any(|n| n.key() == o.key()))
        {
            written
                .golden
                .push((name.clone(), line.clone(), EvidenceOutcome::Removed));
        }
    }
    written
        .golden
        .sort_by(|a, b| (&a.0, a.1.key()).cmp(&(&b.0, b.1.key())));
    for name in &all {
        let name = *name;
        let old: &[Outside] = files.get(name).map_or(&[], |file| &file.outside);
        let new: &[Outside] = evidence.outside.get(name).map_or(&[], Vec::as_slice);
        let constants: BTreeSet<&String> = old.iter().chain(new).map(|o| &o.constant).collect();
        for constant in constants {
            let of = |lines: &[Outside]| -> Vec<String> {
                lines
                    .iter()
                    .filter(|o| &o.constant == constant)
                    .map(|o| o.member.clone())
                    .collect()
            };
            let (was, now) = (of(old), of(new));
            if was != now {
                written
                    .outside
                    .push((name.clone(), constant.clone(), now.len(), was.len()));
            }
        }
    }
    for name in all {
        let old: &[Evidence] = files.get(name).map_or(&[], |file| &file.evidence);
        let new: &[Evidence] = evidence.codec.get(name).map_or(&[], Vec::as_slice);
        for line in new {
            let outcome = match old.iter().find(|o| o.key() == line.key()) {
                None => EvidenceOutcome::Added,
                Some(o) if o.tests == line.tests => EvidenceOutcome::Unchanged,
                Some(o) => EvidenceOutcome::Changed { was: o.state() },
            };
            written.evidence.push((name.clone(), line.clone(), outcome));
        }
        for line in old
            .iter()
            .filter(|o| !new.iter().any(|n| n.key() == o.key()))
        {
            written
                .evidence
                .push((name.clone(), line.clone(), EvidenceOutcome::Removed));
        }
    }
    written
        .evidence
        .sort_by(|a, b| (&a.0, a.1.key()).cmp(&(&b.0, b.1.key())));
    let names: BTreeSet<&String> = existing
        .iter()
        .map(|(name, _)| name)
        .chain(new_files.keys())
        .chain(evidence.files())
        .collect();
    for name in names {
        let blocks = new_files.get(name).cloned().unwrap_or_default();
        let lines = evidence.codec.get(name).cloned().unwrap_or_default();
        let golden = evidence.golden.get(name).cloned().unwrap_or_default();
        let outside = evidence.outside.get(name).cloned().unwrap_or_default();
        let text =
            (!blocks.is_empty() || !lines.is_empty() || !golden.is_empty() || !outside.is_empty())
                .then(|| {
                    let (crate_name, kind) = name
                        .strip_suffix(&format!(".{WIRE_EXTENSION}"))
                        .and_then(|stem| stem.rsplit_once('.'))
                        .map(|(krate, kind)| (krate.to_owned(), kind.to_owned()))
                        .unwrap_or_default();
                    let mut blocks = blocks;
                    blocks.sort_by(|a, b| a.constant.cmp(&b.constant));
                    let mut golden = golden;
                    golden.sort_by(|a, b| a.key().cmp(&b.key()));
                    WireFile {
                        crate_name,
                        kind,
                        blocks,
                        evidence: lines,
                        golden,
                        outside,
                    }
                    .render()
                });
        let was = existing
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, text)| text);
        if was != text.as_ref() {
            written.files.push((name.clone(), text));
        }
    }
    Ok(written)
}

impl fmt::Display for Written {
    /// The revision compared with, if it is not the files replaced, then
    /// one line per group or block, ``codec.lib.wire: `codec::V` = 3:
    /// unchanged``, with a refusal's error after it, then the notes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(base) = &self.base {
            writeln!(f, "{base}")?;
        }
        for (file, constant, version, outcome) in &self.outcomes {
            let what = match outcome {
                Outcome::Unchanged => "unchanged".to_owned(),
                Outcome::Added => "added".to_owned(),
                Outcome::Written { changes, .. } => format!("written, {}", changes.join(", ")),
                Outcome::Kept { from } => {
                    format!(
                        "kept under {version}: a person says the bytes did not change (first recorded as fp {from})"
                    )
                }
                Outcome::Removed => "removed: no `wire(...)` claim names it any more".to_owned(),
                Outcome::Refused(_) => "refused".to_owned(),
            };
            writeln!(f, "{file}: `{constant}` = {version}: {what}")?;
        }
        for (file, line, outcome) in &self.evidence {
            let subject = line.subject();
            match outcome {
                EvidenceOutcome::Unchanged => writeln!(f, "{file}: {subject}: unchanged")?,
                EvidenceOutcome::Added => {
                    writeln!(f, "{file}: {subject}: added, {}", line.state())?
                }
                EvidenceOutcome::Changed { was } => {
                    writeln!(f, "{file}: {subject}: {} (was {was})", line.state())?
                }
                EvidenceOutcome::Removed => {
                    writeln!(f, "{file}: {subject}: removed: no claim makes it any more")?
                }
            }
        }
        for (file, line, outcome) in &self.golden {
            let subject = line.subject();
            match outcome {
                EvidenceOutcome::Unchanged => writeln!(f, "{file}: {subject}: unchanged")?,
                EvidenceOutcome::Added => {
                    writeln!(f, "{file}: {subject}: added, {}", line.state())?
                }
                EvidenceOutcome::Changed { was } => {
                    writeln!(f, "{file}: {subject}: {} (was {was})", line.state())?
                }
                EvidenceOutcome::Removed => writeln!(
                    f,
                    "{file}: {subject}: removed: no test checks it against the group any more"
                )?,
            }
        }
        for (file, constant, now, was) in &self.outside {
            writeln!(
                f,
                "{file}: outside golden {constant}: {}, was {}",
                members(*now),
                members(*was)
            )?;
        }
        for (.., outcome) in &self.outcomes {
            if let Outcome::Refused(diagnostic) = outcome {
                writeln!(f)?;
                write!(f, "{diagnostic}")?;
            }
        }
        for note in &self.notes {
            writeln!(f, "note: {note}")?;
        }
        Ok(())
    }
}

/// A count of outside lines: `none`, `1 member`, `3 members`.
fn members(count: usize) -> String {
    match count {
        0 => "none".to_owned(),
        1 => "1 member".to_owned(),
        _ => format!("{count} members"),
    }
}

/// What `cargo warrant check` finds wrong with the wire files as they were
/// before the run (`files`, `(file name, text)` in the snapshot directory
/// `dir`), against the groups of the run and, when the run's test pass
/// gathered it, its evidence (`evidence`, M4b; `None`: the evidence lines
/// are not compared). `checked` says whether a crate was checked in the
/// run: a block naming a root or member of a crate that was not, or a
/// group whose constant's crate was not, is not compared.
pub fn check(
    groups: &[Group],
    evidence: Option<&Evidences>,
    files: &[(String, String)],
    dir: &str,
    checked: &dyn Fn(&str) -> bool,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let mut read: BTreeMap<&str, WireFile> = BTreeMap::new();
    for (name, text) in files {
        match WireFile::parse(text) {
            Ok(file) => {
                read.insert(name, file);
            }
            Err(error) => found.push(Diagnostic {
                message: format!("`{dir}/{name}` can't be read: {error}"),
                at: None,
                notes: Vec::new(),
                helps: vec!["run `cargo warrant wire` to write it again, and commit it".to_owned()],
            }),
        }
    }
    let run_wire = |place: &str| format!("run `cargo warrant wire`, and commit `{place}`");
    let recorded = |constant: &str| -> Option<Block> {
        read.values().find_map(|file| file.block(constant)).cloned()
    };
    for group in groups {
        let new = &group.block;
        let constant = &new.constant;
        if !checked(&group.crate_name) {
            continue;
        }
        let Some(file) = &group.file else {
            found.push(Diagnostic {
                message: format!(
                    "the version constant `{constant}` is not an item of a workspace crate \
                     checked in this run, so no wire file can record its group"
                ),
                at: None,
                notes: vec![format!("roots: {}", new.roots.join(", "))],
                helps: vec!["name a constant the workspace defines".to_owned()],
            });
            continue;
        };
        let place = format!("{dir}/{file}");
        let Some(old) = read.get(file.as_str()).and_then(|f| f.block(constant)) else {
            if files.iter().any(|(name, _)| name == file) && !read.contains_key(file.as_str()) {
                continue;
            }
            found.push(Diagnostic {
                message: format!(
                    "`{place}` has no block for `{constant}`, which `wire(...)` claims name"
                ),
                at: None,
                notes: vec![format!("roots: {}", new.roots.join(", "))],
                helps: vec![run_wire(&place)],
            });
            continue;
        };
        if !old.crates().into_iter().all(checked) {
            continue;
        }
        let versioning = Versioning::of(old, new);
        if !versioning.lowered.is_empty() {
            found.push(lowered_error(constant, &versioning, &place, None));
        } else if versioning.bumped() || old.fingerprint == new.fingerprint {
            if versioning == Versioning::default() {
                continue;
            }
            // Stale: raised, or a further constant named or not any more.
            let raised = versioning.raised.iter().find(|(name, ..)| name == constant);
            let mut changes = versioning.changes(constant);
            let message = match raised {
                Some((_, was, is)) => {
                    changes.retain(|change| !change.starts_with("version "));
                    format!("`{place}` is stale: `{constant}` is {is} and the file records {was}")
                }
                None => format!(
                    "`{place}` is stale: the version constants of the group of `{constant}` \
                     changed"
                ),
            };
            changes.extend(moved(old, new));
            found.push(Diagnostic {
                message,
                at: None,
                notes: changes,
                helps: vec![run_wire(&place)],
            });
        } else {
            found.push(changed_error(old, new, &place, None, groups, &recorded));
        }
    }
    for (name, file) in &read {
        let place = format!("{dir}/{name}");
        for block in &file.blocks {
            let grouped = groups.iter().any(|group| {
                group.file.as_deref() == Some(*name) && group.block.constant == block.constant
            });
            if grouped || !block.crates().into_iter().all(checked) {
                continue;
            }
            found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: it has a block for `{}`, which no `wire(...)` claim names",
                    block.constant
                ),
                at: None,
                notes: Vec::new(),
                helps: vec![run_wire(&place)],
            });
        }
    }
    if let Some(evidence) = evidence {
        found.extend(check_evidence(evidence, files, &read, dir));
    }
    found
}

/// The evidence lines of the files `read` (of `files`) that differ from the
/// run's `evidence` (M4b): a claim with no line, a line with no claim, and
/// a line whose tests changed, each stale.
fn check_evidence(
    evidence: &Evidences,
    files: &[(String, String)],
    read: &BTreeMap<&str, WireFile>,
    dir: &str,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let names: BTreeSet<&str> = read
        .keys()
        .copied()
        .chain(evidence.files().into_iter().map(String::as_str))
        .collect();
    for name in names {
        if files.iter().any(|(file, _)| file == name) && !read.contains_key(name) {
            // Unreadable, and reported as such.
            continue;
        }
        let place = format!("{dir}/{name}");
        let help = vec![format!("run `cargo warrant wire`, and commit `{place}`")];
        let old_golden: &[GoldenEvidence] = read.get(name).map_or(&[], |file| &file.golden);
        let new_golden: &[GoldenEvidence] = evidence.golden.get(name).map_or(&[], Vec::as_slice);
        let old: &[Evidence] = read.get(name).map_or(&[], |file| &file.evidence);
        let new: &[Evidence] = evidence.codec.get(name).map_or(&[], Vec::as_slice);
        for line in new {
            match old.iter().find(|o| o.key() == line.key()) {
                None => found.push(Diagnostic {
                    message: format!(
                        "`{place}` has no evidence line for `{}`, which a claim makes",
                        line.subject()
                    ),
                    at: None,
                    notes: vec![format!("now: {}", line.state())],
                    helps: help.clone(),
                }),
                Some(o) if o.tests == line.tests => {}
                Some(o) => found.push(Diagnostic {
                    message: format!(
                        "`{place}` is stale: the evidence for `{}` changed",
                        line.subject()
                    ),
                    at: None,
                    notes: vec![
                        format!("the file records: {}", o.state()),
                        format!("now: {}", line.state()),
                    ],
                    helps: help.clone(),
                }),
            }
        }
        for line in old
            .iter()
            .filter(|o| !new.iter().any(|n| n.key() == o.key()))
        {
            found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: it has an evidence line for `{}`, which no claim makes",
                    line.subject()
                ),
                at: None,
                notes: Vec::new(),
                helps: help.clone(),
            });
        }
        for line in new_golden {
            match old_golden.iter().find(|o| o.key() == line.key()) {
                None => found.push(Diagnostic {
                    message: format!(
                        "`{place}` has no golden line for {}, which a test checks",
                        line.named()
                    ),
                    at: None,
                    notes: vec![format!("now: {}", line.state())],
                    helps: help.clone(),
                }),
                Some(o) if o == line => {}
                Some(o) => found.push(Diagnostic {
                    message: format!(
                        "`{place}` is stale: the golden line for {} changed",
                        line.named()
                    ),
                    at: None,
                    notes: vec![
                        format!("the file records: {}", o.state()),
                        format!("now: {}", line.state()),
                    ],
                    helps: help.clone(),
                }),
            }
        }
        for line in old_golden
            .iter()
            .filter(|o| !new_golden.iter().any(|n| n.key() == o.key()))
        {
            found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: it has a golden line for {}, which no test checks",
                    line.named()
                ),
                at: None,
                notes: Vec::new(),
                helps: help.clone(),
            });
        }
        let old_outside: &[Outside] = read.get(name).map_or(&[], |file| &file.outside);
        let new_outside: &[Outside] = evidence.outside.get(name).map_or(&[], Vec::as_slice);
        let constants: BTreeSet<&String> = old_outside
            .iter()
            .chain(new_outside)
            .map(|o| &o.constant)
            .collect();
        for constant in constants {
            let of = |lines: &[Outside]| -> Vec<String> {
                lines
                    .iter()
                    .filter(|o| &o.constant == constant)
                    .map(|o| o.member.clone())
                    .collect()
            };
            let (was, now) = (of(old_outside), of(new_outside));
            // A group with golden lines on one side only is reported by
            // its golden lines.
            let golden_on =
                |lines: &[GoldenEvidence]| lines.iter().any(|g| &g.constant == constant);
            if was == now || !golden_on(old_golden) || !golden_on(new_golden) {
                continue;
            }
            let mut notes = Vec::new();
            let added: Vec<&String> = now.iter().filter(|m| !was.contains(m)).collect();
            let removed: Vec<&String> = was.iter().filter(|m| !now.contains(m)).collect();
            if !added.is_empty() {
                notes.push(format!(
                    "now outside them: {}",
                    added
                        .iter()
                        .map(|m| m.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !removed.is_empty() {
                notes.push(format!(
                    "no longer outside them: {}",
                    removed
                        .iter()
                        .map(|m| m.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            found.push(Diagnostic {
                message: format!(
                    "`{place}` is stale: what the golden bytes of `{constant}` reach changed"
                ),
                at: None,
                notes,
                helps: help.clone(),
            });
        }
    }
    found
}

/// The level of a block in the risk map: *asserted* when kept, else
/// *conditional* with open ends, else *proven*; *tested* when kept with
/// golden lines, which only the file can say ([`WireFile::level`], M4c).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Kept: the fingerprint changed with nothing raised, on a person's
    /// word (`--keep`) or as an `also` constant was added (#115).
    Asserted,
    /// Kept, and a test compares the encodings of chosen values with a
    /// committed golden file (M4c): tested, for those values.
    Tested,
    /// Proven apart from its open ends.
    Conditional,
    /// The fingerprint covers all of it.
    Proven,
}

impl Block {
    /// Its level in the risk map.
    pub fn level(&self) -> Level {
        if self.kept_from.is_some() {
            Level::Asserted
        } else if !self.open.is_empty() {
            Level::Conditional
        } else {
            Level::Proven
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{ImplOf, WireRoot};
    use crate::fingerprint::{End, EndKind, Item, Package, item_digest};

    fn h(n: u128) -> DefHash {
        DefHash(n)
    }

    fn item(n: u128, path: &str, kind: Kind, text: &str) -> Item {
        Item {
            hash: h(n),
            path: path.to_owned(),
            kind,
            digest: item_digest(text),
            cfg: crate::fingerprint::read_item(text).1,
        }
    }

    fn end(from: u128, krate: &str, path: &str, kind: EndKind) -> End {
        End {
            from: h(from),
            crate_name: krate.to_owned(),
            path: path.to_owned(),
            kind,
        }
    }

    fn root(root: u128, constant: u128, path: &str, value: &str) -> WireRoot {
        WireRoot {
            root: h(root),
            constant: h(constant),
            crate_name: "codec".to_owned(),
            path: path.to_owned(),
            value: value.to_owned(),
            key: match root {
                1 => "codec::encode_frame".to_owned(),
                2 => "codec::decode_frame".to_owned(),
                3 => "codec::encode_save".to_owned(),
                _ => format!("codec::root{root}"),
            },
        }
    }

    /// A two-crate workspace: `types` with a type, a shared helper and a
    /// `Sink` impl; `codec` with the protocol's encoder and decoder, a save
    /// encoder through `dyn Sink`, a tag, the two version constants, and
    /// a package and a path dependency.
    /// The outside lines (M4c): with only the protocol's encoder covered by
    /// a golden call, its decoder is outside, and what the encoder reaches
    /// too (`types::Join`) is not; written after the golden lines, read
    /// back, checked, and reported when they change.
    fn outside_lines(units: &[Facts]) {
        let groups = groups(units, &origins());
        let test = Facts {
            crate_name: "codec".to_owned(),
            kind: "test".to_owned(),
            golden: vec![crate::facts::Golden {
                test: "tests::golden".to_owned(),
                root: keyed("codec", "codec::encode_frame"),
                path: "codec/golden/a.hex".to_owned(),
            }],
            ..Facts::default()
        };
        let read = |_: &str| None;
        let mut found = Evidences::new();
        (found.golden, found.outside) = golden(&groups, units, &[test], &read);
        let outside = Outside {
            constant: "codec::PROTOCOL_VERSION".to_owned(),
            member: "fn codec::decode_frame".to_owned(),
        };
        assert_eq!(
            found.outside["codec.lib.wire"],
            std::slice::from_ref(&outside)
        );
        let written = write(&groups, &found, &[], "warrant", &[]).unwrap();
        let text = written.files[0].1.clone().unwrap();
        assert!(
            text.ends_with(
                "golden codec::PROTOCOL_VERSION `codec/golden/a.hex`: no file, by \
                 `codec::tests::golden`\n\
                 outside golden codec::PROTOCOL_VERSION: fn codec::decode_frame\n"
            ),
            "{text}"
        );
        assert!(
            written.to_string().contains(
                "codec.lib.wire: outside golden codec::PROTOCOL_VERSION: 1 member, was none\n"
            ),
            "{written}"
        );
        let parsed = WireFile::parse(&text).unwrap();
        assert_eq!(parsed.outside, [outside]);
        assert_eq!(
            parsed.outside_of("codec::PROTOCOL_VERSION"),
            ["fn codec::decode_frame"]
        );
        assert_eq!(parsed.render(), text);
        assert_eq!(
            WireFile::parse(&format!("{text}outside golden codec::P fn x\n"))
                .unwrap_err()
                .kind,
            WireErrorKind::NotOutside
        );
        let committed = vec![("codec.lib.wire".to_owned(), text)];
        let all = |_: &str| true;
        assert_eq!(
            check(&groups, Some(&found), &committed, "warrant", &all),
            []
        );
        found.outside.clear();
        let stale: Vec<String> = check(&groups, Some(&found), &committed, "warrant", &all)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            stale,
            [
                "error: `warrant/codec.lib.wire` is stale: what the golden bytes of \
              `codec::PROTOCOL_VERSION` reach changed\n  \
              = note: no longer outside them: fn codec::decode_frame\n  \
              = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n"
            ]
        );
        // A kept block with an outside line is asserted in the risk map, not
        // tested; with none, tested.
        let mut file = parsed.clone();
        file.blocks[0].kept_from = Some(Digest(1));
        file.golden[0].values = GoldenValues::Count(3);
        assert_eq!(file.level(&file.blocks[0]), Level::Asserted);
        file.outside.clear();
        assert_eq!(file.level(&file.blocks[0]), Level::Tested);
    }

    fn units(protocol: &str, save: &str) -> Vec<Facts> {
        let types = Facts {
            crate_name: "types".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(10, "Join", Kind::Type, "pub struct Join { pub id: u32 }"),
                item(11, "bytes::put_u32", Kind::Fn, "pub fn put_u32() {}"),
                item(12, "Sink::write", Kind::Fn, "fn write(&mut self);"),
                item(13, "<Vec<u8> as Sink>::write", Kind::Fn, "fn write() {}"),
            ],
            ends: vec![end(11, "core", "<u32>::to_le_bytes", EndKind::Written)],
            impls: vec![ImplOf {
                impl_fn: h(13),
                trait_fn: h(12),
                inherits: false,
            }],
            ..Facts::default()
        };
        let codec = Facts {
            crate_name: "codec".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(1, "encode_frame", Kind::Fn, "pub fn encode_frame() {}"),
                item(2, "decode_frame", Kind::Fn, "pub fn decode_frame() {}"),
                item(3, "encode_save", Kind::Fn, "pub fn encode_save() {}"),
                item(4, "PROTOCOL_VERSION", Kind::Const, "const P: u16 = 3;"),
                item(5, "SAVE_VERSION", Kind::Const, "const S: u32 = 1;"),
                item(6, "TAG_JOIN", Kind::Const, "const TAG_JOIN: u8 = 1;"),
            ],
            calls: vec![(h(1), h(11)), (h(3), h(11))],
            uses: vec![(h(1), h(10)), (h(2), h(10)), (h(1), h(6)), (h(1), h(4))],
            ends: vec![
                end(1, "types", "types::bytes::put_u32", EndKind::Written),
                end(3, "types", "types::Sink::write", EndKind::Open),
                end(3, "adler2", "adler2::adler32_slice", EndKind::Written),
                end(3, "le", "le::put", EndKind::Written),
            ],
            wire: vec![
                root(1, 4, "PROTOCOL_VERSION", protocol),
                root(2, 4, "PROTOCOL_VERSION", protocol),
                root(3, 5, "SAVE_VERSION", save),
            ],
            ..Facts::default()
        };
        vec![types, codec]
    }

    fn origins() -> Origins {
        let mut origins = Origins::default();
        origins
            .workspace
            .extend(["types".to_owned(), "codec".to_owned()]);
        origins.packages.insert(
            "adler2".to_owned(),
            BTreeSet::from([Package {
                name: "adler2".to_owned(),
                version: "2.0.1".to_owned(),
                source: "registry".to_owned(),
            }]),
        );
        origins
    }

    fn file_text(units: &[Facts]) -> String {
        let groups = groups(units, &origins());
        let written = write(&groups, &Evidences::new(), &[], "warrant", &[]).unwrap();
        assert_eq!(written.files.len(), 1);
        written.files[0].1.clone().unwrap()
    }

    #[test]
    fn groups_and_the_file() {
        let units = units("3", "1");
        let groups = groups(&units, &origins());
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].file.as_deref(), Some("codec.lib.wire"));
        let text = file_text(&units);
        let d = |n: usize, i: usize| units[n].items[i].digest;
        assert_eq!(
            text,
            format!(
                "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n\
                 version codec::PROTOCOL_VERSION = 3, fp {}\n  \
                 roots: codec::decode_frame, codec::encode_frame\n  \
                 fn codec::decode_frame {}\n  \
                 fn codec::encode_frame {}\n  \
                 fn types::bytes::put_u32 {}\n  \
                 type types::Join {}\n  \
                 const codec::TAG_JOIN {}\n  \
                 end core::<u32>::to_le_bytes\n\
                 \n\
                 version codec::SAVE_VERSION = 1, fp {}\n  \
                 roots: codec::encode_save\n  \
                 fn codec::encode_save {}\n  \
                 fn types::<Vec<u8> as Sink>::write {}\n  \
                 fn types::bytes::put_u32 {}\n  \
                 end adler2::adler32_slice\n  \
                 end core::<u32>::to_le_bytes\n  \
                 end le::put\n  \
                 package adler2 2.0.1 registry\n  \
                 open le: {OPEN_CRATE}\n  \
                 open types::Sink::write: {OPEN_TRAIT}, in codec::encode_save\n",
                groups[0].block.fingerprint,
                d(1, 1),
                d(1, 0),
                d(0, 1),
                d(0, 0),
                d(1, 5),
                groups[1].block.fingerprint,
                d(1, 2),
                d(0, 3),
                d(0, 1),
            )
        );
        // It reads back, and renders the same.
        let read = WireFile::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.blocks[0], groups[0].block);
        assert_eq!(read.blocks[1].level(), Level::Conditional);
        assert_eq!(read.blocks[0].level(), Level::Proven);
    }

    #[test]
    fn parse_errors() {
        let header =
            "# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.\n";
        let fp = "0123456789abcdef";
        for (text, line, kind) in [
            ("", 1, WireErrorKind::NotAHeader),
            (
                "# warrant wire v3: crate `c` (lib). Written by cargo-warrant; do not edit.\n",
                1,
                WireErrorKind::Version(3),
            ),
            (
                "# warrant wire v0: crate `c` (lib). Written by cargo-warrant; do not edit.\n",
                1,
                WireErrorKind::Version(0),
            ),
            // Further version constants (#106): integers, sorted, once
            // each, never the group's own.
            (
                &format!("{header}version V = 1 (also W = x), fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1 (also W = 2, A = 3), fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1 (also W = 2, W = 3), fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1 (also V = 2), fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1 (also W = 2, fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1 (also ), fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                "# warrant wire v1: crate `c` (dylib). Written by cargo-warrant; do not edit.\n",
                1,
                WireErrorKind::NotAHeader,
            ),
            (
                &format!("{header}version V = x, fp {fp}\n  roots: a\n"),
                2,
                WireErrorKind::NotAVersion,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n"),
                3,
                WireErrorKind::NoRoots,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n  roots: a\n  thing\n"),
                4,
                WireErrorKind::NotALine,
            ),
            (
                &format!("{header}version V = 1, fp {fp}\n  roots: a\n  fn a 12\n"),
                4,
                WireErrorKind::NotALine,
            ),
            (
                &format!(
                    "{header}version V = 1, fp {fp}\n  roots: a\n  # kept from fp {fp}\n  fn a {fp}\n"
                ),
                5,
                WireErrorKind::NotALine,
            ),
            (
                &format!(
                    "{header}version V = 1, fp {fp}\n  roots: a\n\nversion V = 2, fp {fp}\n  roots: a\n"
                ),
                5,
                WireErrorKind::Repeated("V".to_owned()),
            ),
        ] {
            assert_eq!(
                WireFile::parse(text),
                Err(WireError { line, kind }),
                "{text}"
            );
        }
    }

    /// `units` with further version constants (#106): `codec::RULES`,
    /// which `encode_frame` writes and names with `also`, and an envelope,
    /// `codec::encode_env` under `codec::ENV_VERSION`, that calls
    /// `encode_frame` and names `codec::PROTOCOL_VERSION` with `also`
    /// (when `envelope_also`).
    fn also_units(protocol: &str, rules: &str, envelope_also: bool) -> Vec<Facts> {
        let mut units = units(protocol, "1");
        let codec = &mut units[1];
        codec.items.push(item(
            7,
            "RULES",
            Kind::Const,
            &format!("const RULES: u32 = {rules};"),
        ));
        codec
            .items
            .push(item(8, "encode_env", Kind::Fn, "pub fn encode_env() {}"));
        codec
            .items
            .push(item(9, "ENV_VERSION", Kind::Const, "const E: u8 = 1;"));
        codec.uses.push((h(1), h(7)));
        codec.calls.push((h(8), h(1)));
        codec.wire.push(root(8, 9, "ENV_VERSION", "1"));
        codec.also.push(root(1, 7, "RULES", rules));
        if envelope_also {
            codec.also.push(root(8, 4, "PROTOCOL_VERSION", protocol));
        }
        units
    }

    #[test]
    fn further_version_constants() {
        let base = also_units("3", "7", true);
        let groups = groups(&base, &origins());
        let block = |constant: &str| {
            groups
                .iter()
                .find(|group| group.block.constant == constant)
                .map(|group| group.block.clone())
                .unwrap()
        };
        let protocol = block("codec::PROTOCOL_VERSION");
        let envelope = block("codec::ENV_VERSION");
        // The union over the roots (only `encode_frame` names it), left
        // out of the fingerprint as the group's own constant is.
        assert_eq!(protocol.also, [("codec::RULES".to_owned(), "7".to_owned())]);
        assert!(!protocol.members.iter().any(|m| m.1 == "codec::RULES"));
        // Naming the protocol's constant brings its own further constant.
        assert_eq!(
            envelope.also,
            [
                ("codec::PROTOCOL_VERSION".to_owned(), "3".to_owned()),
                ("codec::RULES".to_owned(), "7".to_owned())
            ]
        );
        assert!(
            envelope
                .members
                .iter()
                .any(|m| m.1 == "codec::encode_frame")
        );
        assert!(
            !envelope
                .members
                .iter()
                .any(|m| m.1 == "codec::RULES" || m.1 == "codec::PROTOCOL_VERSION")
        );
        // The file is v2 and lists them, sorted; it reads back.
        let text = file_text(&base);
        assert!(
            text.starts_with("# warrant wire v2: crate `codec` (lib)."),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "\nversion codec::ENV_VERSION = 1 (also codec::PROTOCOL_VERSION = 3, \
                 codec::RULES = 7), fp {}\n",
                envelope.fingerprint
            )),
            "{text}"
        );
        assert!(text.contains(&format!(
            "\nversion codec::PROTOCOL_VERSION = 3 (also codec::RULES = 7), fp {}\n",
            protocol.fingerprint
        )));
        let read = WireFile::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.block("codec::ENV_VERSION"), Some(&envelope));
        // Without them, a file is v1, as before.
        assert!(file_text(&units("3", "1")).starts_with("# warrant wire v1: "));

        let committed = vec![("codec.lib.wire".to_owned(), text)];
        let run = |units: &[Facts]| {
            write(
                &super::groups(units, &origins()),
                &Evidences::new(),
                &committed,
                "warrant",
                &[],
            )
            .unwrap()
        };
        let outcome = |written: &Written, constant: &str| {
            written
                .outcomes
                .iter()
                .find(|(_, c, ..)| c == constant)
                .map(|(.., outcome)| outcome.clone())
                .unwrap()
        };
        let checked = |units: &[Facts]| -> Vec<String> {
            check(
                &super::groups(units, &origins()),
                None,
                &committed,
                "warrant",
                &|_| true,
            )
            .iter()
            .map(ToString::to_string)
            .collect()
        };
        assert_eq!(checked(&base), Vec::<String>::new());

        // `RULES` raised: a bump of both groups, though the code changed,
        // written with no `--keep`; stale until then.
        let raised = also_units("3", "8", true);
        let written = run(&raised);
        assert!(!written.refused());
        for constant in ["codec::PROTOCOL_VERSION", "codec::ENV_VERSION"] {
            assert_eq!(
                outcome(&written, constant),
                Outcome::Written {
                    changes: vec!["also codec::RULES 7 -> 8".to_owned()],
                    bumped: true
                }
            );
        }
        assert!(written.to_string().contains(
            "codec.lib.wire: `codec::PROTOCOL_VERSION` = 3 (also codec::RULES = 8): written, \
             also codec::RULES 7 -> 8\n"
        ));
        assert_eq!(
            checked(&raised),
            [
                "error: `warrant/codec.lib.wire` is stale: the version constants of the group of \
                 `codec::ENV_VERSION` changed\n  = note: also codec::RULES 7 -> 8\n  = help: run \
                 `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n",
                "error: `warrant/codec.lib.wire` is stale: the version constants of the group of \
                 `codec::PROTOCOL_VERSION` changed\n  = note: also codec::RULES 7 -> 8\n  = help: \
                 run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n",
            ]
        );

        // Lowered: refused, and an error.
        let lowered = also_units("3", "6", true);
        let written = run(&lowered);
        let Outcome::Refused(error) = outcome(&written, "codec::PROTOCOL_VERSION") else {
            panic!("{written}");
        };
        let lowered_text = "error: `codec::RULES` is 6, lower than the 7 `warrant/codec.lib.wire` \
             records for the group of `codec::PROTOCOL_VERSION`\n  = note: a number that old \
             peers or old files may already hold would be reused for another encoding\n  = \
             help: raise `codec::RULES` above 7; if a bump was undone, restore \
             `warrant/codec.lib.wire` from git instead\n";
        assert_eq!(error.to_string(), lowered_text);
        assert!(checked(&lowered).contains(&lowered_text.to_owned()));

        // The protocol bumped with its code changed: the envelope's
        // further constant is raised, so it is bumped too.
        let mut inner = also_units("4", "7", true);
        inner[0].items[1].digest = item_digest("pub fn put_u32() { x(); }");
        let written = run(&inner);
        assert_eq!(
            outcome(&written, "codec::ENV_VERSION"),
            Outcome::Written {
                changes: vec!["also codec::PROTOCOL_VERSION 3 -> 4".to_owned()],
                bumped: true
            }
        );

        // Changed with no bump: the envelope's help says the bump of the
        // group it names would count.
        let mut changed = base.clone();
        changed[0].items[1].digest = item_digest("pub fn put_u32() { x(); }");
        let found = checked(&changed);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].starts_with(
            "error: the code that encodes under `codec::ENV_VERSION` changed and it is still 1 \
             (also codec::PROTOCOL_VERSION = 3, codec::RULES = 7)\n"
        ));
        assert!(found[0].ends_with(
            "  = help: every member that changed belongs to the group of \
             `codec::PROTOCOL_VERSION` too, which this group names with `also`: bump \
             `codec::PROTOCOL_VERSION`, and the bump counts for this group\n"
        ));
        // A helper shared with a group whose roots it does not reach is no
        // reason: no such help for the protocol or the save.
        assert!(!found[1].contains("belongs to the group"), "{}", found[1]);
        assert!(!found[2].contains("belongs to the group"), "{}", found[2]);

        // The envelope no longer names it: its constants become members,
        // which belong to the protocol's group; the help suggests `also`.
        let unnamed = also_units("3", "7", false);
        let written = run(&unnamed);
        let Outcome::Refused(error) = outcome(&written, "codec::ENV_VERSION") else {
            panic!("{written}");
        };
        let error = error.to_string();
        assert!(
            error.contains("  = note: added: const codec::PROTOCOL_VERSION\n"),
            "{error}"
        );
        assert!(
            error.ends_with(
                "  = help: every member that changed belongs to the group of \
                 `codec::PROTOCOL_VERSION` too, whose roots this group reaches: if these bytes \
                 embed that format, add `also = codec::PROTOCOL_VERSION` to this group's \
                 `wire(...)` claims, so that its bump counts for this group\n"
            ),
            "{error}"
        );

        // A further constant named that the fingerprint never saw, then no
        // longer: written each time, the second with the same fingerprint.
        let mut more = base.clone();
        more[1].also.push(root(3, 7, "RULES", "7"));
        let written = run(&more);
        assert_eq!(
            outcome(&written, "codec::SAVE_VERSION"),
            Outcome::Written {
                changes: vec!["also codec::RULES = 7 added".to_owned()],
                bumped: true
            }
        );
        let more_text = written.files[0].1.clone().unwrap();
        let fewer = write(
            &super::groups(&base, &origins()),
            &Evidences::new(),
            &[("codec.lib.wire".to_owned(), more_text.clone())],
            "warrant",
            &[],
        )
        .unwrap();
        assert_eq!(
            outcome(&fewer, "codec::SAVE_VERSION"),
            Outcome::Written {
                changes: vec!["also codec::RULES = 7 removed".to_owned()],
                bumped: false
            }
        );
        assert_eq!(fewer.files[0].1.as_deref(), Some(committed[0].1.as_str()));
        let stale = check(
            &super::groups(&base, &origins()),
            None,
            &[("codec.lib.wire".to_owned(), more_text)],
            "warrant",
            &|_| true,
        );
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].notes, ["also codec::RULES = 7 removed"]);

        // Named with nothing raised, in a group a person kept (#115): a keep
        // in all but name, so the mark is carried forward.
        let mut marked = WireFile::parse(&committed[0].1).unwrap();
        for block in &mut marked.blocks {
            if block.constant == "codec::SAVE_VERSION" {
                block.kept_from = Some(Digest(1));
            }
        }
        let carried = write(
            &super::groups(&more, &origins()),
            &Evidences::new(),
            &[("codec.lib.wire".to_owned(), marked.render())],
            "warrant",
            &[],
        )
        .unwrap();
        assert_eq!(
            outcome(&carried, "codec::SAVE_VERSION"),
            Outcome::Written {
                changes: vec![
                    "also codec::RULES = 7 added".to_owned(),
                    format!("kept from fp {}, as nothing was raised", Digest(1)),
                ],
                bumped: true
            }
        );
        let carried = WireFile::parse(carried.files[0].1.as_deref().unwrap()).unwrap();
        assert_eq!(
            carried.block("codec::SAVE_VERSION").unwrap().kept_from,
            Some(Digest(1))
        );
        // With no mark and the fingerprint changed, the mark is made from
        // the fingerprint before.
        let before = WireFile::parse(&committed[0].1)
            .unwrap()
            .block("codec::SAVE_VERSION")
            .unwrap()
            .fingerprint;
        let mut changed_more = more.clone();
        changed_more[0].items[1].digest = item_digest("pub fn put_u32() { x(); }");
        let made = run(&changed_more);
        assert_eq!(
            outcome(&made, "codec::SAVE_VERSION"),
            Outcome::Written {
                changes: vec![
                    "also codec::RULES = 7 added".to_owned(),
                    format!("kept from fp {before}, as nothing was raised"),
                ],
                bumped: true
            }
        );
        assert!(matches!(
            outcome(&made, "codec::PROTOCOL_VERSION"),
            Outcome::Refused(_)
        ));
        // A real raise clears the mark.
        let mut raised_marked = WireFile::parse(&committed[0].1).unwrap();
        for block in &mut raised_marked.blocks {
            block.kept_from = Some(Digest(1));
        }
        let cleared = write(
            &super::groups(&also_units("3", "8", true), &origins()),
            &Evidences::new(),
            &[("codec.lib.wire".to_owned(), raised_marked.render())],
            "warrant",
            &[],
        )
        .unwrap();
        let cleared = WireFile::parse(cleared.files[0].1.as_deref().unwrap()).unwrap();
        assert_eq!(
            cleared.block("codec::PROTOCOL_VERSION").unwrap().kept_from,
            None
        );
    }

    #[test]
    fn versions_compare_as_integers() {
        assert_eq!(compare_versions("9", "10"), Ordering::Less);
        assert_eq!(compare_versions("-1", "0"), Ordering::Less);
        assert_eq!(compare_versions("-2", "-10"), Ordering::Greater);
        assert_eq!(
            compare_versions("340282366920938463463374607431768211455", "1"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("7", "7"), Ordering::Equal);
    }

    /// Each change class of `cargo warrant wire` (*Milestone 4*'s design).
    #[test]
    fn what_wire_writes() {
        let base = units("3", "1");
        let committed = vec![("codec.lib.wire".to_owned(), file_text(&base))];
        let run = |units: &[Facts], keep: &[&str]| {
            let keep: Vec<String> = keep.iter().map(|k| (*k).to_owned()).collect();
            write(
                &groups(units, &origins()),
                &Evidences::new(),
                &committed,
                "warrant",
                &keep,
            )
            .unwrap()
        };
        let outcome = |written: &Written, constant: &str| {
            written
                .outcomes
                .iter()
                .find(|(_, c, ..)| c == constant)
                .map(|(.., outcome)| outcome.clone())
                .unwrap()
        };

        // The same version, the same fingerprint: nothing changes.
        let same = run(&base, &[]);
        assert!(same.files.is_empty() && !same.refused());
        assert_eq!(
            outcome(&same, "codec::PROTOCOL_VERSION"),
            Outcome::Unchanged
        );

        // A helper in the other crate changed: both groups move, and are
        // refused at the same version, each naming the member.
        let mut changed = units("3", "1");
        changed[0].items[1].digest = item_digest("pub fn put_u32() { x(); }");
        let refused = run(&changed, &[]);
        assert!(refused.refused() && refused.files.is_empty());
        let Outcome::Refused(diagnostic) = outcome(&refused, "codec::PROTOCOL_VERSION") else {
            panic!("refused");
        };
        assert_eq!(
            diagnostic.to_string(),
            "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is \
             still 3\n  = note: changed: fn types::bytes::put_u32\n  = help: bump \
             `codec::PROTOCOL_VERSION` and run `cargo warrant wire`, or, if the bytes really \
             are the same (a refactor, a rename), run `cargo warrant wire --keep \
             codec::PROTOCOL_VERSION`; then commit `warrant/codec.lib.wire`\n  = help: if this \
             branch already raised `codec::PROTOCOL_VERSION` and is not merged yet, run `cargo \
             warrant wire --base <rev>` instead, with the revision it will merge into (such as \
             `origin/main`): it compares with the record committed there\n"
        );

        // A changed member that holds a `cfg` (#124) says that what it
        // leaves out counts; one that did not change says nothing.
        let mut configured = changed.clone();
        configured[0].items[0].cfg = true;
        let error = |units: &[Facts]| match outcome(&run(units, &[]), "codec::PROTOCOL_VERSION") {
            Outcome::Refused(diagnostic) => diagnostic,
            other => panic!("{other:?}"),
        };
        assert_eq!(error(&configured), diagnostic);
        configured[0].items[1].cfg = true;
        assert_eq!(
            error(&configured).notes,
            [
                "changed: fn types::bytes::put_u32",
                "`fn types::bytes::put_u32` holds a `cfg`: the code it leaves out of this build \
                 counts too, since a build with it may write other bytes under the same version"
            ]
        );

        // A bump writes that group; the other is still refused.
        let mut bumped = changed.clone();
        bumped[1].wire = vec![
            root(1, 4, "PROTOCOL_VERSION", "4"),
            root(2, 4, "PROTOCOL_VERSION", "4"),
            root(3, 5, "SAVE_VERSION", "1"),
        ];
        let written = run(&bumped, &[]);
        assert_eq!(
            outcome(&written, "codec::PROTOCOL_VERSION"),
            Outcome::Written {
                changes: vec!["version 3 -> 4".to_owned()],
                bumped: true
            }
        );
        assert!(matches!(
            outcome(&written, "codec::SAVE_VERSION"),
            Outcome::Refused(_)
        ));
        let text = written.files[0].1.as_deref().unwrap();
        assert!(text.contains("version codec::PROTOCOL_VERSION = 4, fp "));
        // The refused block stays as it was.
        assert!(
            text.contains(&committed[0].1[committed[0].1.find("version codec::SAVE").unwrap()..])
        );

        // `--keep` writes it under the same version, marked.
        let kept = run(&bumped, &["codec::SAVE_VERSION"]);
        let first = WireFile::parse(&committed[0].1).unwrap().blocks[1].fingerprint;
        assert_eq!(
            outcome(&kept, "codec::SAVE_VERSION"),
            Outcome::Kept { from: first }
        );
        let kept_text = kept.files[0].1.clone().unwrap();
        assert!(kept_text.ends_with(&format!("  # kept from fp {first}\n")));
        // Kept again from the kept file: still the first fingerprint.
        let rekept = {
            let mut again = bumped.clone();
            again[0].items[0].digest = item_digest("pub struct Join { pub id: u64 }");
            let keep = vec![
                "codec::SAVE_VERSION".to_owned(),
                "codec::PROTOCOL_VERSION".to_owned(),
            ];
            write(
                &groups(&again, &origins()),
                &Evidences::new(),
                &[("codec.lib.wire".to_owned(), kept_text.clone())],
                "warrant",
                &keep,
            )
            .unwrap()
        };
        assert!(matches!(
            outcome(&rekept, "codec::PROTOCOL_VERSION"),
            Outcome::Kept { .. }
        ));
        assert_eq!(
            rekept.notes,
            ["`--keep codec::SAVE_VERSION` kept nothing: its fingerprint did not change"]
        );
        assert!(
            rekept.files[0]
                .1
                .as_deref()
                .unwrap()
                .contains(&format!("# kept from fp {first}"))
        );

        // A lower version is refused.
        let mut lower = base.clone();
        lower[1].wire[2].value = "0".to_owned();
        let refused = run(&lower, &[]);
        let Outcome::Refused(diagnostic) = outcome(&refused, "codec::SAVE_VERSION") else {
            panic!("refused");
        };
        assert!(diagnostic.message.contains("is 0, lower than the 1"));

        // A group removed: its block goes; a group added: written.
        let mut fewer = base.clone();
        fewer[1].wire.truncate(2);
        let removed = run(&fewer, &[]);
        assert_eq!(outcome(&removed, "codec::SAVE_VERSION"), Outcome::Removed);
        assert!(
            !removed.files[0]
                .1
                .as_deref()
                .unwrap()
                .contains("SAVE_VERSION")
        );
        let added = write(
            &groups(&base, &origins()),
            &Evidences::new(),
            &[],
            "warrant",
            &[],
        )
        .unwrap();
        assert_eq!(outcome(&added, "codec::SAVE_VERSION"), Outcome::Added);
        // No group at all: the file goes.
        let mut none = base.clone();
        none[1].wire.clear();
        let gone = run(&none, &[]);
        assert_eq!(gone.files, [("codec.lib.wire".to_owned(), None)]);

        // A `--keep` naming no group is an error.
        assert!(
            write(
                &groups(&base, &origins()),
                &Evidences::new(),
                &committed,
                "warrant",
                &["codec::X".to_owned()]
            )
            .unwrap_err()
            .contains("names no version constant")
        );
    }

    /// `cargo warrant wire --base <rev>` (#123): the record compared with is
    /// the base's, whatever the working tree's files say.
    #[test]
    fn what_wire_writes_against_a_base() {
        const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
        const PROTOCOL: &str = "codec::PROTOCOL_VERSION";
        const SAVE: &str = "codec::SAVE_VERSION";
        let named = |text: &str| vec![("codec.lib.wire".to_owned(), text.to_owned())];
        let run = |units: &[Facts],
                   base: &[(String, String)],
                   working: &[(String, String)],
                   keep: &[&str]| {
            let keep: Vec<String> = keep.iter().map(|k| (*k).to_owned()).collect();
            let base = Base {
                rev: "main",
                commit: COMMIT,
                dir: "claims",
                files: base,
            };
            write_against(
                &groups(units, &origins()),
                &Evidences::new(),
                working,
                "warrant",
                &keep,
                Some(&base),
            )
            .unwrap()
        };
        let outcome = |written: &Written, constant: &str| {
            written
                .outcomes
                .iter()
                .find(|(_, c, ..)| c == constant)
                .map(|(.., outcome)| outcome.clone())
                .unwrap()
        };
        let block = |written: &Written, constant: &str| {
            let text = written.files[0].1.as_deref().unwrap();
            WireFile::parse(text)
                .unwrap()
                .block(constant)
                .unwrap()
                .clone()
        };
        // `types::bytes::put_u32` as `body`, which both groups reach.
        let with = |mut units: Vec<Facts>, body: &str| {
            units[0].items[1].digest = item_digest(body);
            units
        };
        let bumped = |changes: &[&str]| Outcome::Written {
            changes: changes.iter().map(|c| (*c).to_owned()).collect(),
            bumped: true,
        };
        let base = named(&file_text(&units("3", "1")));
        let first = WireFile::parse(&base[0].1).unwrap();

        // The issue's case: raised and recorded, then changed again. The
        // working tree's record refuses it; the base's does not, and the
        // block has no mark, whatever a `--keep` made since then left.
        let once = named(&file_text(&with(
            units("4", "2"),
            "fn put_u32() { once(); }",
        )));
        let twice = with(units("4", "2"), "fn put_u32() { twice(); }");
        let keep = [PROTOCOL.to_owned(), SAVE.to_owned()];
        let written = write(
            &groups(&twice, &origins()),
            &Evidences::new(),
            &once,
            "warrant",
            &[],
        )
        .unwrap();
        assert!(written.refused());
        let kept = write(
            &groups(&twice, &origins()),
            &Evidences::new(),
            &once,
            "warrant",
            &keep,
        )
        .unwrap();
        let kept = named(kept.files[0].1.as_deref().unwrap());
        assert!(kept[0].1.contains("# kept from fp "));
        for working in [&once, &kept] {
            let written = run(&twice, &base, working, &[]);
            assert_eq!(
                written.to_string(),
                "compared with the wire files committed at `main` (0123456789ab)\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: written, version 3 -> 4\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 2: written, version 1 -> 2\n"
            );
            assert_eq!(
                written.files[0].1.as_deref(),
                Some(file_text(&twice).as_str())
            );
        }

        // A file that does not read (a merge's markers) is written again;
        // one at the base is an error, naming the revision.
        let conflict = named("<<<<<<< HEAD\n");
        let written = run(&twice, &base, &conflict, &[]);
        assert_eq!(
            written.files[0].1.as_deref(),
            Some(file_text(&twice).as_str())
        );
        let error = write_against(
            &groups(&twice, &origins()),
            &Evidences::new(),
            &once,
            "warrant",
            &[],
            Some(&Base {
                rev: "main",
                commit: COMMIT,
                dir: "claims",
                files: &conflict,
            }),
        )
        .unwrap_err();
        assert!(
            error.starts_with("`main:claims/codec.lib.wire`: line 1: "),
            "{error}"
        );

        // No file at the base: every group is new, and written as it is.
        let written = run(&twice, &[], &once, &[]);
        assert!(written.to_string().starts_with(
            "compared with `main` (0123456789ab), which has no wire files\n\
             codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: added\n"
        ));
        assert_eq!(
            written.files[0].1.as_deref(),
            Some(file_text(&twice).as_str())
        );
        // So is one group new since it, changed again under its first
        // version, beside one that is not.
        let mut only_protocol = first.clone();
        only_protocol.blocks.truncate(1);
        let written = run(
            &with(units("3", "1"), "fn put_u32() { twice(); }"),
            &named(&only_protocol.render()),
            &base,
            &[],
        );
        assert_eq!(outcome(&written, SAVE), Outcome::Added);
        assert_eq!(block(&written, SAVE).kept_from, None);
        // And one the base has not, dropped since: its block goes.
        let mut fewer = units("3", "1");
        fewer[1].wire.truncate(2);
        let written = run(&fewer, &named(&only_protocol.render()), &base, &[]);
        assert_eq!(outcome(&written, SAVE), Outcome::Removed);
        assert_eq!(outcome(&written, PROTOCOL), Outcome::Unchanged);
        assert_eq!(
            written.files,
            [("codec.lib.wire".to_owned(), Some(only_protocol.render()))]
        );

        // Changed since the base under its version: refused, saying since
        // when, and the working tree's block stays, or, with none there,
        // the base's.
        let changed = with(units("3", "2"), "fn put_u32() { twice(); }");
        let written = run(&changed, &base, &once, &[]);
        let Outcome::Refused(error) = outcome(&written, PROTOCOL) else {
            panic!("{written}");
        };
        assert_eq!(
            error.to_string(),
            "error: the code that encodes under `codec::PROTOCOL_VERSION` changed since `main` \
             and it is still 3\n  = note: changed: fn types::bytes::put_u32\n  = help: bump \
             `codec::PROTOCOL_VERSION` and run `cargo warrant wire --base main` again, or, if \
             the bytes really are the same as at `main` (a refactor, a rename), add `--keep \
             codec::PROTOCOL_VERSION`; then commit `warrant/codec.lib.wire`\n"
        );
        assert_eq!(outcome(&written, SAVE), bumped(&["version 1 -> 2"]));
        assert_eq!(block(&written, PROTOCOL).version, "4");
        let written = run(&changed, &base, &[], &[]);
        assert_eq!(
            Some(&block(&written, PROTOCOL)),
            first.block("codec::PROTOCOL_VERSION")
        );
        // `--keep` says the bytes are the base's: marked from its record.
        // For a version raised since, it keeps nothing.
        let written = run(&changed, &base, &once, &[PROTOCOL, SAVE]);
        let from = first.block(PROTOCOL).unwrap().fingerprint;
        assert_eq!(outcome(&written, PROTOCOL), Outcome::Kept { from });
        assert_eq!(block(&written, PROTOCOL).kept_from, Some(from));
        assert_eq!(outcome(&written, SAVE), bumped(&["version 1 -> 2"]));
        assert_eq!(block(&written, SAVE).kept_from, None);
        assert_eq!(
            written.notes,
            [
                "`--keep codec::SAVE_VERSION` kept nothing: its version was bumped, so it is \
                 written as it is"
            ]
        );
        // The keep now recorded stands without the option, until the code
        // changes again.
        let working = named(written.files[0].1.as_deref().unwrap());
        let written = run(&changed, &base, &working, &[]);
        assert_eq!(outcome(&written, PROTOCOL), Outcome::Kept { from });
        assert!(!written.refused() && written.files.is_empty());
        let again = with(changed.clone(), "fn put_u32() { thrice(); }");
        assert!(matches!(
            outcome(&run(&again, &base, &working, &[]), PROTOCOL),
            Outcome::Refused(_)
        ));

        // Lower than the base's: refused, naming the base's file.
        let written = run(&units("2", "1"), &base, &once, &[]);
        let Outcome::Refused(error) = outcome(&written, PROTOCOL) else {
            panic!("{written}");
        };
        assert_eq!(
            error.to_string(),
            "error: `codec::PROTOCOL_VERSION` is 2, lower than the 3 \
             `main:claims/codec.lib.wire` records\n  = note: a number that old peers or old \
             files may already hold would be reused for another encoding\n  = help: raise \
             `codec::PROTOCOL_VERSION` above 3; if `main` raised it since this branch left it, \
             merge `main` first\n"
        );
        // A bump undone: the base's record is back.
        let written = run(&units("3", "1"), &base, &once, &[]);
        assert_eq!(outcome(&written, PROTOCOL), Outcome::Unchanged);
        assert_eq!(
            written.files,
            [(base[0].0.clone(), Some(base[0].1.clone()))]
        );

        // The base's own mark: kept while its version is, and gone with a
        // raise.
        let mut marked = first.clone();
        for block in &mut marked.blocks {
            block.kept_from = Some(Digest(1));
        }
        let marked = named(&marked.render());
        let written = run(&units("3", "2"), &marked, &once, &[]);
        assert_eq!(outcome(&written, PROTOCOL), Outcome::Unchanged);
        assert_eq!(block(&written, PROTOCOL).kept_from, Some(Digest(1)));
        assert_eq!(block(&written, SAVE).kept_from, None);
        let written = run(&changed, &marked, &once, &[PROTOCOL]);
        assert_eq!(
            outcome(&written, PROTOCOL),
            Outcome::Kept { from: Digest(1) }
        );

        // Further constants (#106, #115), against a base of the older
        // format v1: one raised since is a bump, one named since with
        // nothing raised marks the block from the base's fingerprint, though
        // it was raised after it was named, which the base can't show.
        let rules = named(&file_text(&also_units("3", "7", true)));
        let raised = with(also_units("3", "8", true), "fn put_u32() { twice(); }");
        let written = run(&raised, &rules, &rules, &[]);
        assert_eq!(
            outcome(&written, PROTOCOL),
            bumped(&["also codec::RULES 7 -> 8"])
        );
        assert_eq!(block(&written, PROTOCOL).kept_from, None);
        assert!(base[0].1.starts_with("# warrant wire v1: "));
        let written = run(&raised, &base, &rules, &[]);
        assert_eq!(
            outcome(&written, PROTOCOL),
            bumped(&[
                "also codec::RULES = 8 added",
                &format!("kept from fp {from}, as nothing was raised")
            ])
        );
        assert!(
            written.files[0]
                .1
                .as_deref()
                .unwrap()
                .starts_with("# warrant wire v2: ")
        );

        // A constant that moved to another file (the crate's binary) is
        // another group there, as it is without a base: added, and the block
        // at the base removed, which `diff` reports.
        let mut moved = units("3", "1");
        moved[1].kind = "bin".to_owned();
        let written = run(&moved, &base, &base, &[]);
        assert_eq!(
            written.to_string(),
            "compared with the wire files committed at `main` (0123456789ab)\n\
             codec.bin.wire: `codec::PROTOCOL_VERSION` = 3: added\n\
             codec.bin.wire: `codec::SAVE_VERSION` = 1: added\n\
             codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: removed: no `wire(...)` claim names \
             it any more\n\
             codec.lib.wire: `codec::SAVE_VERSION` = 1: removed: no `wire(...)` claim names it \
             any more\n"
        );
        assert_eq!(
            written.files[1],
            ("codec.lib.wire".to_owned(), None),
            "{written}"
        );
    }

    /// Each finding of `cargo warrant check` (*Milestone 4*'s design).
    #[test]
    fn what_check_finds() {
        let base = units("3", "1");
        let committed = vec![("codec.lib.wire".to_owned(), file_text(&base))];
        let all = |_: &str| true;
        let find = |units: &[Facts]| {
            check(
                &groups(units, &origins()),
                None,
                &committed,
                "warrant",
                &all,
            )
        };
        assert_eq!(find(&base), []);

        // A field reordered in a type in the other crate: an error listing
        // the member, with the help.
        let mut changed = units("3", "1");
        changed[0].items[0].digest = item_digest("pub struct Join { pub b: u8, pub id: u32 }");
        let found = find(&changed);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].notes, ["changed: type types::Join"]);
        assert!(found[0].helps[0].contains("--keep codec::PROTOCOL_VERSION"));

        // A retargeted helper: one member removed, one added.
        let mut retargeted = units("3", "1");
        retargeted[0]
            .items
            .push(item(14, "be::put_u32", Kind::Fn, "pub fn put_u32() {}"));
        retargeted[1].calls = vec![(h(1), h(14)), (h(3), h(11))];
        let found = find(&retargeted);
        assert_eq!(
            found[0].notes,
            [
                "added: fn types::be::put_u32",
                "removed: fn types::bytes::put_u32",
                "end removed: core::<u32>::to_le_bytes"
            ]
        );

        // A bump not yet written: stale; a lower version: an error.
        let mut bumped = changed.clone();
        bumped[1].wire[0].value = "4".to_owned();
        bumped[1].wire[1].value = "4".to_owned();
        let found = find(&bumped);
        assert_eq!(
            found[0].message,
            "`warrant/codec.lib.wire` is stale: `codec::PROTOCOL_VERSION` is 4 and the file records 3"
        );
        let mut lower = base.clone();
        lower[1].wire[2].value = "0".to_owned();
        assert!(find(&lower)[0].message.contains("lower than the 1"));

        // A group with no block, a block with no group: stale.
        let found = check(&groups(&base, &origins()), None, &[], "warrant", &all);
        assert_eq!(found.len(), 2);
        assert!(
            found[0]
                .message
                .contains("has no block for `codec::PROTOCOL_VERSION`")
        );
        let mut fewer = base.clone();
        fewer[1].wire.truncate(2);
        let found = find(&fewer);
        assert_eq!(
            found[0].message,
            "`warrant/codec.lib.wire` is stale: it has a block for `codec::SAVE_VERSION`, which \
             no `wire(...)` claim names"
        );
        // Not when a crate the block names was not checked.
        let some = |krate: &str| krate != "types";
        assert_eq!(
            check(
                &groups(&fewer, &origins()),
                None,
                &committed,
                "warrant",
                &some
            ),
            []
        );

        // A kept block is fresh while its fingerprint holds.
        let kept = write(
            &groups(&changed, &origins()),
            &Evidences::new(),
            &committed,
            "warrant",
            &["codec::PROTOCOL_VERSION".to_owned()],
        )
        .unwrap();
        let kept_files = vec![(
            "codec.lib.wire".to_owned(),
            kept.files[0].1.clone().unwrap(),
        )];
        assert!(
            check(
                &groups(&changed, &origins()),
                None,
                &kept_files,
                "warrant",
                &all
            )
            .iter()
            .all(|d| !d.message.contains("PROTOCOL"))
        );
    }

    /// The same records in any order give the same file.
    #[test]
    fn deterministic() {
        let expected = file_text(&units("3", "1"));
        let mut units = units("3", "1");
        units.reverse();
        for unit in &mut units {
            unit.items.reverse();
            unit.ends.reverse();
            unit.wire.reverse();
        }
        assert_eq!(file_text(&units), expected);
    }

    fn keyed(krate: &str, key: &str) -> crate::facts::Keyed {
        crate::facts::Keyed {
            crate_name: krate.to_owned(),
            key: key.to_owned(),
        }
    }

    fn function(n: u128, path: &str) -> crate::facts::Function {
        crate::facts::Function {
            hash: h(n),
            path: path.to_owned(),
            line: None,
        }
    }

    /// `codec` with both claims on `encode_frame` and a round trip on
    /// `encode_save`, and the test units of a test pass: `codec`'s unit
    /// tests and `frames`, an integration test, with the given tests.
    fn evidence_units(tests: &[(&str, &str, CodecProperty, &str)]) -> (Vec<Facts>, Vec<Facts>) {
        let mut units = units("3", "1");
        let codec = &mut units[1];
        codec.functions = vec![
            function(1, "encode_frame"),
            function(2, "decode_frame"),
            function(3, "encode_save"),
            function(7, "decode_save"),
        ];
        let claim = |encoder: u128, key: &str, property, decoder: u128, dkey: &str| {
            crate::facts::CodecClaim {
                encoder: h(encoder),
                property,
                encoder_key: key.to_owned(),
                decoder: h(decoder),
                decoder_keyed: keyed("codec", dkey),
                decoder_path: dkey.trim_start_matches("codec::").to_owned(),
            }
        };
        codec.codec = vec![
            claim(
                1,
                "codec::encode_frame",
                CodecProperty::Roundtrip,
                2,
                "codec::decode_frame",
            ),
            claim(
                1,
                "codec::encode_frame",
                CodecProperty::Canonical,
                2,
                "codec::decode_frame",
            ),
            claim(
                3,
                "codec::encode_save",
                CodecProperty::Roundtrip,
                7,
                "codec::decode_save",
            ),
        ];
        let mut test_units: BTreeMap<&str, Facts> = BTreeMap::new();
        for (krate, test, property, which) in tests {
            let unit = test_units.entry(krate).or_insert_with(|| Facts {
                crate_name: (*krate).to_owned(),
                kind: "test".to_owned(),
                ..Facts::default()
            });
            let (encoder, decoder) = match *which {
                "frame" => ("codec::encode_frame", "codec::decode_frame"),
                "save" => ("codec::encode_save", "codec::decode_save"),
                // Only the encoder: its decode closure reaches another
                // function.
                _ => ("codec::encode_frame", "codec::decode_save"),
            };
            unit.tested.push(crate::facts::Tested {
                test: (*test).to_owned(),
                property: *property,
                encoder: keyed("codec", encoder),
                decoder: keyed("codec", decoder),
            });
        }
        (units, test_units.into_values().collect())
    }

    #[test]
    fn evidence_lines() {
        let (units, tests) = evidence_units(&[
            (
                "frames",
                "roundtrip_frames",
                CodecProperty::Roundtrip,
                "frame",
            ),
            ("codec", "tests::listed", CodecProperty::Roundtrip, "frame"),
            ("codec", "tests::half", CodecProperty::Canonical, "half"),
        ]);
        let found = evidence(&units, &tests);
        assert_eq!(found.codec.keys().collect::<Vec<_>>(), ["codec.lib.wire"]);
        let lines: Vec<String> = found.codec["codec.lib.wire"]
            .iter()
            .map(Evidence::render)
            .collect();
        assert_eq!(
            lines,
            [
                "roundtrip codec::encode_frame -> codec::decode_frame: tested by \
                 `codec::tests::listed`, `frames::roundtrip_frames`",
                "canonical codec::encode_frame -> codec::decode_frame: not tested",
                "roundtrip codec::encode_save -> codec::decode_save: not tested",
            ]
        );
        for (line, evidence) in lines.iter().zip(&found.codec["codec.lib.wire"]) {
            assert_eq!(Evidence::parse(line).as_ref(), Some(evidence));
        }
        for bad in [
            "roundtrip a -> b: tested by a",
            "roundtrip a -> b: tested by `b`, `a`",
            "roundtrip a -> b: tested by ``",
            "roundtrip a b: not tested",
            "both a -> b: not tested",
            "roundtrip a -> b",
        ] {
            assert_eq!(Evidence::parse(bad), None, "{bad}");
        }

        // The lines go after the blocks, and read back.
        let groups = groups(&units, &origins());
        let written = write(&groups, &found, &[], "warrant", &[]).unwrap();
        let text = written.files[0].1.clone().unwrap();
        let parsed = WireFile::parse(&text).unwrap();
        assert_eq!(parsed.evidence, found.codec["codec.lib.wire"]);
        assert_eq!(parsed.blocks.len(), 2);
        assert!(
            text.ends_with(&format!("\n\n{}\n", lines.join("\n"))),
            "{text}"
        );
        assert_eq!(parsed.render(), text);
        assert_eq!(
            written
                .evidence
                .iter()
                .map(|(.., outcome)| outcome.clone())
                .collect::<Vec<_>>(),
            [const { EvidenceOutcome::Added }; 3]
        );

        // A file with only evidence lines: an encoder crate that defines
        // no constant.
        let only = WireFile {
            crate_name: "codec".to_owned(),
            kind: "lib".to_owned(),
            blocks: Vec::new(),
            evidence: found.codec["codec.lib.wire"].clone(),
            golden: Vec::new(),
            outside: Vec::new(),
        };
        assert_eq!(WireFile::parse(&only.render()).unwrap(), only);
        let written = write(&[], &found, &[], "warrant", &[]).unwrap();
        assert_eq!(
            written.files,
            [("codec.lib.wire".to_owned(), Some(only.render()))]
        );
    }

    /// Golden lines (M4c): a test's `golden` record whose function is a
    /// root of a group, matched by crate and key, is a line in the group's
    /// file, with the file's count of values; lines render and read back;
    /// `write` reports them, and `check` finds a line added, changed or
    /// gone; a kept block with a line that counts values is tested.
    #[test]
    fn golden_lines() {
        let units = units("3", "1");
        outside_lines(&units);
        let groups = groups(&units, &origins());
        let golden_test = |krate: &str, test: &str, root: &str, path: &str| Facts {
            crate_name: krate.to_owned(),
            kind: "test".to_owned(),
            golden: vec![crate::facts::Golden {
                test: test.to_owned(),
                root: keyed("codec", root),
                path: path.to_owned(),
            }],
            ..Facts::default()
        };
        let tests = vec![
            golden_test(
                "codec",
                "tests::golden",
                "codec::encode_frame",
                "codec/golden/a.hex",
            ),
            golden_test(
                "frames",
                "golden_frames",
                "codec::decode_frame",
                "codec/golden/a.hex",
            ),
            golden_test(
                "frames",
                "golden_save",
                "codec::encode_save",
                "codec/golden/save.hex",
            ),
            // Not a root: no line.
            golden_test("frames", "helper", "codec::put", "codec/golden/put.hex"),
            // A root's key, of another crate: no line.
            golden_test(
                "frames",
                "other",
                "codec::encode_frame",
                "codec/golden/b.hex",
            ),
        ];
        let mut tests = tests;
        tests[4].golden[0].root.crate_name = "types".to_owned();
        let header = crate::golden::GOLDEN_HEADER;
        let read = |path: &str| match path {
            "codec/golden/a.hex" => Some(format!("{header}\n0 f0\n1 f1\n")),
            "codec/golden/save.hex" => Some("nonsense\n".to_owned()),
            _ => None,
        };
        let mut found = evidence(&units, &tests);
        (found.golden, found.outside) = golden(&groups, &units, &tests, &read);
        // Both of the protocol's roots are covered: nothing is outside.
        assert_eq!(found.outside, BTreeMap::new());
        let lines: Vec<String> = found.golden["codec.lib.wire"]
            .iter()
            .map(GoldenEvidence::render)
            .collect();
        assert_eq!(
            lines,
            [
                "golden codec::PROTOCOL_VERSION `codec/golden/a.hex`: 2 values, by \
                 `codec::tests::golden`, `frames::golden_frames`",
                "golden codec::SAVE_VERSION `codec/golden/save.hex`: not a golden file, by \
                 `frames::golden_save`",
            ]
        );
        for (line, golden) in lines.iter().zip(&found.golden["codec.lib.wire"]) {
            assert_eq!(GoldenEvidence::parse(line).as_ref(), Some(golden));
        }
        for bad in [
            "golden codec::V `a.hex`: 2 values",
            "golden codec::V `a.hex`: 2 value, by `t`",
            "golden codec::V `a.hex`: 1 values, by `t`",
            "golden codec::V `a.hex`: 02 values, by `t`",
            "golden codec::V `a.hex`: 2 values, by `b`, `a`",
            "golden codec::V `a.hex`: 2 values, by t",
            "golden codec::V a.hex: 2 values, by `t`",
            "golden  `a.hex`: 2 values, by `t`",
            "golden codec::V `../a.hex`: 2 values, by `t`",
            "golden codec::V `/a.hex`: 2 values, by `t`",
            "golden codec::V `a//b.hex`: 2 values, by `t`",
        ] {
            assert_eq!(GoldenEvidence::parse(bad), None, "{bad}");
        }
        assert_eq!(
            GoldenEvidence::parse("golden codec::V `a.hex`: no file, by `t`").map(|g| g.values),
            Some(GoldenValues::Missing)
        );

        // Written after the codec claims' lines, and read back.
        let written = write(&groups, &found, &[], "warrant", &[]).unwrap();
        let text = written.files[0].1.clone().unwrap();
        assert!(
            text.ends_with(
                "\n\ngolden codec::PROTOCOL_VERSION `codec/golden/a.hex`: 2 values, by \
                 `codec::tests::golden`, `frames::golden_frames`\n\
                 golden codec::SAVE_VERSION `codec/golden/save.hex`: not a golden file, by \
                 `frames::golden_save`\n"
            ),
            "{text}"
        );
        let parsed = WireFile::parse(&text).unwrap();
        assert_eq!(parsed.golden, found.golden["codec.lib.wire"]);
        assert_eq!(parsed.render(), text);
        let repeated =
            format!("{text}golden codec::SAVE_VERSION `codec/golden/save.hex`: 1 value, by `t`\n");
        assert_eq!(
            WireFile::parse(&repeated).unwrap_err().to_string(),
            "line 52: a second evidence line for `golden codec::SAVE_VERSION \
             `codec/golden/save.hex``"
                .replace("52", &repeated.lines().count().to_string())
        );
        assert!(
            written.to_string().contains(
                "codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/a.hex`: \
                           added, 2 values, by `codec::tests::golden`, `frames::golden_frames`\n"
            ),
            "{written}"
        );
        let committed = vec![("codec.lib.wire".to_owned(), text.clone())];
        let all = |_: &str| true;
        assert_eq!(
            check(&groups, Some(&found), &committed, "warrant", &all),
            []
        );

        // A value added to the file, one test gone and the save's file
        // fixed: changed lines, stale; then a line gone.
        let more = |path: &str| match path {
            "codec/golden/a.hex" => Some(format!("{header}\n0 f0\n1 f1\n2 f2\n")),
            "codec/golden/save.hex" => Some(format!("{header}\n0 00\n")),
            _ => None,
        };
        let now = Evidences {
            golden: golden(&groups, &units, &tests[1..3], &more).0,
            ..found.clone()
        };
        let stale: Vec<String> = check(&groups, Some(&now), &committed, "warrant", &all)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            stale,
            [
                "error: `warrant/codec.lib.wire` is stale: the golden line for \
                 `codec/golden/a.hex` under `codec::PROTOCOL_VERSION` changed\n  \
                 = note: the file records: 2 values, by `codec::tests::golden`, \
                 `frames::golden_frames`\n  \
                 = note: now: 3 values, by `frames::golden_frames`\n  \
                 = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n",
                "error: `warrant/codec.lib.wire` is stale: the golden line for \
                 `codec/golden/save.hex` under `codec::SAVE_VERSION` changed\n  \
                 = note: the file records: not a golden file, by `frames::golden_save`\n  \
                 = note: now: 1 value, by `frames::golden_save`\n  \
                 = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n",
            ]
        );
        let none = Evidences {
            golden: golden(&groups, &units, &tests[2..3], &more).0,
            ..found.clone()
        };
        let messages: Vec<String> = check(&groups, Some(&none), &committed, "warrant", &all)
            .iter()
            .map(|d| d.message.clone())
            .collect();
        assert_eq!(
            messages[1],
            "`warrant/codec.lib.wire` is stale: it has a golden line for \
             `codec/golden/a.hex` under `codec::PROTOCOL_VERSION`, which no test checks"
        );
        let rewritten = write(&groups, &none, &committed, "warrant", &[]).unwrap();
        assert_eq!(
            rewritten
                .to_string()
                .lines()
                .filter(|line| line.contains(" golden "))
                .collect::<Vec<_>>(),
            [
                "codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/a.hex`: removed: \
                 no test checks it against the group any more",
                "codec.lib.wire: golden codec::SAVE_VERSION `codec/golden/save.hex`: 1 value, by \
                 `frames::golden_save` (was not a golden file, by `frames::golden_save`)",
            ]
        );
        // With no golden lines in the run, the old file's are new to it.
        let added = check(&groups, Some(&found), &[], "warrant", &all);
        assert!(
            added.iter().any(|d| d.message
                == "`warrant/codec.lib.wire` has no golden line for \
                    `codec/golden/a.hex` under `codec::PROTOCOL_VERSION`, which a test checks"),
            "{added:?}"
        );

        // A kept block is tested with a line that counts values, and
        // asserted with none or one that does not.
        let mut file = parsed.clone();
        for block in &mut file.blocks {
            block.kept_from = Some(Digest(1));
        }
        let levels: Vec<Level> = file.blocks.iter().map(|b| file.level(b)).collect();
        assert_eq!(levels, [Level::Tested, Level::Asserted]);
        file.golden.clear();
        assert_eq!(file.level(&file.blocks[0]), Level::Asserted);
    }

    #[test]
    fn what_wire_writes_and_check_finds_of_evidence() {
        let (units, tests) = evidence_units(&[
            (
                "frames",
                "roundtrip_frames",
                CodecProperty::Roundtrip,
                "frame",
            ),
            (
                "frames",
                "canonical_frames",
                CodecProperty::Canonical,
                "frame",
            ),
        ]);
        let groups = groups(&units, &origins());
        let found = evidence(&units, &tests);
        let written = write(&groups, &found, &[], "warrant", &[]).unwrap();
        let committed = vec![(
            "codec.lib.wire".to_owned(),
            written.files[0].1.clone().unwrap(),
        )];
        let all = |_: &str| true;
        assert_eq!(
            check(&groups, Some(&found), &committed, "warrant", &all),
            []
        );

        // The canonical test is removed: the claim is not tested, the file
        // stale.
        let (_, fewer) = evidence_units(&[(
            "frames",
            "roundtrip_frames",
            CodecProperty::Roundtrip,
            "frame",
        )]);
        let now = evidence(&units, &fewer);
        let stale = check(&groups, Some(&now), &committed, "warrant", &all);
        assert_eq!(stale.len(), 1, "{stale:?}");
        assert_eq!(
            stale[0].to_string(),
            "error: `warrant/codec.lib.wire` is stale: the evidence for `canonical \
             codec::encode_frame -> codec::decode_frame` changed\n  \
             = note: the file records: tested by `frames::canonical_frames`\n  \
             = note: now: not tested\n  \
             = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n"
        );
        // Not compared when the run gathered no evidence.
        assert_eq!(check(&groups, None, &committed, "warrant", &all), []);
        let rewritten = write(&groups, &now, &committed, "warrant", &[]).unwrap();
        assert!(!rewritten.refused());
        assert_eq!(rewritten.files.len(), 1);
        assert_eq!(
            rewritten
                .to_string()
                .lines()
                .filter(|l| l.contains("canonical"))
                .collect::<Vec<_>>(),
            [
                "codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: not tested \
              (was tested by `frames::canonical_frames`)"
            ]
        );

        // A claim removed, and one added.
        let mut changed = units.clone();
        changed[1].codec.remove(2);
        changed[1].codec[0].property = CodecProperty::Canonical;
        changed[1].codec[1].encoder_key = "codec::encode_save".to_owned();
        changed[1].codec[1].encoder = h(3);
        let now = evidence(&changed, &tests);
        let mut messages: Vec<String> = check(&groups, Some(&now), &committed, "warrant", &all)
            .iter()
            .map(|d| d.message.clone())
            .collect();
        messages.sort();
        assert_eq!(
            messages,
            [
                "`warrant/codec.lib.wire` has no evidence line for `canonical codec::encode_save \
                 -> codec::decode_frame`, which a claim makes",
                "`warrant/codec.lib.wire` is stale: it has an evidence line for `roundtrip \
                 codec::encode_frame -> codec::decode_frame`, which no claim makes",
                "`warrant/codec.lib.wire` is stale: it has an evidence line for `roundtrip \
                 codec::encode_save -> codec::decode_save`, which no claim makes",
            ]
        );
        let rewritten = write(&groups, &now, &committed, "warrant", &[]).unwrap();
        let outcomes: Vec<(String, EvidenceOutcome)> = rewritten
            .evidence
            .iter()
            .map(|(_, line, outcome)| (line.subject(), outcome.clone()))
            .collect();
        assert_eq!(
            outcomes,
            [
                (
                    "roundtrip codec::encode_frame -> codec::decode_frame".to_owned(),
                    EvidenceOutcome::Removed
                ),
                (
                    "canonical codec::encode_frame -> codec::decode_frame".to_owned(),
                    EvidenceOutcome::Unchanged
                ),
                (
                    "canonical codec::encode_save -> codec::decode_frame".to_owned(),
                    EvidenceOutcome::Added
                ),
                (
                    "roundtrip codec::encode_save -> codec::decode_save".to_owned(),
                    EvidenceOutcome::Removed
                ),
            ]
        );
    }
}
