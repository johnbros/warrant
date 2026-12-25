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
//! # warrant facts v21: crate `store` (lib), warrant-lint 0.0.0
//! fn→3f1c…→pricing::quote→effects(db_read)→
//! fn→a07e…→pricing::sales_tax
//! impl→5b2d…→9c40…→inherits
//! call→3f1c…→77e1…
//! item→3f1c…→pricing::quote→fn→1b0e5c2d7a9f3e41
//! uses→3f1c…→c2d0…
//! end→3f1c…→core→core::num::<impl u32>::to_le_bytes→written
//! snapshot→# warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.
//! snapshot→pricing::quote = effects(db_read)
//! ```
//!
//! One record per line, fields separated by tabs (no path, claims or marks
//! contain one), records sorted, without repeats:
//!
//! - `fn <hash> <path>` for every function of the unit, with or without
//!   claims, and, for one with a line in the claims snapshot, two more
//!   fields: that line's claims and marks (empty for none), as the snapshot
//!   writes them. Sorted by hash. Since v3 (#52) that includes a function
//!   whose claims come from a claims-table entry, marked `table`, which
//!   before had no line and read as having no claims; since v6 (#61) the
//!   marks include `warn(...)`, for findings left at warn level.
//! - `impl <impl> <trait method>` for each impl method of a trait in the
//!   workspace, followed by `inherits` when the impl has no claims of its
//!   own and is held to the trait method's declared contract.
//! - `call <caller> <callee>`: the caller's body (its closures and `async`
//!   blocks included) names the callee, a function of this unit or of
//!   another workspace member: a call, a method call (resolved to the impl
//!   where instance resolution can), an overloaded operator or implicit
//!   `Deref`, a function passed as a value; and, where the lint computes
//!   them for a function with claims, the destructors it runs.
//! - `reached <caller> <impl>` (v9, M3c): the impls a function with claims
//!   reaches through generic code or a conversion to `dyn`, where the
//!   lint's check computed them. Before v9 these were `call` records; they
//!   depend on the check's verdicts (an impl is reached when it does more
//!   than its table entry), so fingerprints, which are computed before any
//!   body is checked, leave them out, and they have a record of their own.
//!   Everything that joins callers reads them as calls.
//! - `exceeds <impl> <trait method> <entry> <treated> <more> <entry note>
//!   <does>...` (v2, M2c) for each impl method of the unit with no
//!   `#[warrant]` that the lint checked quietly against a table entry for
//!   its trait method and that does not keep to it: the trait method as the
//!   table names it, the entry's claims, the claims calls to it in its own
//!   crate are checked against (the entry's less the properties it misses,
//!   or `(unknown)` when it has an effect the entry does not allow or an
//!   unknown call), whether it does more or only may (v4, #56: `does`, or
//!   `may <calls>` when everything it does beyond the entry is a call whose
//!   claims are unknown, followed by those calls as the lint's warning
//!   names them), the note saying where the entry comes from, and what it
//!   does beyond the entry, each completing "it ...", in the order found.
//! - `vouched <caller> <held> <claims> <impl> <used> <at> <via>` (v2, M2c)
//!   for each place a function with claims took a table entry's word for an
//!   impl method with no `#[warrant]` of a workspace crate, its own or
//!   another: `held` says how the caller holds its claims (`declared`,
//!   `default`, `trait <trait method>` for an impl held to its trait
//!   method's declared contract, `quiet <trait method>` for an impl checked
//!   quietly against a table entry), `claims` are what its body is checked
//!   against, `used` the claims the check took for the impl, `at` where in
//!   the caller's body (v7, #73: a [`Location`], `path:line:column` with the
//!   path relative to the workspace root, or `(unknown)`), and `via` what
//!   the caller does, completing "`caller` ...".
//! - `follows <caller> <helper> <lint>...` (v5, #66) for each function of
//!   the unit with claims that the lint followed a call from into `helper`,
//!   a function of the unit with no claims, checking the helper's body (and
//!   those of the functions with none it calls) against the caller's claims
//!   instead of reporting an unknown callee: followed by the lints of what
//!   it found there beyond them, by name, sorted (none: the helper keeps to
//!   them), whether reported or silenced at the call.
//! - `item <hash> <path> <kind> <digest>` (v8, M3c) for every item of the
//!   unit a fingerprint covers (`docs/DESIGN.md`, *Fingerprints*):
//!   functions and methods, structs, enums, unions, type aliases and
//!   associated types (`type`), constants (`const`), statics, and
//!   `macro_rules!` macros; its path as the claims snapshot prints a
//!   function's, and its own digest, of its source tokens
//!   ([`crate::fingerprint::item_digest`]). A last field, `cfg` (v19,
//!   #124), when those tokens hold a `cfg`
//!   ([`crate::fingerprint::holds_cfg`]).
//! - `uses <from> <to>` (v8) for each item of the unit or of another
//!   workspace member that an item of the unit refers to, other than by a
//!   `call` edge: a type, constant, static or macro it names or whose code
//!   produced it, a type of its expressions, a function used as a value or
//!   called from a constant's body, a trait impl its generic callees or its
//!   open ends may run, a type's destructor.
//! - `end <from> <crate> <path> <how>` (v8) for each item outside the unit
//!   that an item of the unit reaches, by its crate and its path as rustc
//!   prints it without re-exports (`core::num::<impl u32>::to_le_bytes`):
//!   `written` when named in the item's own tokens or a local macro's,
//!   `expanded` when a macro from outside the unit or a desugaring produced
//!   it, and `open` for a call that resolves to no one function (through
//!   `dyn Trait`, a function value, or a generic parameter), named by the
//!   trait method, or by the function value's type with crate `-`.
//! - `fp <hash> <digest>` (v9, M3c) for each function of the unit, when
//!   `dylint.toml` names a verifier (`[warrant_lint] verifier`): its
//!   fingerprint as the lint computed it, the one a proofs file's entry
//!   for it must match to be honoured (`crate::proofs`).
//! - `site <hash> <at> <key> <body>` (v10, M3c; `body` since v16, #111) for
//!   each function of the unit, when `dylint.toml` names a verifier: where
//!   its definition starts (rustc's `def_span`, the signature from its
//!   visibility on, as a [`Location`], or `(unknown)`), its definition path
//!   in the form rustc gives file names
//!   (`DefPath::to_filename_friendly_no_crate`: `{impl#0}-half`,
//!   `table-get`), and where its body's block starts and ends (an
//!   [`Extent`], `src/lib.rs:12:30-14:2`, or `(unknown)`). `cargo warrant
//!   prove` joins Flux's output to the unit's functions by the first two,
//!   and pins an error Flux names no item for to the function whose body
//!   holds it by the third (`crate::prove`).
//! - `flux <hash> <depth> <scope> <attribute>` (v11, #102) for each Flux
//!   attribute that changes what Flux's verdict on a function of the unit
//!   means, when `dylint.toml` names a verifier: found on the function
//!   (depth 0) or on an item around it (1 for the item it is in, and so on
//!   out to the crate root), which `scope` names (`fn`, `impl`, `trait`,
//!   `mod <path>`, `crate`, `fn <path>` for an enclosing function), as
//!   [`crate::flux::attributes`] writes it, or `(unread: <where from>)`
//!   when the item's attributes may come from a macro the lint can't see
//!   into. `cargo warrant prove` reads them with [`crate::flux::Marks`].
//! - `gap <hash> <at> <what>...` (v18, #118) for each thing in a function's
//!   body, its closures included, that Flux passes without checking
//!   ([`GapKind`]), when `dylint.toml` names a verifier: where it is, a
//!   [`Location`] or `(unknown)`, then `shift <bits> <mask> <code>` (a
//!   shift whose amount the lint can't bound below the bits; the mask, since
//!   v21, is what would: `63`, or `(usize::BITS - 1)`, #127), `pointer <code>` (a call
//!   through a function pointer), `drop <type>` (a destructor from outside
//!   the workspace, or of the type behind a `dyn`), or `unread` (the body could not be read). `cargo
//!   warrant prove` records no proof of such a function.
//! - `rests <hash> <callee> <how> <path>` (v18, #118), with them,
//!   for each function of the workspace a function's body may run, which
//!   its proof rests on: `how` is `calls` (called, or an impl's method that
//!   a call through a generic parameter or a `dyn` may run) or `drops` (the
//!   destructor of a value it owns), and the callee is named by its path as
//!   this unit's claims snapshot would print it, from its crate's name when
//!   it is another's.
//! - `wire <root> <constant> <crate> <path> <value> <root key>` (v12,
//!   M4a) for each function of the unit with a `wire(version = PATH)` claim
//!   (a *root*): the version constant it names, by its hash, its crate and
//!   its path as `cargo warrant wire` prints it (the crate's name, then the
//!   path the claims snapshot would print), and its value as rustc
//!   evaluates it, in decimal; then the root's key (v17, M4c), as a `codec`
//!   record names an encoder, so that `golden` records can name it.
//!   `cargo warrant wire` and `check` group the roots by constant across
//!   the workspace (`crate::wire`).
//! - `also <root> <constant> <crate> <path> <value> <root key>` (v15,
//!   #106) for each `also = PATH` of a root's `wire(...)` claim: a further
//!   version constant of the root's group, written as the `wire` record
//!   writes the group's own.
//! - `given <impl> <crate> <trait>` (v13, #103) for each method of an impl
//!   of a trait outside the workspace (std's `Write`, `From`), for a type
//!   of the workspace, that the unit hands to generic code: the impl is
//!   selected by the bounds of a call into a function of the workspace,
//!   its own or another crate's, or by a conversion to `dyn Trait`. The
//!   trait is named by its crate and its path as rustc prints it without
//!   re-exports (`core::io::write::Write`). The generic code may be in a
//!   crate that does not depend on the impl's, and so can't see it: the
//!   workspace scope's closure follows these from an open end at the
//!   trait (`crate::fingerprint::Joined`).
//! - `codec <encoder> <property> <encoder key> <decoder> <decoder crate>
//!   <decoder key> <decoder path>` (v14, M4b) for each `roundtrip(PATH)` or
//!   `canonical(PATH)` claim on a function of the unit (`property` is
//!   `roundtrip` or `canonical`): the encoder by its hash and its *key*,
//!   its claims snapshot path with every path in it printed from its
//!   defining crate, never through a re-export, and the crate's own by its
//!   name (`codec::encode_frame`, `<types::Frame as
//!   codec::Decode>::decode`), which reads the same from every crate, and
//!   the decoder the path names (an impl's method where it names a trait
//!   method through a type) by its hash, its crate, its key, and its path
//!   as `cargo warrant wire` prints it (the claims snapshot's, or, for
//!   another crate's, with no re-exports).
//!   `tested` records name the two by crate and key, since a crate's own
//!   test harness is another crate to rustc, whose hashes differ.
//! - `tested <test> <property> <encoder crate> <encoder key> <decoder
//!   crate> <decoder key>` (v14, M4b), only in a test unit (kind `test`,
//!   below): a test of the unit (a `#[test]` function, by its path in the
//!   unit) runs `warrant_testing::roundtrip` or `warrant_testing::canonical`
//!   (`property`), in its body or a local helper it calls, with an encode
//!   closure that reaches the encoder and a decode closure that reaches the
//!   decoder, each named by crate and key. `cargo warrant wire` matches
//!   them to the `codec` records of the encoders' units.
//! - `golden <test> <root crate> <root key> <path>` (v17, M4c), only in a
//!   test unit: a test of the unit runs `warrant_testing::golden` with an
//!   encode closure that reaches a function of the workspace which may be
//!   a wire root (one of the unit's own crate only if it is one), named by
//!   crate and key, and a string literal for the golden file, given as its
//!   path from the workspace root (`codec/golden/frames.hex`). `cargo
//!   warrant wire` matches the function to the `wire` records' root keys.
//! - `module <path>` (v20, #126) for each module of the unit, the crate's
//!   name first (`store::pricing`), the crate itself (`store`) among them,
//!   and `keys <level>`, the level `warrant_unmatched_default` has in the
//!   crate's root when it is not `warn`: `allow` (or `expect`) or `deny`
//!   (or `forbid`). From them `cargo-warrant` tells which keys of
//!   `dylint.toml`'s tables name nothing (`crate::unmatched`).
//! - `snapshot <line>`, once per line of the unit's rendered claims
//!   snapshot, in order; none when the unit has no snapshot file.
//!
//! A test unit (a target built with `--test`: a crate's unit tests, an
//! integration test, a binary's tests) has kind `test` in its header and
//! holds only `tested` and `golden` records (v14, M4b; v17, M4c): it has
//! no snapshot, and its
//! functions, edges and items are the crate's again, or tests.
//!
//! Claims that are empty are written `(none)`.
//!
//! The text depends only on the facts and the workspace's sources: no
//! timestamps or absolute paths (a location is relative to the workspace
//! root, so the same on every machine), and [`Facts::render`] sorts what it
//! is given.

use std::fmt;

use crate::fingerprint::{Digest, End, EndKind, Item, Kind};
use crate::{Claims, Marks};

/// The version in a facts file's first line. A reader rejects any other,
/// and `cargo-warrant` rechecks a unit whose facts carry another. `3` gave
/// functions whose claims come from a claims-table entry their line (#52),
/// so facts a v2 lint wrote, without them, are rechecked. `4` says in an
/// `exceeds` record whether the impl does more or only may (#56). `5` adds
/// `follows` records, and the `vouched` records found through the helpers
/// they name (#66). `6` leaves the records as they were, but a `fn`
/// record's marks may include `warn(...)` (snapshot v8, #61), which facts
/// a v5 lint wrote lack: `--consumers` would read a caller whose finding was
/// left at warn level as one that breaks, so they are rechecked. `7` gives
/// each `vouched` record the place in the caller's body (#73), so that
/// `check` can point at it. `8` adds the records fingerprints are computed
/// from (M3c): `item`, `uses` and `end`. `9` moves the impls reached
/// through generic code out of `call` into `reached`, and adds `fp` (M3c).
/// `10` adds `site`, for `cargo warrant prove` (M3c). `11` adds `flux`, the
/// Flux attributes `prove` reads (#102). `12` adds `wire`, the roots of wire
/// claims and their version constants (M4a). `13` adds `given`, the impls of
/// traits outside the workspace a unit hands to generic code (#103), and
/// the open ends and impls generic code outside the workspace reaches.
/// `14` adds `codec`, the round-trip and canonical-form claims, and test
/// units, of kind `test`, with their `tested` records (M4b). `15` adds
/// `also`, the further version constants of wire claims (#106). `16` gives
/// each `site` record the extent of the function's body (#111). `17` adds
/// the root's key to `wire` and `also`, and `golden` records in test units
/// (M4c). `18` adds `gap` and `rests`, what Flux's verdict on a function
/// does not cover (#118). `19` marks the items whose tokens hold a `cfg`
/// (#124). `20` adds `module` and `keys`, for the keys of `dylint.toml`
/// that name nothing (#126). `21` gives a `gap` record of a shift the mask
/// that would bound its amount (#127).
pub const FACTS_VERSION: u32 = 21;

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

/// A local impl method with no `#[warrant]` that does more than the table's
/// entry for its trait method (M2c): what its own crate's check found when
/// it checked the body quietly against the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exceeds {
    /// The impl method.
    pub impl_fn: DefHash,
    /// The trait method, as the table names it (`std::iter::Iterator::next`).
    pub trait_fn: String,
    /// The entry's claims, without assertions: what the body was checked
    /// against.
    pub entry: Claims,
    /// What calls to the impl in its own crate are checked against: the
    /// entry's claims less the properties the body misses, or `None`
    /// (unknown) if it has an effect the entry does not allow or calls
    /// something unknown.
    pub treated: Option<Claims>,
    /// `Some` when everything the body does beyond the entry is a call
    /// whose claims are unknown, so that it only may do more (#54, #56):
    /// those calls, as the lint's warning names them ("a function value of
    /// type `fn()` (through `fire`)"). `None` when it does more: it has an
    /// effect the entry does not allow, or misses a property.
    pub may: Option<String>,
    /// Where the entry comes from, as the lint's notes say it.
    pub entry_note: String,
    /// What the body does beyond the entry, each completing "it ...": "calls
    /// `std::time::Instant::now`, which has effect `clock`".
    pub does: Vec<String>,
}

/// How a function with claims holds them, as [`Vouched::held`] says.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Held {
    /// Its own `#[warrant]`.
    Declared,
    /// A default from `[warrant_lint.default]` that covers it.
    Default,
    /// An impl method with no claims of its own, held to its trait method's
    /// declared contract, named here.
    Trait(String),
    /// An impl method with no claims of its own, checked quietly against the
    /// table's entry for its trait method, named here.
    Quiet(String),
}

impl fmt::Display for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Held::Declared => f.write_str("declared"),
            Held::Default => f.write_str("default"),
            Held::Trait(name) => write!(f, "trait {name}"),
            Held::Quiet(name) => write!(f, "quiet {name}"),
        }
    }
}

impl Held {
    fn parse(text: &str) -> Option<Held> {
        match text {
            "declared" => Some(Held::Declared),
            "default" => Some(Held::Default),
            _ => match text.split_once(' ')? {
                ("trait", name) if !name.is_empty() => Some(Held::Trait(name.to_owned())),
                ("quiet", name) if !name.is_empty() => Some(Held::Quiet(name.to_owned())),
                _ => None,
            },
        }
    }
}

/// A place in a source file of the workspace: the file, relative to the
/// workspace root with `/` between its parts, and the line and column,
/// counted from 1, as rustc prints them after `-->` (#73). Never absolute,
/// so it is the same on every machine. Ordered by file, then line, then
/// column.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    /// The file, relative to the workspace root (`app/src/main.rs`).
    pub file: String,
    /// The line, from 1.
    pub line: u32,
    /// The column, from 1, in characters.
    pub column: u32,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.column)
    }
}

impl Location {
    /// Reads `app/src/main.rs:12:5`: a relative path with no tab or
    /// backslash, then a line and a column from 1.
    pub fn parse(text: &str) -> Option<Location> {
        let mut parts = text.rsplitn(3, ':');
        let column = parts.next()?.parse::<u32>().ok().filter(|&n| n > 0)?;
        let line = parts.next()?.parse::<u32>().ok().filter(|&n| n > 0)?;
        let file = parts.next()?;
        let absolute = file.starts_with('/') || file.as_bytes().get(1) == Some(&b':');
        if file.is_empty() || absolute || file.contains(['\t', '\\']) {
            return None;
        }
        Some(Location {
            file: file.to_owned(),
            line,
            column,
        })
    }
}

/// A stretch of a source file of the workspace (#111): where it starts, a
/// [`Location`], and the line and column, counted from 1, just past its
/// end, in the same file. Written `src/lib.rs:12:30-14:2`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extent {
    /// Where it starts.
    pub start: Location,
    /// The line it ends on, from 1.
    pub end_line: u32,
    /// The column just past its last character, from 1, in characters.
    pub end_column: u32,
}

impl fmt::Display for Extent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}:{}", self.start, self.end_line, self.end_column)
    }
}

impl Extent {
    /// Reads `src/lib.rs:12:30-14:2`: a [`Location`], `-`, then the line
    /// and column it ends at, not before where it starts.
    pub fn parse(text: &str) -> Option<Extent> {
        let (start, end) = text.rsplit_once('-')?;
        let start = Location::parse(start)?;
        let (line, column) = end.split_once(':')?;
        let end_line = line.parse::<u32>().ok().filter(|&n| n > 0)?;
        let end_column = column.parse::<u32>().ok().filter(|&n| n > 0)?;
        ((end_line, end_column) >= (start.line, start.column)).then_some(Extent {
            start,
            end_line,
            end_column,
        })
    }

    /// Whether `at` is in it: in its file, at or after its start and
    /// before its end.
    pub fn contains(&self, at: &Location) -> bool {
        at.file == self.start.file
            && (at.line, at.column) >= (self.start.line, self.start.column)
            && (at.line, at.column) < (self.end_line, self.end_column)
    }

    /// Whether `other` lies wholly in it.
    pub fn holds(&self, other: &Extent) -> bool {
        self.contains(&other.start)
            && (other.end_line, other.end_column) <= (self.end_line, self.end_column)
    }
}

/// A place where a function with claims took a table entry's word for an
/// impl method with no `#[warrant]` in the workspace (M2c).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vouched {
    /// The function, in this unit.
    pub caller: DefHash,
    /// How it holds its claims.
    pub held: Held,
    /// What its body is checked against.
    pub claims: Claims,
    /// The impl method, in this unit or another workspace crate's.
    pub impl_fn: DefHash,
    /// The claims the check took for it.
    pub used: Claims,
    /// Where in the caller's body (#73): the call, or the macro call it is
    /// part of; `None` if the lint could not say where relative to the
    /// workspace root.
    pub at: Option<Location>,
    /// What the caller does, completing "`caller` ...": "calls
    /// `std::iter::Iterator::count`, which may call
    /// `<store::ticks::Ticks as std::iter::Iterator>::next`".
    pub via: String,
}

/// A call from a function with claims into a local function with none that
/// the lint followed into its body, checking it against the caller's claims
/// (#66).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Follows {
    /// The function with claims, in this unit.
    pub caller: DefHash,
    /// The function with none, in this unit.
    pub helper: DefHash,
    /// The lints of what the check found the helper does beyond the
    /// caller's claims (`warrant_effects`), sorted; empty if it keeps to
    /// them.
    pub lints: Vec<String>,
}

/// Where a function is defined, for `cargo warrant prove` to join Flux's
/// output to (v10, M3c).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Site {
    /// The function.
    pub function: DefHash,
    /// Where its definition starts (rustc's `def_span`), `None` if the lint
    /// could not say where relative to the workspace root.
    pub at: Option<Location>,
    /// Its definition path in the form rustc gives file names
    /// (`{impl#0}-half`), which names Flux's dumps of the item.
    pub key: String,
    /// Where its body's block is (v16, #111), `None` if the lint could not
    /// say where relative to the workspace root.
    pub body: Option<Extent>,
}

/// A Flux attribute on a function or an item around it (v11, #102).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FluxRecord {
    /// The function.
    pub function: DefHash,
    /// The attribute, and where it is.
    pub attribute: crate::flux::Attribute,
}

/// Something in a function's body that Flux passes without checking (v18,
/// #118), so that its verdict on the function does not say it can't panic
/// there.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GapKind {
    /// A shift whose amount the lint can't bound.
    Shift {
        /// The number of bits the amount must be below: the shifted type's.
        bits: u64,
        /// What `&` bounds the amount with, as a program writes it: `63`,
        /// or `(usize::BITS - 1)` (v21, #127).
        mask: String,
        /// The shift, as the source writes it.
        code: String,
    },
    /// A call through a function pointer.
    Pointer {
        /// The call, as the source writes it.
        code: String,
    },
    /// A value whose destructor may run, of a type from outside the
    /// workspace or of the one behind a `dyn`.
    Drop {
        /// The type.
        name: String,
    },
    /// The body could not be read.
    Unread,
}

impl GapKind {
    /// The fields of its record.
    fn fields(&self) -> String {
        match self {
            GapKind::Shift { bits, mask, code } => format!("shift\t{bits}\t{mask}\t{code}"),
            GapKind::Pointer { code } => format!("pointer\t{code}"),
            GapKind::Drop { name } => format!("drop\t{name}"),
            GapKind::Unread => "unread".to_owned(),
        }
    }

    /// Reads [`GapKind::fields`].
    fn parse(fields: &[&str]) -> Option<GapKind> {
        match *fields {
            ["shift", bits, mask, code] if !mask.is_empty() && !code.is_empty() => {
                Some(GapKind::Shift {
                    bits: bits.parse().ok()?,
                    mask: mask.to_owned(),
                    code: code.to_owned(),
                })
            }
            ["pointer", code] if !code.is_empty() => Some(GapKind::Pointer {
                code: code.to_owned(),
            }),
            ["drop", name] if !name.is_empty() => Some(GapKind::Drop {
                name: name.to_owned(),
            }),
            ["unread"] => Some(GapKind::Unread),
            _ => None,
        }
    }
}

/// A [`GapKind`] and where it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Gap {
    /// Where it is, `None` if the lint could not say where relative to the
    /// workspace root.
    pub at: Option<Location>,
    /// What it is.
    pub kind: GapKind,
}

impl Gap {
    /// Why Flux's verdict on a function with it is no proof, and for a
    /// shift what to write instead.
    pub fn reason(&self) -> String {
        let at = self
            .at
            .as_ref()
            .map_or_else(String::new, |at| format!(" ({at})"));
        match &self.kind {
            GapKind::Shift { bits, mask, code } => {
                let most = bits - 1;
                format!(
                    "the shift `{code}`{at} panics if its amount is not in 0..={most}, which \
                     Flux does not check and warrant-lint can't rule out; bound the amount in \
                     the shift itself, as `n & {mask}` does"
                )
            }
            GapKind::Pointer { code } => format!(
                "`{code}`{at} calls through a function pointer, and Flux does not check that \
                 the function it calls can't panic"
            ),
            GapKind::Drop { name } => format!(
                "it may drop a `{name}`{at}, whose destructor is none the workspace defines, \
                 and Flux does not check that it can't panic"
            ),
            GapKind::Unread => {
                format!("warrant-lint could not read its body{at} for what Flux does not check")
            }
        }
    }
}

impl fmt::Display for Gap {
    /// As its record writes it, after the function.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.at {
            Some(at) => write!(f, "{at}")?,
            None => f.write_str(UNKNOWN)?,
        }
        write!(f, "\t{}", self.kind.fields())
    }
}

impl Gap {
    /// Reads the fields [`Gap`]'s `Display` writes.
    pub fn parse(fields: &[&str]) -> Option<Gap> {
        let (at, kind) = fields.split_first()?;
        Some(Gap {
            at: match *at {
                UNKNOWN => None,
                at => Some(Location::parse(at)?),
            },
            kind: GapKind::parse(kind)?,
        })
    }
}

/// How a function rests on another (v18, #118).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestKind {
    /// It calls it, or may, through a generic parameter or a `dyn`.
    Calls,
    /// It owns a value whose destructor it is.
    Drops,
}

impl RestKind {
    /// As the record writes it.
    pub const fn name(self) -> &'static str {
        match self {
            RestKind::Calls => "calls",
            RestKind::Drops => "drops",
        }
    }

    /// Reads [`RestKind::name`].
    pub fn parse(text: &str) -> Option<RestKind> {
        [RestKind::Calls, RestKind::Drops]
            .into_iter()
            .find(|kind| kind.name() == text)
    }
}

/// A function of the workspace that a function's body may run, so that a
/// proof of it rests on that one's (v18, #118).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rest {
    /// The function, in this unit.
    pub from: DefHash,
    /// The one it rests on, in this unit or another.
    pub to: DefHash,
    /// How.
    pub how: RestKind,
    /// The path of the one it rests on, as this unit's claims snapshot would
    /// print it: from its crate's name when it is another's.
    pub path: String,
}

/// A function with a `wire(version = PATH)` claim and the constant it names
/// (v12, M4a).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WireRoot {
    /// The function, in this unit.
    pub root: DefHash,
    /// The version constant, in any crate.
    pub constant: DefHash,
    /// The constant's crate.
    pub crate_name: String,
    /// The constant's path in its crate, as the claims snapshot prints a
    /// path (`PROTOCOL_VERSION`, `wire::VERSION`).
    pub path: String,
    /// Its value, in decimal, with a `-` if negative.
    pub value: String,
    /// The root's key ([`Keyed::key`], v17): how a `golden` record names
    /// it.
    pub key: String,
}

/// A method of an impl of a trait outside the workspace, for a type of the
/// workspace, that the unit hands to generic code (v13, #103).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Given {
    /// The impl method, in this unit or another workspace crate's.
    pub impl_fn: DefHash,
    /// The trait's crate.
    pub crate_name: String,
    /// The trait's path as rustc prints it, with no re-exports
    /// (`core::io::write::Write`).
    pub trait_path: String,
}

/// A codec claim's property (M4b): `roundtrip(PATH)` or `canonical(PATH)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CodecProperty {
    /// `decode(encode(x)) == x` for every value `x`.
    Roundtrip,
    /// One encoding per value: `encode(decode(b)) == b` for every `b`
    /// `decode` accepts.
    Canonical,
}

impl CodecProperty {
    /// Its name, as the claim and the records write it.
    pub fn name(self) -> &'static str {
        match self {
            CodecProperty::Roundtrip => "roundtrip",
            CodecProperty::Canonical => "canonical",
        }
    }

    /// Reads [`CodecProperty::name`].
    pub fn parse(text: &str) -> Option<CodecProperty> {
        match text {
            "roundtrip" => Some(CodecProperty::Roundtrip),
            "canonical" => Some(CodecProperty::Canonical),
            _ => None,
        }
    }
}

impl fmt::Display for CodecProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A function by its crate and its key, its path printed the same from
/// every crate (`codec::encode_frame`, `<types::Frame as
/// codec::Decode>::decode`): in the crate, in its own test harness, which is
/// another crate to rustc, and in an integration test (v14, M4b).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Keyed {
    /// The crate.
    pub crate_name: String,
    /// The claims snapshot's path, each path in it from its defining
    /// crate, the crate's own by its name.
    pub key: String,
}

/// A `roundtrip(PATH)` or `canonical(PATH)` claim on a function of the
/// unit (v14, M4b).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CodecClaim {
    /// The encoder, in this unit.
    pub encoder: DefHash,
    /// Which claim.
    pub property: CodecProperty,
    /// The encoder's key.
    pub encoder_key: String,
    /// The decoder, in any crate.
    pub decoder: DefHash,
    /// The decoder by crate and key.
    pub decoder_keyed: Keyed,
    /// Its path in its crate, as `cargo warrant wire` prints it.
    pub decoder_path: String,
}

/// A test that runs a `warrant_testing` check over an encoder and a decoder
/// (v14, M4b).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tested {
    /// The test, by its path in the test unit (`tests::frames`).
    pub test: String,
    /// The check it runs.
    pub property: CodecProperty,
    /// A function its encode closure reaches.
    pub encoder: Keyed,
    /// A function its decode closure reaches.
    pub decoder: Keyed,
}

/// A test that runs `warrant_testing::golden` over a function that may be
/// a wire root (v17, M4c).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Golden {
    /// The test, by its path in the test unit (`tests::golden_log`).
    pub test: String,
    /// A function its encode closure reaches.
    pub root: Keyed,
    /// The golden file, by its path from the workspace root, with `/`
    /// between its parts (`codec/golden/frames.hex`).
    pub path: String,
}

/// The level `warrant_unmatched_default` has in a crate's root (v20, #126).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyLevel {
    /// `allow`, or `expect`: nothing is reported.
    Allow,
    /// `warn`, its default.
    #[default]
    Warn,
    /// `deny`, or `forbid`: an error.
    Deny,
}

/// What the lint knows about one compiled unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The version of the lint that wrote them.
    pub lint_version: String,
    /// The crate's name.
    pub crate_name: String,
    /// `lib` or `bin`, as in the claims snapshot's file name; `test` for a
    /// test unit (v14), which holds only [`Facts::tested`].
    pub kind: String,
    /// Every function of the unit, with or without claims.
    pub functions: Vec<Function>,
    /// Each impl method of a trait method in the workspace.
    pub impls: Vec<ImplOf>,
    /// `(caller, callee)`.
    pub calls: Vec<(DefHash, DefHash)>,
    /// `(caller, impl)`: an impl a function with claims reaches through
    /// generic code or a conversion to `dyn` (v9).
    pub reached: Vec<(DefHash, DefHash)>,
    /// Each local impl method with no `#[warrant]` that does more than the
    /// table's entry for its trait method.
    pub exceeds: Vec<Exceeds>,
    /// Each place a function with claims took a table entry's word for an
    /// impl method with no `#[warrant]` in the workspace.
    pub vouched: Vec<Vouched>,
    /// Each call from a function with claims into a local function with
    /// none that the lint followed into its body.
    pub follows: Vec<Follows>,
    /// Every item a fingerprint covers, with its own digest (v8).
    pub items: Vec<Item>,
    /// `(from, to)`: an item refers to another, of the unit or of another
    /// workspace member, other than by a `call` edge (v8).
    pub uses: Vec<(DefHash, DefHash)>,
    /// What the unit's items reach outside it (v8).
    pub ends: Vec<End>,
    /// `(function, fingerprint)`, when the lint was given a verifier (v9).
    pub fingerprints: Vec<(DefHash, Digest)>,
    /// Where each function is defined, when the lint was given a verifier
    /// (v10).
    pub sites: Vec<Site>,
    /// The Flux attributes on each function and the items around it, when
    /// the lint was given a verifier (v11).
    pub flux: Vec<FluxRecord>,
    /// What Flux passes without checking in each function, when the lint
    /// was given a verifier (v18).
    pub gaps: Vec<(DefHash, Gap)>,
    /// The functions each function's body may run, with them (v18).
    pub rests: Vec<Rest>,
    /// The unit's wire roots and their version constants (v12).
    pub wire: Vec<WireRoot>,
    /// The further version constants its roots name with `also` (v15):
    /// `root` is the root, `constant` the `also` constant.
    pub also: Vec<WireRoot>,
    /// The impls of traits outside the workspace the unit hands to generic
    /// code (v13).
    pub given: Vec<Given>,
    /// The unit's round-trip and canonical-form claims (v14).
    pub codec: Vec<CodecClaim>,
    /// In a test unit, its tests' `warrant_testing` checks (v14).
    pub tested: Vec<Tested>,
    /// In a test unit, its tests' `warrant_testing::golden` calls (v17).
    pub golden: Vec<Golden>,
    /// The paths of the unit's modules, the crate's name first and itself
    /// among them (v20).
    pub modules: Vec<String>,
    /// The level `warrant_unmatched_default` has in its root (v20).
    pub key_level: KeyLevel,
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
        let mut reached = self.reached.clone();
        reached.sort();
        reached.dedup();
        for (caller, impl_fn) in reached {
            text.push_str(&format!("reached\t{caller}\t{impl_fn}\n"));
        }
        let mut records: Vec<String> = self
            .exceeds
            .iter()
            .map(|exceeds| {
                let mut record = format!(
                    "exceeds\t{}\t{}\t{}\t{}\t{}\t{}",
                    exceeds.impl_fn,
                    exceeds.trait_fn,
                    claims_field(&exceeds.entry),
                    exceeds
                        .treated
                        .as_ref()
                        .map_or_else(|| UNKNOWN.to_owned(), claims_field),
                    exceeds
                        .may
                        .as_ref()
                        .map_or_else(|| DOES.to_owned(), |calls| format!("{MAY}{calls}")),
                    exceeds.entry_note
                );
                for does in &exceeds.does {
                    record.push('\t');
                    record.push_str(does);
                }
                record
            })
            .collect();
        records.sort();
        records.dedup();
        let mut vouched: Vec<String> = self
            .vouched
            .iter()
            .map(|vouched| {
                format!(
                    "vouched\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    vouched.caller,
                    vouched.held,
                    claims_field(&vouched.claims),
                    vouched.impl_fn,
                    claims_field(&vouched.used),
                    vouched
                        .at
                        .as_ref()
                        .map_or_else(|| UNKNOWN.to_owned(), Location::to_string),
                    vouched.via
                )
            })
            .collect();
        vouched.sort();
        vouched.dedup();
        let mut follows: Vec<String> = self
            .follows
            .iter()
            .map(|follows| {
                let mut record = format!("follows\t{}\t{}", follows.caller, follows.helper);
                for lint in &follows.lints {
                    record.push('\t');
                    record.push_str(lint);
                }
                record
            })
            .collect();
        follows.sort();
        follows.dedup();
        let mut items: Vec<String> = self
            .items
            .iter()
            .map(|item| {
                format!(
                    "item\t{}\t{}\t{}\t{}{}",
                    item.hash,
                    item.path,
                    item.kind,
                    item.digest,
                    if item.cfg { "\tcfg" } else { "" }
                )
            })
            .collect();
        items.sort();
        items.dedup();
        let mut uses = self.uses.clone();
        uses.sort();
        uses.dedup();
        let uses = uses
            .into_iter()
            .map(|(from, to)| format!("uses\t{from}\t{to}"));
        let mut ends: Vec<String> = self
            .ends
            .iter()
            .map(|end| {
                format!(
                    "end\t{}\t{}\t{}\t{}",
                    end.from, end.crate_name, end.path, end.kind
                )
            })
            .collect();
        ends.sort();
        ends.dedup();
        let mut fingerprints = self.fingerprints.clone();
        fingerprints.sort();
        fingerprints.dedup();
        let fingerprints = fingerprints
            .into_iter()
            .map(|(function, digest)| format!("fp\t{function}\t{digest}"));
        let mut sites = self.sites.clone();
        sites.sort();
        sites.dedup();
        let sites = sites.into_iter().map(|site| {
            format!(
                "site\t{}\t{}\t{}\t{}",
                site.function,
                site.at
                    .as_ref()
                    .map_or_else(|| UNKNOWN.to_owned(), Location::to_string),
                site.key,
                site.body
                    .as_ref()
                    .map_or_else(|| UNKNOWN.to_owned(), Extent::to_string),
            )
        });
        let mut flux = self.flux.clone();
        flux.sort();
        flux.dedup();
        let flux = flux.into_iter().map(|record| {
            format!(
                "flux\t{}\t{}\t{}\t{}",
                record.function,
                record.attribute.depth,
                record.attribute.scope,
                record.attribute.text
            )
        });
        let mut gaps = self.gaps.clone();
        gaps.sort();
        gaps.dedup();
        let gaps = gaps
            .into_iter()
            .map(|(function, gap)| format!("gap\t{function}\t{gap}"));
        let mut rests = self.rests.clone();
        rests.sort();
        rests.dedup();
        let rests = rests.into_iter().map(|rest| {
            format!(
                "rests\t{}\t{}\t{}\t{}",
                rest.from,
                rest.to,
                rest.how.name(),
                rest.path
            )
        });
        let mut wire = self.wire.clone();
        wire.sort();
        wire.dedup();
        let wire = wire.into_iter().map(|root| {
            format!(
                "wire\t{}\t{}\t{}\t{}\t{}\t{}",
                root.root, root.constant, root.crate_name, root.path, root.value, root.key
            )
        });
        let mut also = self.also.clone();
        also.sort();
        also.dedup();
        let also = also.into_iter().map(|root| {
            format!(
                "also\t{}\t{}\t{}\t{}\t{}\t{}",
                root.root, root.constant, root.crate_name, root.path, root.value, root.key
            )
        });
        let mut given = self.given.clone();
        given.sort();
        given.dedup();
        let given = given.into_iter().map(|given| {
            format!(
                "given\t{}\t{}\t{}",
                given.impl_fn, given.crate_name, given.trait_path
            )
        });
        let mut codec = self.codec.clone();
        codec.sort();
        codec.dedup();
        let codec = codec.into_iter().map(|claim| {
            format!(
                "codec\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                claim.encoder,
                claim.property,
                claim.encoder_key,
                claim.decoder,
                claim.decoder_keyed.crate_name,
                claim.decoder_keyed.key,
                claim.decoder_path
            )
        });
        let mut tested = self.tested.clone();
        tested.sort();
        tested.dedup();
        let tested = tested.into_iter().map(|tested| {
            format!(
                "tested\t{}\t{}\t{}\t{}\t{}\t{}",
                tested.test,
                tested.property,
                tested.encoder.crate_name,
                tested.encoder.key,
                tested.decoder.crate_name,
                tested.decoder.key
            )
        });
        let mut golden = self.golden.clone();
        golden.sort();
        golden.dedup();
        let golden = golden.into_iter().map(|golden| {
            format!(
                "golden\t{}\t{}\t{}\t{}",
                golden.test, golden.root.crate_name, golden.root.key, golden.path
            )
        });
        let mut modules = self.modules.clone();
        modules.sort();
        modules.dedup();
        let modules = modules.into_iter().map(|path| format!("module\t{path}"));
        let key_level = match self.key_level {
            KeyLevel::Allow => Some("keys\tallow".to_owned()),
            KeyLevel::Warn => None,
            KeyLevel::Deny => Some("keys\tdeny".to_owned()),
        };
        for record in records
            .into_iter()
            .chain(vouched)
            .chain(follows)
            .chain(items)
            .chain(uses)
            .chain(ends)
            .chain(fingerprints)
            .chain(sites)
            .chain(flux)
            .chain(gaps)
            .chain(rests)
            .chain(wire)
            .chain(also)
            .chain(given)
            .chain(codec)
            .chain(tested)
            .chain(golden)
            .chain(modules)
            .chain(key_level)
        {
            text.push_str(&record);
            text.push('\n');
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
                ["reached", caller, impl_fn] => facts.reached.push((hash(caller)?, hash(impl_fn)?)),
                ["fp", function, digest] => facts
                    .fingerprints
                    .push((hash(function)?, Digest::parse(digest).ok_or_else(bad)?)),
                ["site", function, at, key, body] if !key.is_empty() && !key.contains(' ') => {
                    facts.sites.push(Site {
                        function: hash(function)?,
                        at: match at {
                            UNKNOWN => None,
                            at => Some(Location::parse(at).ok_or_else(bad)?),
                        },
                        key: key.to_owned(),
                        body: match body {
                            UNKNOWN => None,
                            body => Some(Extent::parse(body).ok_or_else(bad)?),
                        },
                    })
                }
                ["flux", function, depth, scope, text] if !scope.is_empty() && !text.is_empty() => {
                    facts.flux.push(FluxRecord {
                        function: hash(function)?,
                        attribute: crate::flux::Attribute {
                            depth: depth.parse().map_err(|_| bad())?,
                            scope: (*scope).to_owned(),
                            text: (*text).to_owned(),
                        },
                    })
                }
                ["module", path] if !path.is_empty() => facts.modules.push(path.to_owned()),
                ["keys", "allow"] => facts.key_level = KeyLevel::Allow,
                ["keys", "deny"] => facts.key_level = KeyLevel::Deny,
                ["gap", function, ref gap @ ..] => facts
                    .gaps
                    .push((hash(function)?, Gap::parse(gap).ok_or_else(bad)?)),
                ["rests", from, to, how, path] if !path.is_empty() => facts.rests.push(Rest {
                    from: hash(from)?,
                    to: hash(to)?,
                    how: RestKind::parse(how).ok_or_else(bad)?,
                    path: path.to_owned(),
                }),
                [
                    "exceeds",
                    impl_fn,
                    trait_fn,
                    entry,
                    treated,
                    more,
                    entry_note,
                    ref does @ ..,
                ] if !trait_fn.is_empty() && !entry_note.is_empty() => {
                    facts.exceeds.push(Exceeds {
                        impl_fn: hash(impl_fn)?,
                        trait_fn: trait_fn.to_owned(),
                        entry: parse_claims(entry).ok_or_else(bad)?,
                        treated: match treated {
                            UNKNOWN => None,
                            claims => Some(parse_claims(claims).ok_or_else(bad)?),
                        },
                        may: match more {
                            DOES => None,
                            _ => Some(
                                more.strip_prefix(MAY)
                                    .filter(|calls| !calls.is_empty())
                                    .ok_or_else(bad)?
                                    .to_owned(),
                            ),
                        },
                        entry_note: entry_note.to_owned(),
                        does: does.iter().map(|does| (*does).to_owned()).collect(),
                    })
                }
                ["vouched", caller, held, claims, impl_fn, used, at, via] if !via.is_empty() => {
                    facts.vouched.push(Vouched {
                        caller: hash(caller)?,
                        held: Held::parse(held).ok_or_else(bad)?,
                        claims: parse_claims(claims).ok_or_else(bad)?,
                        impl_fn: hash(impl_fn)?,
                        used: parse_claims(used).ok_or_else(bad)?,
                        at: match at {
                            UNKNOWN => None,
                            at => Some(Location::parse(at).ok_or_else(bad)?),
                        },
                        via: via.to_owned(),
                    })
                }
                ["follows", caller, helper, ref lints @ ..]
                    if lints.iter().all(|lint| !lint.is_empty()) =>
                {
                    facts.follows.push(Follows {
                        caller: hash(caller)?,
                        helper: hash(helper)?,
                        lints: lints.iter().map(|lint| (*lint).to_owned()).collect(),
                    })
                }
                ["item", hash_field, path, kind, digest, ref cfg @ ..]
                    if !path.is_empty() && matches!(cfg, [] | ["cfg"]) =>
                {
                    facts.items.push(Item {
                        hash: hash(hash_field)?,
                        path: path.to_owned(),
                        kind: Kind::parse(kind).ok_or_else(bad)?,
                        digest: Digest::parse(digest).ok_or_else(bad)?,
                        cfg: !cfg.is_empty(),
                    })
                }
                ["uses", from, to] => facts.uses.push((hash(from)?, hash(to)?)),
                ["wire", root, constant, crate_name, path, value, key]
                    if !crate_name.is_empty()
                        && !path.is_empty()
                        && is_integer(value)
                        && !key.is_empty() =>
                {
                    facts.wire.push(WireRoot {
                        root: hash(root)?,
                        constant: hash(constant)?,
                        crate_name: crate_name.to_owned(),
                        path: path.to_owned(),
                        value: value.to_owned(),
                        key: key.to_owned(),
                    })
                }
                ["also", root, constant, crate_name, path, value, key]
                    if !crate_name.is_empty()
                        && !path.is_empty()
                        && is_integer(value)
                        && !key.is_empty() =>
                {
                    facts.also.push(WireRoot {
                        root: hash(root)?,
                        constant: hash(constant)?,
                        crate_name: crate_name.to_owned(),
                        path: path.to_owned(),
                        value: value.to_owned(),
                        key: key.to_owned(),
                    })
                }
                ["given", impl_fn, crate_name, trait_path]
                    if !crate_name.is_empty() && !trait_path.is_empty() =>
                {
                    facts.given.push(Given {
                        impl_fn: hash(impl_fn)?,
                        crate_name: crate_name.to_owned(),
                        trait_path: trait_path.to_owned(),
                    })
                }
                [
                    "codec",
                    encoder,
                    property,
                    encoder_key,
                    decoder,
                    decoder_crate,
                    decoder_key,
                    decoder_path,
                ] if !encoder_key.is_empty()
                    && !decoder_crate.is_empty()
                    && !decoder_key.is_empty()
                    && !decoder_path.is_empty() =>
                {
                    facts.codec.push(CodecClaim {
                        encoder: hash(encoder)?,
                        property: CodecProperty::parse(property).ok_or_else(bad)?,
                        encoder_key: encoder_key.to_owned(),
                        decoder: hash(decoder)?,
                        decoder_keyed: Keyed {
                            crate_name: decoder_crate.to_owned(),
                            key: decoder_key.to_owned(),
                        },
                        decoder_path: decoder_path.to_owned(),
                    })
                }
                [
                    "tested",
                    test,
                    property,
                    encoder_crate,
                    encoder_key,
                    decoder_crate,
                    decoder_key,
                ] if [test, encoder_crate, encoder_key, decoder_crate, decoder_key]
                    .iter()
                    .all(|field| !field.is_empty()) =>
                {
                    facts.tested.push(Tested {
                        test: test.to_owned(),
                        property: CodecProperty::parse(property).ok_or_else(bad)?,
                        encoder: Keyed {
                            crate_name: encoder_crate.to_owned(),
                            key: encoder_key.to_owned(),
                        },
                        decoder: Keyed {
                            crate_name: decoder_crate.to_owned(),
                            key: decoder_key.to_owned(),
                        },
                    })
                }
                ["golden", test, root_crate, root_key, path]
                    if [test, root_crate, root_key, path]
                        .iter()
                        .all(|field| !field.is_empty()) =>
                {
                    facts.golden.push(Golden {
                        test: test.to_owned(),
                        root: Keyed {
                            crate_name: root_crate.to_owned(),
                            key: root_key.to_owned(),
                        },
                        path: path.to_owned(),
                    })
                }
                ["end", from, crate_name, path, kind]
                    if !crate_name.is_empty() && !path.is_empty() =>
                {
                    facts.ends.push(End {
                        from: hash(from)?,
                        crate_name: crate_name.to_owned(),
                        path: path.to_owned(),
                        kind: EndKind::parse(kind).ok_or_else(bad)?,
                    })
                }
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

/// Whether `text` is an integer in decimal as a `wire` record writes it:
/// digits with no leading zero, after a `-` for a negative one.
pub(crate) fn is_integer(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && text != "-0"
}

/// How a field holds claims that may be unknown.
const UNKNOWN: &str = "(unknown)";

/// An `exceeds` record's `<more>` for an impl that does more than its
/// entry.
const DOES: &str = "does";

/// What starts an `exceeds` record's `<more>` for an impl that may do
/// more, before the calls whose claims are unknown.
const MAY: &str = "may ";

/// How a field holds empty claims, which `Claims::parse` does not read.
const NO_CLAIMS: &str = "(none)";

/// Claims as a field: their text, or [`NO_CLAIMS`].
fn claims_field(claims: &Claims) -> String {
    if *claims == Claims::default() {
        NO_CLAIMS.to_owned()
    } else {
        claims.to_string()
    }
}

/// Reads a field [`claims_field`] wrote.
fn parse_claims(field: &str) -> Option<Claims> {
    if field == NO_CLAIMS {
        Some(Claims::default())
    } else {
        Claims::parse(field).ok()
    }
}

/// Reads ``# warrant facts v21: crate `store` (lib), warrant-lint 0.0.0``.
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
    if crate_name.is_empty() || !matches!(kind, "lib" | "bin" | "test") || lint_version.is_empty() {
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
                Function {
                    hash: h(6),
                    path: "legacy::sku".to_owned(),
                    line: Some((
                        Claims::parse("effects(db_read)").unwrap(),
                        Marks::parse("table").unwrap(),
                    )),
                },
                Function {
                    hash: h(8),
                    path: "pricing::quote_with_tax".to_owned(),
                    line: Some((
                        Claims::parse("effects(db_read)").unwrap(),
                        Marks::parse("warn(warrant_unknown_callee)").unwrap(),
                    )),
                },
            ],
            impls: vec![ImplOf {
                impl_fn: h(4),
                trait_fn: h(3),
                inherits: true,
            }],
            calls: vec![(h(2), h(1)), (h(1), h(2)), (h(2), h(1))],
            exceeds: vec![
                Exceeds {
                    impl_fn: h(5),
                    trait_fn: "std::iter::Iterator::next".to_owned(),
                    entry: Claims::parse("pure, deterministic").unwrap(),
                    treated: None,
                    may: None,
                    entry_note: "the claims on `std::iter::Iterator::next` come from the table"
                        .to_owned(),
                    does: vec![
                        "calls `std::time::Instant::now`, which has effect `clock`".to_owned(),
                        "calls `f`, whose claims are unknown".to_owned(),
                    ],
                },
                Exceeds {
                    impl_fn: h(7),
                    trait_fn: "std::ops::Drop::drop".to_owned(),
                    entry: Claims::parse("pure, deterministic").unwrap(),
                    treated: None,
                    may: Some("a function value of type `fn()` (through `fire`)".to_owned()),
                    entry_note: "the claims on `std::ops::Drop::drop` come from the table"
                        .to_owned(),
                    does: vec![
                        "calls `fire`, which calls a function value of type `fn()`, whose \
                         effects are unknown"
                            .to_owned(),
                    ],
                },
            ],
            vouched: vec![
                Vouched {
                    caller: h(2),
                    held: Held::Quiet("std::clone::Clone::clone".to_owned()),
                    claims: Claims::parse("deterministic").unwrap(),
                    impl_fn: h(5),
                    used: Claims::default(),
                    at: None,
                    via: "calls `<T as std::iter::Iterator>::next`".to_owned(),
                },
                Vouched {
                    caller: h(1),
                    held: Held::Declared,
                    claims: Claims::parse("pure").unwrap(),
                    impl_fn: h(5),
                    used: Claims::parse("pure, deterministic").unwrap(),
                    at: Location::parse("store/src/log.rs:12:5"),
                    via: "calls `<T as std::iter::Iterator>::next`".to_owned(),
                },
            ],
            follows: vec![
                Follows {
                    caller: h(3),
                    helper: h(2),
                    lints: vec![
                        "warrant_effects".to_owned(),
                        "warrant_unverified".to_owned(),
                    ],
                },
                Follows {
                    caller: h(1),
                    helper: h(2),
                    lints: Vec::new(),
                },
            ],
            items: vec![
                Item {
                    hash: h(2),
                    path: "pricing::sales_tax".to_owned(),
                    kind: Kind::Fn,
                    digest: Digest(0x0123_4567_89ab_cdef),
                    cfg: true,
                },
                Item {
                    hash: h(9),
                    path: "units::Qty".to_owned(),
                    kind: Kind::Type,
                    digest: Digest(0xfedc_ba98_7654_3210),
                    cfg: false,
                },
            ],
            uses: vec![(h(2), h(9)), (h(2), h(9))],
            ends: vec![
                End {
                    from: h(2),
                    crate_name: "core".to_owned(),
                    path: "core::num::<impl u32>::to_le_bytes".to_owned(),
                    kind: EndKind::Written,
                },
                End {
                    from: h(9),
                    crate_name: "-".to_owned(),
                    path: "fn(u32) -> u32".to_owned(),
                    kind: EndKind::Open,
                },
            ],
            fingerprints: vec![(h(2), Digest(0x1f2e_3d4c_5b6a_7980))],
            sites: vec![
                Site {
                    function: h(2),
                    at: Location::parse("store/src/pricing.rs:4:1"),
                    key: "pricing-sales_tax".to_owned(),
                    body: Extent::parse("store/src/pricing.rs:4:40-6:2"),
                },
                Site {
                    function: h(1),
                    at: None,
                    key: "{impl#0}-next".to_owned(),
                    body: None,
                },
            ],
            reached: vec![(h(1), h(5)), (h(1), h(5))],
            flux: vec![
                FluxRecord {
                    function: h(2),
                    attribute: crate::flux::Attribute {
                        depth: 1,
                        scope: "mod pricing".to_owned(),
                        text: "opts(check_overflow = \"none\")".to_owned(),
                    },
                },
                FluxRecord {
                    function: h(2),
                    attribute: crate::flux::Attribute {
                        depth: 0,
                        scope: "fn".to_owned(),
                        text: "trusted".to_owned(),
                    },
                },
            ],
            gaps: vec![
                (
                    h(2),
                    Gap {
                        at: Location::parse("store/src/pricing.rs:5:9"),
                        kind: GapKind::Shift {
                            bits: 64,
                            mask: "63".to_owned(),
                            code: "x >> n".to_owned(),
                        },
                    },
                ),
                (
                    h(2),
                    Gap {
                        at: Location::parse("store/src/pricing.rs:5:20"),
                        kind: GapKind::Pointer {
                            code: "f(x)".to_owned(),
                        },
                    },
                ),
                (
                    h(1),
                    Gap {
                        at: None,
                        kind: GapKind::Drop {
                            name: "guard::Guard".to_owned(),
                        },
                    },
                ),
                (
                    h(1),
                    Gap {
                        at: None,
                        kind: GapKind::Unread,
                    },
                ),
            ],
            rests: vec![
                Rest {
                    from: h(2),
                    to: h(12),
                    how: RestKind::Drops,
                    path: "<ids::Id as std::ops::Drop>::drop".to_owned(),
                },
                Rest {
                    from: h(1),
                    to: h(2),
                    how: RestKind::Calls,
                    path: "pricing::sales_tax".to_owned(),
                },
            ],
            wire: vec![
                WireRoot {
                    root: h(2),
                    constant: h(10),
                    crate_name: "store".to_owned(),
                    path: "PROTOCOL_VERSION".to_owned(),
                    value: "7".to_owned(),
                    key: "store::pricing::sales_tax".to_owned(),
                },
                WireRoot {
                    root: h(1),
                    constant: h(11),
                    crate_name: "ids".to_owned(),
                    path: "save::VERSION".to_owned(),
                    value: "-1".to_owned(),
                    key: "<store::log::LogLines as std::iter::Iterator>::next".to_owned(),
                },
            ],
            also: vec![WireRoot {
                root: h(2),
                constant: h(13),
                crate_name: "store".to_owned(),
                path: "RULES".to_owned(),
                value: "12".to_owned(),
                key: "store::pricing::sales_tax".to_owned(),
            }],
            given: vec![
                Given {
                    impl_fn: h(5),
                    crate_name: "core".to_owned(),
                    trait_path: "core::iter::traits::iterator::Iterator".to_owned(),
                },
                Given {
                    impl_fn: h(4),
                    crate_name: "core".to_owned(),
                    trait_path: "core::clone::Clone".to_owned(),
                },
            ],
            codec: vec![CodecClaim {
                encoder: h(2),
                property: CodecProperty::Roundtrip,
                encoder_key: "store::pricing::sales_tax".to_owned(),
                decoder: h(12),
                decoder_keyed: Keyed {
                    crate_name: "ids".to_owned(),
                    key: "<ids::Id as ids::Decode>::decode".to_owned(),
                },
                decoder_path: "Id::decode".to_owned(),
            }],
            tested: Vec::new(),
            golden: Vec::new(),
            modules: vec!["store::pricing".to_owned(), "store".to_owned()],
            key_level: KeyLevel::Deny,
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
            "# warrant facts v21: crate `store` (lib), warrant-lint 0.0.0\n\
             fn\t00000000000000000000000000000001\t<log::LogLines as std::iter::Iterator>::next\teffects(fs)\t\n\
             fn\t00000000000000000000000000000002\tpricing::sales_tax\n\
             fn\t00000000000000000000000000000003\torders::Notifier::notify\teffects(network)\ttrait\n\
             fn\t00000000000000000000000000000006\tlegacy::sku\teffects(db_read)\ttable\n\
             fn\t00000000000000000000000000000008\tpricing::quote_with_tax\teffects(db_read)\twarn(warrant_unknown_callee)\n\
             impl\t00000000000000000000000000000004\t00000000000000000000000000000003\tinherits\n\
             call\t00000000000000000000000000000001\t00000000000000000000000000000002\n\
             call\t00000000000000000000000000000002\t00000000000000000000000000000001\n\
             reached\t00000000000000000000000000000001\t00000000000000000000000000000005\n\
             exceeds\t00000000000000000000000000000005\tstd::iter::Iterator::next\tdeterministic, pure\t(unknown)\tdoes\tthe claims on `std::iter::Iterator::next` come from the table\tcalls `std::time::Instant::now`, which has effect `clock`\tcalls `f`, whose claims are unknown\n\
             exceeds\t00000000000000000000000000000007\tstd::ops::Drop::drop\tdeterministic, pure\t(unknown)\tmay a function value of type `fn()` (through `fire`)\tthe claims on `std::ops::Drop::drop` come from the table\tcalls `fire`, which calls a function value of type `fn()`, whose effects are unknown\n\
             vouched\t00000000000000000000000000000001\tdeclared\tpure\t00000000000000000000000000000005\tdeterministic, pure\tstore/src/log.rs:12:5\tcalls `<T as std::iter::Iterator>::next`\n\
             vouched\t00000000000000000000000000000002\tquiet std::clone::Clone::clone\tdeterministic\t00000000000000000000000000000005\t(none)\t(unknown)\tcalls `<T as std::iter::Iterator>::next`\n\
             follows\t00000000000000000000000000000001\t00000000000000000000000000000002\n\
             follows\t00000000000000000000000000000003\t00000000000000000000000000000002\twarrant_effects\twarrant_unverified\n\
             item\t00000000000000000000000000000002\tpricing::sales_tax\tfn\t0123456789abcdef\tcfg\n\
             item\t00000000000000000000000000000009\tunits::Qty\ttype\tfedcba9876543210\n\
             uses\t00000000000000000000000000000002\t00000000000000000000000000000009\n\
             end\t00000000000000000000000000000002\tcore\tcore::num::<impl u32>::to_le_bytes\twritten\n\
             end\t00000000000000000000000000000009\t-\tfn(u32) -> u32\topen\n\
             fp\t00000000000000000000000000000002\t1f2e3d4c5b6a7980\n\
             site\t00000000000000000000000000000001\t(unknown)\t{impl#0}-next\t(unknown)\n\
             site\t00000000000000000000000000000002\tstore/src/pricing.rs:4:1\tpricing-sales_tax\tstore/src/pricing.rs:4:40-6:2\n\
             flux\t00000000000000000000000000000002\t0\tfn\ttrusted\n\
             flux\t00000000000000000000000000000002\t1\tmod pricing\topts(check_overflow = \"none\")\n\
             gap\t00000000000000000000000000000001\t(unknown)\tdrop\tguard::Guard\n\
             gap\t00000000000000000000000000000001\t(unknown)\tunread\n\
             gap\t00000000000000000000000000000002\tstore/src/pricing.rs:5:9\tshift\t64\t63\tx >> n\n\
             gap\t00000000000000000000000000000002\tstore/src/pricing.rs:5:20\tpointer\tf(x)\n\
             rests\t00000000000000000000000000000001\t00000000000000000000000000000002\tcalls\tpricing::sales_tax\n\
             rests\t00000000000000000000000000000002\t0000000000000000000000000000000c\tdrops\t<ids::Id as std::ops::Drop>::drop\n\
             wire\t00000000000000000000000000000001\t0000000000000000000000000000000b\tids\tsave::VERSION\t-1\t<store::log::LogLines as std::iter::Iterator>::next\n\
             wire\t00000000000000000000000000000002\t0000000000000000000000000000000a\tstore\tPROTOCOL_VERSION\t7\tstore::pricing::sales_tax\n\
             also\t00000000000000000000000000000002\t0000000000000000000000000000000d\tstore\tRULES\t12\tstore::pricing::sales_tax\n\
             given\t00000000000000000000000000000004\tcore\tcore::clone::Clone\n\
             given\t00000000000000000000000000000005\tcore\tcore::iter::traits::iterator::Iterator\n\
             codec\t00000000000000000000000000000002\troundtrip\tstore::pricing::sales_tax\t0000000000000000000000000000000c\tids\t<ids::Id as ids::Decode>::decode\tId::decode\n\
             module\tstore\n\
             module\tstore::pricing\n\
             keys\tdeny\n\
             snapshot\t# header\n\
             snapshot\torders::Notifier::notify = effects(network)  # trait\n"
        );
        let read = Facts::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.functions.len(), 5);
        assert_eq!(read.calls.len(), 2);
        assert_eq!(read.exceeds, sample().exceeds);
        assert_eq!(read.vouched.len(), 2);
        assert!(read.vouched.contains(&sample().vouched[0]));
        assert!(read.vouched.contains(&sample().vouched[1]));
        let mut follows = sample().follows;
        follows.sort();
        assert_eq!(read.follows, follows);
        assert_eq!(read.items, sample().items);
        assert_eq!(read.uses, vec![(h(2), h(9))]);
        assert_eq!(read.ends, sample().ends);
        assert_eq!(read.reached, vec![(h(1), h(5))]);
        assert_eq!(read.fingerprints, sample().fingerprints);
        let mut wire = sample().wire;
        wire.sort();
        assert_eq!(read.wire, wire);
        assert_eq!(read.also, sample().also);
        let mut given = sample().given;
        given.sort();
        assert_eq!(read.given, given);
        let mut sites = sample().sites;
        sites.sort();
        assert_eq!(read.sites, sites);
        let mut flux = sample().flux;
        flux.sort();
        assert_eq!(read.flux, flux);
        let mut gaps = sample().gaps;
        gaps.sort();
        assert_eq!(read.gaps, gaps);
        let mut rests = sample().rests;
        rests.sort();
        assert_eq!(read.rests, rests);
        assert_eq!(read.codec, sample().codec);
        assert_eq!(read.modules, ["store", "store::pricing"]);
        assert_eq!(read.key_level, KeyLevel::Deny);
        assert_eq!(read.snapshot_file(), "store.lib.claims");
        assert_eq!(read.snapshot, sample().snapshot);
    }

    /// A test unit (v14, M4b): kind `test`, `tested` and `golden` (v17,
    /// M4c) records only.
    #[test]
    fn test_units() {
        let keyed = |crate_name: &str, key: &str| Keyed {
            crate_name: crate_name.to_owned(),
            key: key.to_owned(),
        };
        let facts = Facts {
            lint_version: "0.0.0".to_owned(),
            crate_name: "frames".to_owned(),
            kind: "test".to_owned(),
            tested: vec![
                Tested {
                    test: "roundtrip_frames".to_owned(),
                    property: CodecProperty::Roundtrip,
                    encoder: keyed("codec", "codec::encode_frame"),
                    decoder: keyed("codec", "codec::decode_frame"),
                },
                Tested {
                    test: "canonical_frames".to_owned(),
                    property: CodecProperty::Canonical,
                    encoder: keyed("codec", "codec::encode_frame"),
                    decoder: keyed("codec", "codec::decode_frame"),
                },
            ],
            golden: vec![Golden {
                test: "golden_frames".to_owned(),
                root: keyed("codec", "codec::encode_frame"),
                path: "codec/golden/frames.hex".to_owned(),
            }],
            ..Facts::default()
        };
        let text = facts.render();
        assert_eq!(
            text,
            "# warrant facts v21: crate `frames` (test), warrant-lint 0.0.0\n\
             tested\tcanonical_frames\tcanonical\tcodec\tcodec::encode_frame\tcodec\tcodec::decode_frame\n\
             tested\troundtrip_frames\troundtrip\tcodec\tcodec::encode_frame\tcodec\tcodec::decode_frame\n\
             golden\tgolden_frames\tcodec\tcodec::encode_frame\tcodec/golden/frames.hex\n"
        );
        let read = Facts::parse(&text).unwrap();
        assert_eq!(read.render(), text);
        assert_eq!(read.kind, "test");
        assert_eq!(read.golden, facts.golden);
        for bad in [
            "tested\tt\tsideways\tcodec\t::e\tcodec\t::d",
            "tested\tt\troundtrip\tcodec\t\tcodec\t::d",
            "golden\tt\tcodec\tcodec::e\t",
            "golden\tt\tcodec\tcodec::e",
            "wire\t00000000000000000000000000000002\t0000000000000000000000000000000a\tstore\tV\t7",
            "codec\t00000000000000000000000000000002\troundtrip\t::e\t0000000000000000000000000000000c\tids\t::d",
        ] {
            let text =
                format!("# warrant facts v21: crate `a` (test), warrant-lint 0.0.0\n{bad}\n");
            assert_eq!(Facts::parse(&text), Err(FactsError::Record(2)), "{bad}");
        }
    }

    #[test]
    fn locations() {
        let at = Location::parse("app/src/main.rs:12:5").unwrap();
        assert_eq!(
            (at.file.as_str(), at.line, at.column),
            ("app/src/main.rs", 12, 5)
        );
        assert_eq!(at.to_string(), "app/src/main.rs:12:5");
        // A path may hold a colon; the last two fields are the numbers.
        assert_eq!(
            Location::parse("src/a:b.rs:1:2").map(|at| at.file),
            Some("src/a:b.rs".to_owned())
        );
        for bad in [
            "",
            "a.rs",
            "a.rs:1",
            ":1:2",
            "a.rs:x:2",
            "a.rs:1:0",
            "a.rs:0:1",
            "/home/a.rs:1:2",
            "C:/a.rs:1:2",
            "src\\a.rs:1:2",
        ] {
            assert_eq!(Location::parse(bad), None, "{bad}");
        }
        // By file, then line and column as numbers.
        let mut sorted = ["a.rs:10:1", "a.rs:9:5", "a.rs:9:12", "B.rs:1:1"]
            .map(|text| Location::parse(text).unwrap());
        sorted.sort();
        assert_eq!(
            sorted.map(|at| at.to_string()),
            ["B.rs:1:1", "a.rs:9:5", "a.rs:9:12", "a.rs:10:1"]
        );
    }

    #[test]
    fn extents() {
        let body = Extent::parse("src/my-lib.rs:12:30-14:2").unwrap();
        assert_eq!(body.start.to_string(), "src/my-lib.rs:12:30");
        assert_eq!((body.end_line, body.end_column), (14, 2));
        assert_eq!(body.to_string(), "src/my-lib.rs:12:30-14:2");
        let at = |text: &str| Location::parse(text).unwrap();
        assert!(body.contains(&at("src/my-lib.rs:12:30")));
        assert!(body.contains(&at("src/my-lib.rs:13:1")));
        assert!(body.contains(&at("src/my-lib.rs:14:1")));
        assert!(!body.contains(&at("src/my-lib.rs:14:2")));
        assert!(!body.contains(&at("src/my-lib.rs:12:29")));
        assert!(!body.contains(&at("src/other.rs:13:1")));
        let inner = Extent::parse("src/my-lib.rs:13:5-13:20").unwrap();
        assert!(body.holds(&inner) && !inner.holds(&body) && body.holds(&body));
        for bad in [
            "src/a.rs:1:1",
            "src/a.rs:1:1-",
            "src/a.rs:1:1-2",
            "src/a.rs:2:1-1:9",
            "src/a.rs:1:5-1:4",
            "src/a.rs:1:1-0:1",
            "/a.rs:1:1-2:1",
        ] {
            assert_eq!(Extent::parse(bad), None, "{bad}");
        }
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
            "# warrant facts v21: crate `app` (bin), warrant-lint 1.2.3\n"
        );
        assert_eq!(Facts::parse(&text).unwrap(), facts);
    }

    #[test]
    fn errors() {
        assert_eq!(Facts::parse(""), Err(FactsError::NotAHeader));
        assert_eq!(
            Facts::parse("# warrant claims v7: crate `a` (lib)"),
            Err(FactsError::NotAHeader)
        );
        assert_eq!(
            Facts::parse("# warrant facts v0: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(0))
        );
        assert_eq!(
            Facts::parse("# warrant facts v3: anything\n"),
            Err(FactsError::Version(3))
        );
        // A v5 lint's facts lack the `warn` marks: rechecked, not read.
        assert_eq!(
            Facts::parse("# warrant facts v5: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(5))
        );
        // A v6 lint's `vouched` records have no location (#73).
        assert_eq!(
            Facts::parse("# warrant facts v6: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(6))
        );
        // A v7 lint wrote no fingerprint records (M3c).
        assert_eq!(
            Facts::parse("# warrant facts v7: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(7))
        );
        // A v8 lint's `call` records hold the impls reached through
        // generic code, which fingerprints leave out (M3c).
        assert_eq!(
            Facts::parse("# warrant facts v8: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(8))
        );
        // A v9 lint wrote no `site` records (M3c).
        assert_eq!(
            Facts::parse("# warrant facts v9: crate `a` (lib), warrant-lint 0.0.0\n"),
            Err(FactsError::Version(9))
        );
        let header = "# warrant facts v21: crate `a` (lib), warrant-lint 0.0.0\n";
        for record in [
            "fn\t1\tf",
            "fn\t00000000000000000000000000000001\t",
            "fn\t00000000000000000000000000000001\tf\tnot claims\t",
            "fn\t00000000000000000000000000000001\tf\tpure\tnot marks",
            "impl\t00000000000000000000000000000001",
            "call\t00000000000000000000000000000001\tx",
            "reached\t00000000000000000000000000000001",
            "fp\t00000000000000000000000000000001\tnot a digest",
            "fp\t00000000000000000000000000000001",
            "site\t00000000000000000000000000000001\t(unknown)",
            "site\t00000000000000000000000000000001\t(unknown)\t",
            "site\t00000000000000000000000000000001\t/abs/a.rs:1:1\tf\t(unknown)",
            "site\t00000000000000000000000000000001\ta.rs:1:1\ta b\t(unknown)",
            "site\t00000000000000000000000000000001\ta.rs:1:1\tf",
            "site\t00000000000000000000000000000001\ta.rs:1:1\tf\ta.rs:2:1",
            "site\t00000000000000000000000000000001\ta.rs:1:1\tf\ta.rs:2:5-1:1",
            "exceeds\t00000000000000000000000000000001\tT::m\tpure\tpure\tdoes",
            "exceeds\t00000000000000000000000000000001\tT::m\tnot claims\tpure\tdoes\tnote",
            // v3's record, without `<more>`.
            "exceeds\t00000000000000000000000000000001\tT::m\tpure\t(unknown)\tnote\tcalls `f`",
            "exceeds\t00000000000000000000000000000001\tT::m\tpure\t(unknown)\tmay \tnote",
            "exceeds\t00000000000000000000000000000001\tT::m\tpure\t(unknown)\tmay\tnote",
            "vouched\t00000000000000000000000000000001\tdeclared\tpure\t\
             00000000000000000000000000000002\tpure",
            "vouched\t00000000000000000000000000000001\tquiet\tpure\t\
             00000000000000000000000000000002\tpure\t(unknown)\tcalls `x`",
            // v6's record, without `<at>`.
            "vouched\t00000000000000000000000000000001\tdeclared\tpure\t\
             00000000000000000000000000000002\tpure\tcalls `x`",
            "vouched\t00000000000000000000000000000001\tdeclared\tpure\t\
             00000000000000000000000000000002\tpure\t/abs/a.rs:1:1\tcalls `x`",
            "vouched\t00000000000000000000000000000001\tdeclared\tpure\t\
             00000000000000000000000000000002\tpure\ta.rs:0:1\tcalls `x`",
            "follows\t00000000000000000000000000000001",
            "follows\t00000000000000000000000000000001\tx",
            "follows\t00000000000000000000000000000001\t00000000000000000000000000000002\t",
            "item\t00000000000000000000000000000001\tf\tfn",
            "item\t00000000000000000000000000000001\tf\tfn\t0123456789abcdef\tCfg",
            "item\t00000000000000000000000000000001\t\tfn\t0123456789abcdef",
            "item\t00000000000000000000000000000001\tf\ttrait\t0123456789abcdef",
            "item\t00000000000000000000000000000001\tf\tfn\t0123456789abcde",
            "uses\t00000000000000000000000000000001",
            "uses\t00000000000000000000000000000001\tx",
            "end\t00000000000000000000000000000001\tcore\tcore::mem::swap",
            "end\t00000000000000000000000000000001\t\tcore::mem::swap\twritten",
            "end\t00000000000000000000000000000001\tcore\tcore::mem::swap\thashed",
            "wire\t00000000000000000000000000000001\t00000000000000000000000000000002\tc\tV\t07",
            "wire\t00000000000000000000000000000001\t00000000000000000000000000000002\tc\tV\t-0",
            "wire\t00000000000000000000000000000001\t00000000000000000000000000000002\tc\tV\tx",
            "wire\t00000000000000000000000000000001\t00000000000000000000000000000002\t\tV\t1",
            "also\t00000000000000000000000000000001\t00000000000000000000000000000002\tc\tV\t07",
            "also\t00000000000000000000000000000001\t00000000000000000000000000000002\tc\t\t1",
            "given\t00000000000000000000000000000001\tcore",
            "given\t00000000000000000000000000000001\t\tcore::clone::Clone",
            "given\tx\tcore\tcore::clone::Clone",
            "other",
        ] {
            assert_eq!(
                Facts::parse(&format!("{header}{record}\n")),
                Err(FactsError::Record(2)),
                "{record}"
            );
        }
        assert_eq!(
            FactsError::Version(1).to_string(),
            "line 1: the facts are format v1, and this reader reads v21"
        );
    }
}
