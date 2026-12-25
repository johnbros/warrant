//! Claim vocabulary and marker encoding for Warrant.
//!
//! This crate is the single source of truth for what a claim is. Both
//! `warrant-macros` (which declares claims) and `warrant-lint` (which checks
//! them) depend on it, so the two can never disagree about the vocabulary or
//! about how a claim is written down.
//!
//! It has no dependencies and builds on stable and on the pinned nightly.
//!
//! - The vocabulary: [`Effect`], [`Property`], [`Claims`].
//! - The grammar claims are written in, as an attribute or as text:
//!   [`ClaimsBuilder`], [`Claims::parse`].
//! - The marker the macro leaves for the lint, a readable line at the end of
//!   the function's docs: [`Claims::to_marker`], [`Claims::from_marker`].
//! - Tables of claims for code without attributes: [`Table`].
//! - Default claims for whole crates or modules: [`Defaults`].
//! - The committed snapshot of every claim in a crate: [`Snapshot`], read
//!   back by [`SnapshotFile`].
//! - The contract diff between two snapshots, classified by what it means
//!   for callers: [`diff`].
//! - The facts file the lint writes for each compiled unit (functions, call
//!   edges, impl relations), which `cargo warrant diff --consumers` joins
//!   across the workspace: [`facts`].
//! - What `cargo warrant check` reports from the facts: impls vouched for
//!   beyond what they do, and a stale snapshot: [`check`].
//! - Which members `cargo warrant check --since <base>` checks: [`since`].
//! - Which implicit panics `[warrant_lint] implicit_panics` charges:
//!   [`implicit`].
//! - The risk map: what backs each claim item of one revision's snapshots,
//!   and which rest on less than a proof (`cargo warrant risk`): [`risk`].
//! - Fingerprints: an item's digest from its source tokens, with SHA-256,
//!   and a function's over everything it reaches (M3c): [`fingerprint`].
//! - The proofs file: which functions a verifier (Flux) proved free of
//!   panics, each with its fingerprint (M3c): [`proofs`].
//! - What `cargo warrant prove` makes of a Flux run: each function's
//!   verdict, and the proofs file (M3c): [`prove`].

pub mod check;
pub mod consumers;
mod defaults;
pub mod diff;
pub mod facts;
pub mod fingerprint;
pub mod flux;
pub mod golden;
mod grammar;
pub mod implicit;
pub mod proofs;
pub mod prove;
pub mod risk;
pub mod since;
mod snapshot;
mod table;
pub mod unmatched;
pub mod widths;
pub mod wire;

use std::collections::BTreeSet;
use std::fmt;

pub use defaults::{DefaultError, DefaultErrorKind, Defaults};
pub use grammar::{ClaimsBuilder, SyntaxError};
pub use implicit::{ImplicitPanics, PanicKind, Panics};
pub use snapshot::{
    Marks, ProofMark, ReadError, ReadErrorKind, SNAPSHOT_MARKS, SNAPSHOT_OLDEST_READ,
    SNAPSHOT_SEPARATOR, SNAPSHOT_VERSION, Snapshot, SnapshotFile, SnapshotLine,
    parse_snapshot_line,
};
pub use table::{
    Entry, EntryError, EntryErrorKind, Found, Pattern, PatternError, Table, impl_key,
    impl_type_key, key_crate,
};
pub use widths::PointerWidths;

/// Something a function does besides returning a value.
///
/// Variants are declared in alphabetical order of their names, so the derived
/// `Ord` gives a stable, human-predictable order in markers and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Reads wall-clock or monotonic time, or sleeps.
    Clock,
    /// Reads or writes the process's standard input, output or error.
    Console,
    /// Reads from a database.
    DbRead,
    /// Writes to a database.
    DbWrite,
    /// Reads or writes environment variables, the program's arguments, or
    /// the current directory.
    Env,
    /// Touches the filesystem.
    Fs,
    /// Panics explicitly: the `panic!` family, an `unwrap`/`expect`-style
    /// method, or a library function documented to panic on its arguments.
    /// By default not the implicit panics of built-in indexing and integer
    /// arithmetic (an index out of range, an overflow, a division by zero),
    /// which would make `pure` unusable for most code; a workspace that
    /// needs them ruled out selects them with `implicit_panics` (#57, #70,
    /// [`implicit`]).
    MayPanic,
    /// Performs network I/O.
    Network,
    /// Spawns, signals or exits processes, including the current one.
    Process,
    /// Draws from a random source: the operating system's, or a generator
    /// seeded from it.
    Random,
}

impl Effect {
    /// Every effect, in canonical order.
    pub const ALL: [Effect; 10] = [
        Effect::Clock,
        Effect::Console,
        Effect::DbRead,
        Effect::DbWrite,
        Effect::Env,
        Effect::Fs,
        Effect::MayPanic,
        Effect::Network,
        Effect::Process,
        Effect::Random,
    ];

    /// The name used in `#[warrant(effects(...))]`.
    pub const fn name(self) -> &'static str {
        match self {
            Effect::Clock => "clock",
            Effect::Console => "console",
            Effect::DbRead => "db_read",
            Effect::DbWrite => "db_write",
            Effect::Env => "env",
            Effect::Fs => "fs",
            Effect::MayPanic => "may_panic",
            Effect::Network => "network",
            Effect::Process => "process",
            Effect::Random => "random",
        }
    }

    /// Looks an effect up by its name.
    pub fn from_name(name: &str) -> Option<Effect> {
        Effect::ALL.into_iter().find(|e| e.name() == name)
    }

    /// Whether having this effect twice is no worse than having it once, so
    /// a function with only such effects is safe to call again whatever it
    /// claims about itself.
    ///
    /// Reading twice reads the same thing, and a panic changes nothing a
    /// retry would repeat. Reading the clock, drawing a random number or
    /// reading the environment again gives a possibly different answer but
    /// changes nothing outside, and writing to the console again only
    /// repeats a line of output (provisional, #10). Writes to a database or
    /// the filesystem, network calls and spawning or exiting processes may
    /// each happen again on a retry; only the function doing them can say
    /// that is harmless, by declaring itself `idempotent`.
    pub const fn is_retry_safe(self) -> bool {
        match self {
            Effect::Clock
            | Effect::Console
            | Effect::DbRead
            | Effect::Env
            | Effect::MayPanic
            | Effect::Random => true,
            Effect::DbWrite | Effect::Fs | Effect::Network | Effect::Process => false,
        }
    }
}

impl fmt::Display for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A promise about a function's effects as a whole, rather than one effect.
///
/// Variants are declared in alphabetical order of their names, like
/// [`Effect`]'s, so markers and printed claims list them in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Property {
    /// Gives the same result for the same arguments on every run and every
    /// machine (#14, provisional).
    ///
    /// It allows no effect except `may_panic`: a panic on the same input
    /// happens on every run, but reading a clock, a file or the environment
    /// does not give the same answer everywhere. It is not "`pure` plus
    /// more": a `pure` function may read an atomic another thread changes or
    /// iterate a `HashMap` in an order that differs between runs, so `pure`
    /// does not imply `deterministic`, and a `deterministic` function may
    /// have `may_panic`, so `deterministic` does not imply `pure`. A
    /// `deterministic` function may only call functions that are
    /// `deterministic` too.
    Deterministic,
    /// Safe to call more than once with the same arguments.
    Idempotent,
    /// Has none of the effects in the vocabulary ([`Effect`]).
    ///
    /// In-process memory is not an effect: allocation, atomics, locks,
    /// channels, threads and interior mutability (`Cell`, `RefCell`) are all
    /// allowed in a `pure` function. So `pure` is not "a deterministic
    /// function of its arguments" in the strict sense: a `pure` function can
    /// read a shared counter. This definition is provisional (#10). For "a
    /// deterministic function of its arguments", see
    /// [`Deterministic`](Property::Deterministic).
    Pure,
}

impl Property {
    /// Every property, in canonical order.
    pub const ALL: [Property; 3] = [
        Property::Deterministic,
        Property::Idempotent,
        Property::Pure,
    ];

    /// The name used in `#[warrant(...)]`.
    pub const fn name(self) -> &'static str {
        match self {
            Property::Deterministic => "deterministic",
            Property::Idempotent => "idempotent",
            Property::Pure => "pure",
        }
    }

    /// Looks a property up by its name.
    pub fn from_name(name: &str) -> Option<Property> {
        Property::ALL.into_iter().find(|p| p.name() == name)
    }

    /// Whether the property may be asserted with `assert(...)`.
    ///
    /// `idempotent` (#11) and `deterministic` (#14) can be: each is checked
    /// against the calls in the function's body, and at a leaf nothing can
    /// prove it (an upsert that is safe to retry; a function that collects
    /// from a `HashMap` and then sorts). `pure` can't be: it is only about
    /// effects, which are always checked.
    pub const fn is_assertable(self) -> bool {
        match self {
            Property::Deterministic | Property::Idempotent => true,
            Property::Pure => false,
        }
    }

    /// The assertable properties, in canonical order, as the grammar's
    /// messages list them: "`deterministic` and `idempotent`".
    pub(crate) fn assertable_list() -> String {
        let names: Vec<String> = Property::ALL
            .into_iter()
            .filter(|p| p.is_assertable())
            .map(|p| format!("`{p}`"))
            .collect();
        match names.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => names.join(""),
        }
    }
}

impl fmt::Display for Property {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The claims one `#[warrant(...)]` attribute makes about one function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Claims {
    /// Effects the function declares it may have.
    pub effects: BTreeSet<Effect>,
    /// Properties the function declares it holds, asserted or not.
    pub properties: BTreeSet<Property>,
    /// The properties among `properties` that are *asserted*, written
    /// `assert(idempotent)` or `assert(deterministic)`: the function says it
    /// holds them, and nothing checks its body for them. Callers see an
    /// asserted property exactly as they see one that is checked.
    /// Provisional (#11, #14).
    pub asserted: BTreeSet<Property>,
}

impl fmt::Display for Claims {
    /// The claims as they would be written in `#[warrant(...)]`, in canonical
    /// order: declared properties, then `assert(...)`, then `effects(...)`.
    /// [`Claims::parse`] reads the text back to the same claims.
    ///
    /// ```
    /// use warrant_core::Claims;
    ///
    /// let claims = Claims::parse("effects(fs, db_read), assert(idempotent)").unwrap();
    /// assert_eq!(claims.to_string(), "assert(idempotent), effects(db_read, fs)");
    /// ```
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = self
            .properties
            .difference(&self.asserted)
            .map(|p| p.name().to_owned())
            .collect();
        if !self.asserted.is_empty() {
            let names: Vec<&str> = self.asserted.iter().map(|p| p.name()).collect();
            parts.push(format!("assert({})", names.join(", ")));
        }
        if !self.effects.is_empty() {
            let names: Vec<&str> = self.effects.iter().map(|e| e.name()).collect();
            parts.push(format!("effects({})", names.join(", ")));
        }
        f.write_str(&parts.join(", "))
    }
}

/// What one set of claims allows beyond another; see [`Claims::excess_over`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Excess {
    /// Effects not declared by the bound, in canonical order.
    pub effects: Vec<Effect>,
    /// When the bound is `idempotent`: the effects that make the claims
    /// unsafe to retry, in canonical order (see [`Claims::retry_hazards`]).
    pub retry_hazards: Vec<Effect>,
    /// When the bound is `deterministic`: whether the claims are not
    /// `deterministic` themselves. Only set when that is the whole problem;
    /// see [`Claims::excess_over`].
    pub nondeterministic: bool,
}

impl Excess {
    /// Whether the claims fit within the bound.
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty() && self.retry_hazards.is_empty() && !self.nondeterministic
    }
}

/// Why a set of claims contradicts itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// `pure` was declared together with one or more effects.
    PureWithEffects(Vec<Effect>),
    /// `pure` was declared together with an asserted property, which a
    /// `pure` function already has, checked.
    PureWithAssertion(Property),
    /// `deterministic` (declared or asserted) was declared together with
    /// effects other than `may_panic`, which it does not allow.
    DeterministicWithEffects(Vec<Effect>),
    /// `deterministic` (declared or asserted) was declared together with
    /// `assert(idempotent)`, which it already implies: it allows no effect
    /// but `may_panic`, and effects are always checked.
    DeterministicWithAssertedIdempotent,
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClaimError::PureWithEffects(effects) => {
                let names: Vec<&str> = effects.iter().map(|e| e.name()).collect();
                write!(
                    f,
                    "`pure` contradicts the declared effects: {}",
                    names.join(", ")
                )
            }
            ClaimError::PureWithAssertion(property) => write!(
                f,
                "`pure` already implies `{property}`, and is checked, so there is nothing to \
                 assert; drop `assert({property})`"
            ),
            ClaimError::DeterministicWithEffects(effects) => {
                let names: Vec<&str> = effects.iter().map(|e| e.name()).collect();
                write!(
                    f,
                    "`deterministic` allows no effect except `may_panic`, so it contradicts the \
                     declared effects: {}",
                    names.join(", ")
                )
            }
            ClaimError::DeterministicWithAssertedIdempotent => f.write_str(
                "`deterministic` already implies `idempotent`: it allows no effect except \
                 `may_panic`, and effects are always checked, so there is nothing to assert; \
                 drop `assert(idempotent)`",
            ),
        }
    }
}

impl std::error::Error for ClaimError {}

/// Why a marker string could not be decoded.
///
/// Only text that ends with the version tag (`<!-- warrant/2 -->`, see
/// [`MARKER_TAG`]) is a marker at all; these are the ways such text can still
/// fail to be one the macro wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarkerError {
    /// The version tag names a format this version of Warrant cannot read.
    UnsupportedVersion(String),
    /// The text before the tag is not ``**Warrant:** `<claims>` ``.
    Malformed,
    /// The claims between the backticks do not parse, or contradict each
    /// other.
    Claims(SyntaxError),
    /// The claims parse, but the text is not exactly what
    /// [`Claims::to_marker`] writes for them (spacing, order, a leading
    /// space from a `///` comment). Holds the canonical spelling.
    NotCanonical(String),
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkerError::UnsupportedVersion(v) => write!(f, "unsupported marker version `{v}`"),
            MarkerError::Malformed => write!(
                f,
                "the text before the version tag is not `{MARKER_LABEL}` and the claims in \
                 backticks"
            ),
            MarkerError::Claims(error) => write!(f, "the marker's claims are invalid: {error}"),
            MarkerError::NotCanonical(canonical) => {
                write!(f, "the marker is not in canonical form, `{canonical}`")
            }
        }
    }
}

impl std::error::Error for MarkerError {}

/// The bold label that starts a marker, as rustdoc shows it.
pub const MARKER_LABEL: &str = "**Warrant:**";

/// Opening of the HTML comment at the end of a marker that carries the
/// format's version. rustdoc passes it through to the page, where browsers
/// hide it.
pub const MARKER_TAG: &str = " <!-- warrant/";

/// Closing of the version comment.
pub const MARKER_TAG_END: &str = " -->";

/// Version of the marker format this crate writes. Version `1` was a raw
/// `@warrant/1 effects=… properties=…` line; it is not read any more.
pub const MARKER_VERSION: &str = "2";

impl Claims {
    /// Whether the function is declared `pure`.
    pub fn is_pure(&self) -> bool {
        self.properties.contains(&Property::Pure)
    }

    /// Whether the function is declared `idempotent`, asserted or not.
    pub fn is_idempotent(&self) -> bool {
        self.properties.contains(&Property::Idempotent)
    }

    /// Whether the function is declared `deterministic`, asserted or not.
    pub fn is_deterministic(&self) -> bool {
        self.properties.contains(&Property::Deterministic)
    }

    /// The declared effects a `deterministic` function may not have: every
    /// one except `may_panic`, in canonical order.
    pub fn nondeterministic_effects(&self) -> Vec<Effect> {
        self.effects
            .iter()
            .copied()
            .filter(|&effect| effect != Effect::MayPanic)
            .collect()
    }

    /// Whether `property` is asserted: declared with `assert(...)`, so the
    /// function's body is not checked for it.
    pub fn is_asserted(&self, property: Property) -> bool {
        self.asserted.contains(&property)
    }

    /// The same claims with every assertion turned into an ordinary, checked
    /// claim.
    ///
    /// A trait impl method without a `#[warrant]` of its own is held to
    /// these: an assertion on the trait method vouches for its default body,
    /// not for every implementation.
    pub fn without_assertions(&self) -> Claims {
        Claims {
            asserted: BTreeSet::new(),
            ..self.clone()
        }
    }

    /// The claims that hold when both `self` and `other` do: every effect
    /// either has, and only the properties both give. `pure` counts as
    /// giving `idempotent`, as it does for callers. A property is asserted
    /// in the result if it is asserted on either side.
    ///
    /// This is how a claims table combines two entries for one call when
    /// neither names that call exactly (see [`Table::lookup_method`]). The
    /// result is always valid claims: `pure` survives only if neither side
    /// has an effect, and `deterministic` only if neither has one but
    /// `may_panic`.
    ///
    /// ```
    /// use warrant_core::Claims;
    ///
    /// let type_wide = Claims::parse("pure, deterministic").unwrap();
    /// let method = Claims::parse("deterministic, effects(may_panic)").unwrap();
    /// let both = type_wide.meet(&method);
    /// assert_eq!(both.to_string(), "deterministic, effects(may_panic)");
    /// ```
    pub fn meet(&self, other: &Claims) -> Claims {
        let gives = |claims: &Claims, property: Property| {
            claims.properties.contains(&property)
                || (property == Property::Idempotent && claims.is_pure())
        };
        let properties: BTreeSet<Property> = self
            .properties
            .union(&other.properties)
            .copied()
            .filter(|&p| gives(self, p) && gives(other, p))
            .collect();
        let asserted = self
            .asserted
            .union(&other.asserted)
            .copied()
            .filter(|p| properties.contains(p))
            .collect();
        Claims {
            effects: self.effects.union(&other.effects).copied().collect(),
            properties,
            asserted,
        }
    }

    /// The declared effects that make calling the function again unsafe, in
    /// canonical order.
    ///
    /// Empty when the function is declared `pure` or `idempotent`, or when
    /// every effect it declares is [retry-safe](Effect::is_retry_safe).
    pub fn retry_hazards(&self) -> Vec<Effect> {
        if self.is_pure() || self.is_idempotent() {
            return Vec::new();
        }
        self.effects
            .iter()
            .copied()
            .filter(|effect| !effect.is_retry_safe())
            .collect()
    }

    /// Whether a function declared `idempotent` may call a function with
    /// these claims.
    ///
    /// It may if the callee is `pure`, is itself `idempotent`, or declares
    /// only [retry-safe](Effect::is_retry_safe) effects. `idempotent` is
    /// asserted where it is first claimed, on a function whose effects alone
    /// would not make it safe to repeat (an upsert, say), written
    /// `assert(idempotent)`. Every `idempotent` function above that point is
    /// checked against this, and an asserted one counts as `idempotent` here
    /// like any other.
    ///
    /// ```
    /// use warrant_core::{Claims, Effect, Property};
    ///
    /// let mut charge = Claims::default();
    /// charge.effects.insert(Effect::Network);
    /// assert!(!charge.may_be_called_from_idempotent());
    ///
    /// charge.properties.insert(Property::Idempotent);
    /// assert!(charge.may_be_called_from_idempotent());
    /// ```
    pub fn may_be_called_from_idempotent(&self) -> bool {
        self.retry_hazards().is_empty()
    }

    /// What these claims allow beyond `bound`: the effects `bound` does not
    /// declare, and, if `bound` is `idempotent`, the effects that make these
    /// claims unsafe to retry.
    ///
    /// One rule serves two checks. A call fits its caller when the callee's
    /// claims have no excess over the caller's (except for a caller that
    /// asserts `idempotent`; see [`excess_in_body_of`](Self::excess_in_body_of)).
    /// An implementation of a trait
    /// method fits the trait method when the implementation's claims have no
    /// excess over the trait method's: callers through the trait were checked
    /// against the trait method's claim, so whatever runs in its place must
    /// keep to it.
    ///
    /// A `pure` bound declares no effects, so every effect is excess. Its
    /// implied idempotency adds nothing: claims with no effects are always
    /// safe to retry, so `retry_hazards` is only filled for a bound that says
    /// `idempotent` itself, and one problem is never reported twice.
    ///
    /// A `deterministic` bound needs claims that are `deterministic` too,
    /// checked or asserted. Claims with an effect other than `may_panic`
    /// can't be (that would contradict itself), and that effect is already
    /// excess, since the bound can't declare it either; then the effect is
    /// the problem to report, and `nondeterministic` stays `false`, so one
    /// call never gets two diagnostics for one cause. It is set only for
    /// claims that could have said `deterministic` and did not.
    ///
    /// ```
    /// use warrant_core::{Claims, Effect, Property};
    ///
    /// let mut upsert = Claims::default();
    /// upsert.effects.insert(Effect::DbWrite);
    /// upsert.properties.insert(Property::Idempotent);
    ///
    /// let mut insert = Claims::default();
    /// insert.effects.insert(Effect::DbWrite);
    ///
    /// assert!(insert.excess_over(&upsert).effects.is_empty());
    /// assert_eq!(insert.excess_over(&upsert).retry_hazards, [Effect::DbWrite]);
    /// assert!(upsert.excess_over(&upsert).is_empty());
    ///
    /// let step = Claims::parse("deterministic").unwrap();
    /// assert!(Claims::parse("pure").unwrap().excess_over(&step).nondeterministic);
    /// assert!(Claims::parse("pure, deterministic").unwrap().excess_over(&step).is_empty());
    /// let read = Claims::parse("effects(fs)").unwrap().excess_over(&step);
    /// assert_eq!((read.effects, read.nondeterministic), (vec![Effect::Fs], false));
    /// ```
    pub fn excess_over(&self, bound: &Claims) -> Excess {
        Excess {
            effects: self.effects.difference(&bound.effects).copied().collect(),
            retry_hazards: if bound.is_idempotent() {
                self.retry_hazards()
            } else {
                Vec::new()
            },
            nondeterministic: bound.is_deterministic()
                && !self.is_deterministic()
                && self.nondeterministic_effects().is_empty(),
        }
    }

    /// What a call to a function with these claims, written in the body of
    /// a function with claims `caller`, allows beyond the caller's claims.
    ///
    /// The same as [`excess_over`](Self::excess_over), except that a caller
    /// that *asserts* `idempotent` has no retry hazards, and one that
    /// asserts `deterministic` is not checked for callees that are not
    /// `deterministic`: an assertion says exactly that its body is not
    /// checked for it. Its effects still are. The difference is only in the
    /// body: an implementation of a trait method that asserts a property
    /// must still have the property itself, which is `excess_over`.
    ///
    /// ```
    /// use warrant_core::Claims;
    ///
    /// let write = Claims::parse("effects(fs)").unwrap();
    /// let checked = Claims::parse("idempotent, effects(fs)").unwrap();
    /// let asserted = Claims::parse("assert(idempotent), effects(fs)").unwrap();
    ///
    /// assert!(!write.excess_in_body_of(&checked).is_empty());
    /// assert!(write.excess_in_body_of(&asserted).is_empty());
    ///
    /// let network = Claims::parse("effects(network)").unwrap();
    /// assert!(!network.excess_in_body_of(&asserted).effects.is_empty());
    /// ```
    pub fn excess_in_body_of(&self, caller: &Claims) -> Excess {
        let mut excess = self.excess_over(caller);
        if caller.is_asserted(Property::Idempotent) {
            excess.retry_hazards.clear();
        }
        if caller.is_asserted(Property::Deterministic) {
            excess.nondeterministic = false;
        }
        excess
    }

    /// The properties these claims check against the function's whole body,
    /// in canonical order: `pure`, `deterministic` when it is not asserted,
    /// and `idempotent` when it is not asserted and neither of the other two
    /// is declared (each implies it, and the stronger claim is the one to
    /// name).
    ///
    /// Such a property holds only if every call in the body is known to keep
    /// to it, so a call whose claims are unknown leaves it unverified, and
    /// the lint reports that as an error, once, naming every property it
    /// leaves unverified. With none, an unknown call only leaves the declared
    /// effects unverified, and is a warning. An asserted property is not
    /// checked against the body at all, so it is not returned. Provisional
    /// (#12, #14).
    ///
    /// ```
    /// use warrant_core::{Claims, Property};
    ///
    /// let checked = |text| Claims::parse(text).unwrap().checked_properties();
    /// assert_eq!(checked("pure"), [Property::Pure]);
    /// assert_eq!(checked("idempotent, effects(fs)"), [Property::Idempotent]);
    /// assert_eq!(checked("assert(idempotent), effects(fs)"), []);
    /// assert_eq!(checked("effects(db_read)"), []);
    /// assert_eq!(checked("pure, deterministic"), [Property::Deterministic, Property::Pure]);
    /// assert_eq!(checked("pure, assert(deterministic)"), [Property::Pure]);
    /// ```
    pub fn checked_properties(&self) -> Vec<Property> {
        let checked = |property| self.properties.contains(&property) && !self.is_asserted(property);
        let deterministic = checked(Property::Deterministic);
        let idempotent =
            checked(Property::Idempotent) && !self.is_pure() && !self.is_deterministic();
        let mut properties = Vec::new();
        if deterministic {
            properties.push(Property::Deterministic);
        }
        if idempotent {
            properties.push(Property::Idempotent);
        }
        if self.is_pure() {
            properties.push(Property::Pure);
        }
        properties
    }

    /// Checks that the claims do not contradict each other.
    ///
    /// `pure` allows no effects, and `deterministic` none but `may_panic`,
    /// whether it is declared or asserted. A property one of them already
    /// implies can't be asserted alongside it: `pure` implies `idempotent`,
    /// and so does `deterministic` (its only possible effect, `may_panic`,
    /// is safe to retry). `pure` does not imply `deterministic`, so
    /// `pure, assert(deterministic)` is allowed: `pure` is checked, and
    /// determinism is asserted.
    pub fn validate(&self) -> Result<(), ClaimError> {
        if self.is_pure() && !self.effects.is_empty() {
            return Err(ClaimError::PureWithEffects(
                self.effects.iter().copied().collect(),
            ));
        }
        let nondeterministic = self.nondeterministic_effects();
        if self.is_deterministic() && !nondeterministic.is_empty() {
            return Err(ClaimError::DeterministicWithEffects(nondeterministic));
        }
        if self.is_asserted(Property::Idempotent) {
            if self.is_pure() {
                return Err(ClaimError::PureWithAssertion(Property::Idempotent));
            }
            if self.is_deterministic() {
                return Err(ClaimError::DeterministicWithAssertedIdempotent);
            }
        }
        Ok(())
    }

    /// Encodes the claims as a marker: one line of Markdown that rustdoc
    /// shows as a bold label and the claims in the attribute's own syntax
    /// (their [`Display`](fmt::Display) form), followed by an HTML comment,
    /// hidden on the page, that carries the format's version.
    ///
    /// The encoding is canonical: equal claims always give the same string,
    /// whatever order they were written in. It is meant for claims the
    /// grammar accepts ([`Claims::parse`], which is everything
    /// `#[warrant(...)]` can write); [`Claims::from_marker`] reads exactly
    /// those back and rejects the string for any other value.
    ///
    /// ```
    /// use warrant_core::{Claims, Effect, Property};
    ///
    /// let mut claims = Claims::default();
    /// claims.effects.insert(Effect::Network);
    /// claims.effects.insert(Effect::DbWrite);
    /// claims.properties.insert(Property::Idempotent);
    /// assert_eq!(
    ///     claims.to_marker(),
    ///     "**Warrant:** `idempotent, effects(db_write, network)` <!-- warrant/2 -->"
    /// );
    ///
    /// claims.asserted.insert(Property::Idempotent);
    /// assert_eq!(
    ///     claims.to_marker(),
    ///     "**Warrant:** `assert(idempotent), effects(db_write, network)` <!-- warrant/2 -->"
    /// );
    /// ```
    pub fn to_marker(&self) -> String {
        format!("{MARKER_LABEL} `{self}`{MARKER_TAG}{MARKER_VERSION}{MARKER_TAG_END}")
    }

    /// Decodes a marker string.
    ///
    /// Returns `None` if `text` is not a Warrant marker at all: it does not
    /// end with a version tag, `<!-- warrant/… -->`. That is every ordinary
    /// doc comment, and also a version 1 marker (`@warrant/1 …`), which is
    /// no longer read. Returns `Some(Err(_))` for text that ends with the tag
    /// but is not byte for byte what [`Claims::to_marker`] writes for the
    /// claims it names: another version, another shape, claims that do not
    /// parse or contradict each other, or a different spelling of valid
    /// claims.
    ///
    /// ```
    /// use warrant_core::{Claims, MarkerError};
    ///
    /// let claims = Claims::parse("pure, deterministic").unwrap();
    /// let marker = "**Warrant:** `deterministic, pure` <!-- warrant/2 -->";
    /// assert_eq!(claims.to_marker(), marker);
    /// assert_eq!(Claims::from_marker(marker), Some(Ok(claims)));
    ///
    /// assert_eq!(Claims::from_marker("Returns the sum."), None);
    /// assert!(matches!(
    ///     Claims::from_marker("**Warrant:** `pure, deterministic` <!-- warrant/2 -->"),
    ///     Some(Err(MarkerError::NotCanonical(_)))
    /// ));
    /// ```
    pub fn from_marker(text: &str) -> Option<Result<Claims, MarkerError>> {
        let (body, version) = text
            .trim()
            .strip_suffix(MARKER_TAG_END)?
            .rsplit_once(MARKER_TAG)?;
        Some(Self::decode(text, body, version))
    }

    fn decode(text: &str, body: &str, version: &str) -> Result<Claims, MarkerError> {
        if version != MARKER_VERSION {
            return Err(MarkerError::UnsupportedVersion(version.to_owned()));
        }
        let claims = body
            .strip_prefix(MARKER_LABEL)
            .and_then(|rest| rest.strip_prefix(" `"))
            .and_then(|rest| rest.strip_suffix('`'))
            .ok_or(MarkerError::Malformed)?;
        let claims = Claims::parse(claims).map_err(MarkerError::Claims)?;
        let canonical = claims.to_marker();
        if canonical != text {
            return Err(MarkerError::NotCanonical(canonical));
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(effects: &[Effect], properties: &[Property]) -> Claims {
        Claims {
            effects: effects.iter().copied().collect(),
            properties: properties.iter().copied().collect(),
            asserted: Default::default(),
        }
    }

    /// `claims` with `idempotent` asserted.
    fn asserting_idempotent(effects: &[Effect]) -> Claims {
        let mut claims = claims(effects, &[Property::Idempotent]);
        claims.asserted.insert(Property::Idempotent);
        claims
    }

    /// `claims` with `deterministic` asserted.
    fn asserting_deterministic(effects: &[Effect], properties: &[Property]) -> Claims {
        let mut claims = claims(effects, properties);
        claims.properties.insert(Property::Deterministic);
        claims.asserted.insert(Property::Deterministic);
        claims
    }

    /// Every shape of claims the grammar accepts: properties alone, with
    /// effects, asserted, `deterministic` in each combination it allows.
    fn every_shape() -> Vec<Claims> {
        use Effect::*;
        use Property::*;
        vec![
            claims(&[], &[Pure]),
            claims(&[], &[Idempotent]),
            claims(&[], &[Idempotent, Pure]),
            claims(&[MayPanic], &[]),
            claims(&[DbWrite], &[Idempotent]),
            claims(&[Network, DbRead], &[]),
            claims(&Effect::ALL, &[]),
            claims(&Effect::ALL, &[Idempotent]),
            asserting_idempotent(&[]),
            asserting_idempotent(&[Fs]),
            asserting_idempotent(&Effect::ALL),
            claims(&[], &[Deterministic]),
            claims(&[], &[Deterministic, Pure]),
            claims(&[], &[Deterministic, Idempotent]),
            claims(&[], &[Deterministic, Idempotent, Pure]),
            claims(&[MayPanic], &[Deterministic]),
            asserting_deterministic(&[], &[]),
            asserting_deterministic(&[], &[Pure]),
            asserting_deterministic(&[MayPanic], &[]),
            asserting_deterministic(&[MayPanic], &[Idempotent]),
        ]
    }

    #[test]
    fn marker_round_trips() {
        for case in every_shape() {
            assert_eq!(case.validate(), Ok(()), "{case:?}");
            let marker = case.to_marker();
            assert_eq!(
                marker,
                format!("**Warrant:** `{case}` <!-- warrant/2 -->"),
                "{case:?}"
            );
            assert_eq!(Claims::from_marker(&marker), Some(Ok(case)), "{marker}");
        }
    }

    #[test]
    fn marker_is_canonical() {
        let a = claims(&[Effect::Network, Effect::DbRead], &[]);
        let b = claims(&[Effect::DbRead, Effect::Network], &[]);
        assert_eq!(a.to_marker(), b.to_marker());
        assert_eq!(
            a.to_marker(),
            "**Warrant:** `effects(db_read, network)` <!-- warrant/2 -->"
        );
        // No two shapes share a marker.
        let markers: BTreeSet<String> = every_shape().iter().map(Claims::to_marker).collect();
        assert_eq!(markers.len(), every_shape().len());
    }

    #[test]
    fn three_markers() {
        assert_eq!(
            asserting_idempotent(&[Effect::Fs]).to_marker(),
            "**Warrant:** `assert(idempotent), effects(fs)` <!-- warrant/2 -->"
        );
        assert_eq!(
            claims(&[], &[Property::Deterministic, Property::Pure]).to_marker(),
            "**Warrant:** `deterministic, pure` <!-- warrant/2 -->"
        );
        assert_eq!(
            claims(&[Effect::DbWrite], &[Property::Idempotent]).to_marker(),
            "**Warrant:** `idempotent, effects(db_write)` <!-- warrant/2 -->"
        );
    }

    /// Claims the grammar rejects still get a string, but it is not read
    /// back as claims: the macro never writes one.
    #[test]
    fn invalid_claims_do_not_round_trip() {
        assert_eq!(
            claims(&[], &[]).to_marker(),
            "**Warrant:** `` <!-- warrant/2 -->"
        );
        assert_eq!(
            Claims::from_marker(&claims(&[], &[]).to_marker()),
            Some(Err(MarkerError::Claims(SyntaxError::Empty)))
        );
        let contradiction = claims(&[Effect::Fs], &[Property::Pure]);
        assert!(matches!(
            Claims::from_marker(&contradiction.to_marker()),
            Some(Err(MarkerError::Claims(SyntaxError::Contradiction(_))))
        ));
    }

    #[test]
    fn asserted_and_checked_markers_differ() {
        let checked = claims(&[Effect::Fs], &[Property::Idempotent]);
        let asserted = asserting_idempotent(&[Effect::Fs]);
        assert_ne!(checked.to_marker(), asserted.to_marker());
        assert_ne!(checked, asserted);
        assert_eq!(asserted.without_assertions(), checked);
        assert!(asserted.is_idempotent() && asserted.is_asserted(Property::Idempotent));
        assert!(!checked.is_asserted(Property::Idempotent));
    }

    #[test]
    fn ordinary_docs_are_not_markers() {
        assert_eq!(Claims::from_marker("Returns the user."), None);
        assert_eq!(Claims::from_marker(""), None);
        assert_eq!(Claims::from_marker("**Warrant:** `pure`"), None);
        assert_eq!(Claims::from_marker("Not <!-- a tag --> at all."), None);
        assert_eq!(Claims::from_marker("<!-- warrant/2 --> first"), None);
        // Version 1 is no longer read: a crate built by an old macro has no
        // claims as far as this version is concerned.
        assert_eq!(
            Claims::from_marker("@warrant/1 effects= properties=pure"),
            None
        );
    }

    #[test]
    fn look_alikes_are_errors() {
        let canonical = "**Warrant:** `deterministic, pure` <!-- warrant/2 -->";
        let not_canonical = || Some(Err(MarkerError::NotCanonical(canonical.to_owned())));
        // Valid claims, spelled differently.
        for text in [
            "**Warrant:** `pure, deterministic` <!-- warrant/2 -->",
            "**Warrant:** `deterministic,pure` <!-- warrant/2 -->",
            "**Warrant:** ` deterministic, pure ` <!-- warrant/2 -->",
            // What `/// **Warrant:** ...` gives: a leading space.
            " **Warrant:** `deterministic, pure` <!-- warrant/2 -->",
            "**Warrant:** `deterministic, pure` <!-- warrant/2 -->\n",
        ] {
            assert_eq!(Claims::from_marker(text), not_canonical(), "{text:?}");
        }
        // The wrong shape before the tag.
        for text in [
            "**Warrant:**  `deterministic, pure` <!-- warrant/2 -->",
            "**Warrant:** `deterministic, pure`  <!-- warrant/2 -->",
            "**Warrant**: `deterministic, pure` <!-- warrant/2 -->",
            "Warrant: `deterministic, pure` <!-- warrant/2 -->",
            "**Warrant:** deterministic, pure <!-- warrant/2 -->",
            "See below. <!-- warrant/2 -->",
        ] {
            assert_eq!(
                Claims::from_marker(text),
                Some(Err(MarkerError::Malformed)),
                "{text:?}"
            );
        }
        // Another version.
        assert_eq!(
            Claims::from_marker("**Warrant:** `deterministic, pure` <!-- warrant/3 -->"),
            Some(Err(MarkerError::UnsupportedVersion("3".into())))
        );
        assert_eq!(
            Claims::from_marker("**Warrant:** `pure` <!-- warrant/1 -->"),
            Some(Err(MarkerError::UnsupportedVersion("1".into())))
        );
        // Claims that do not parse.
        assert_eq!(
            Claims::from_marker("**Warrant:** `effects(teleport)` <!-- warrant/2 -->"),
            Some(Err(MarkerError::Claims(SyntaxError::UnknownEffect(
                "teleport".into()
            ))))
        );
        assert_eq!(
            Claims::from_marker("**Warrant:** `fast` <!-- warrant/2 -->"),
            Some(Err(MarkerError::Claims(SyntaxError::UnknownClaim(
                "fast".into()
            ))))
        );
        assert!(matches!(
            Claims::from_marker("**Warrant:** `pure, effects(fs)` <!-- warrant/2 -->"),
            Some(Err(MarkerError::Claims(SyntaxError::Contradiction(_))))
        ));
    }

    #[test]
    fn pure_with_effects_is_a_contradiction() {
        assert!(claims(&[], &[Property::Pure]).validate().is_ok());
        assert_eq!(
            claims(&[Effect::Fs], &[Property::Pure]).validate(),
            Err(ClaimError::PureWithEffects(vec![Effect::Fs]))
        );
    }

    #[test]
    fn pure_with_an_assertion_is_a_contradiction() {
        let mut claims = claims(&[], &[Property::Idempotent, Property::Pure]);
        claims.asserted.insert(Property::Idempotent);
        assert_eq!(
            claims.validate(),
            Err(ClaimError::PureWithAssertion(Property::Idempotent))
        );
        assert!(asserting_idempotent(&[Effect::Fs]).validate().is_ok());
    }

    #[test]
    fn claims_print_as_written_and_parse_back() {
        let cases = [
            claims(&[], &[Property::Pure]),
            claims(&[Effect::DbWrite], &[Property::Idempotent]),
            claims(&Effect::ALL, &[Property::Idempotent]),
            claims(&[Effect::Network, Effect::DbRead], &[]),
            asserting_idempotent(&[]),
            asserting_idempotent(&[Effect::Fs]),
        ];
        for case in cases {
            let text = case.to_string();
            assert_eq!(Claims::parse(&text), Ok(case.clone()), "{text}");
        }
        assert_eq!(
            claims(&[Effect::Network, Effect::DbRead], &[Property::Idempotent]).to_string(),
            "idempotent, effects(db_read, network)"
        );
    }

    #[test]
    fn checked_properties() {
        use Effect::*;
        use Property::*;
        assert_eq!(claims(&[], &[Pure]).checked_properties(), [Pure]);
        // `pure` implies `idempotent`; the stronger one is named.
        assert_eq!(
            claims(&[], &[Pure, Idempotent]).checked_properties(),
            [Pure]
        );
        assert_eq!(
            claims(&[DbWrite], &[Idempotent]).checked_properties(),
            [Idempotent]
        );
        assert_eq!(asserting_idempotent(&[Fs]).checked_properties(), []);
        assert_eq!(asserting_idempotent(&[]).checked_properties(), []);
        assert_eq!(claims(&[DbRead], &[]).checked_properties(), []);
        // A trait impl without a claim of its own is held to the trait
        // method's claims without their assertions, so it is checked.
        assert_eq!(
            asserting_idempotent(&[Fs])
                .without_assertions()
                .checked_properties(),
            [Idempotent]
        );

        // `deterministic` is checked unless asserted, and named with `pure`.
        assert_eq!(
            claims(&[], &[Deterministic]).checked_properties(),
            [Deterministic]
        );
        assert_eq!(
            claims(&[MayPanic], &[Deterministic]).checked_properties(),
            [Deterministic]
        );
        assert_eq!(
            claims(&[], &[Deterministic, Pure]).checked_properties(),
            [Deterministic, Pure]
        );
        // `deterministic` implies `idempotent` too, so it is the one named.
        assert_eq!(
            claims(&[], &[Deterministic, Idempotent]).checked_properties(),
            [Deterministic]
        );
        let asserted = asserting_deterministic(&[], &[Pure]);
        assert_eq!(asserted.checked_properties(), [Pure]);
        assert_eq!(
            asserted.without_assertions().checked_properties(),
            [Deterministic, Pure]
        );
        assert_eq!(
            asserting_deterministic(&[MayPanic], &[]).checked_properties(),
            []
        );
    }

    #[test]
    fn assertable_properties() {
        let assertable: Vec<Property> = Property::ALL
            .into_iter()
            .filter(|p| p.is_assertable())
            .collect();
        assert_eq!(assertable, [Property::Deterministic, Property::Idempotent]);
        assert_eq!(
            Property::assertable_list(),
            "`deterministic` and `idempotent`"
        );
    }

    #[test]
    fn an_assertion_skips_the_body_check_only() {
        use Effect::*;
        let asserted = asserting_idempotent(&[Fs]);

        // In the body: retry hazards are not checked, effects are.
        assert!(claims(&[Fs], &[]).excess_in_body_of(&asserted).is_empty());
        let network = claims(&[Fs, Network], &[]).excess_in_body_of(&asserted);
        assert_eq!(network.effects, [Network]);
        assert_eq!(network.retry_hazards, []);

        // A checked `idempotent` caller still is checked.
        let checked = claims(&[Fs], &[Property::Idempotent]);
        assert_eq!(
            claims(&[Fs], &[]).excess_in_body_of(&checked).retry_hazards,
            [Fs]
        );

        // To its callers an asserted function is `idempotent` like any other.
        assert!(asserted.may_be_called_from_idempotent());
        assert!(asserted.excess_over(&checked).is_empty());
        assert!(asserted.excess_in_body_of(&checked).is_empty());

        // As a bound for trait conformance, the assertion does not excuse an
        // implementation that is not `idempotent`.
        assert_eq!(
            claims(&[Fs], &[]).excess_over(&asserted).retry_hazards,
            [Fs]
        );
    }

    #[test]
    fn retry_safe_effects() {
        let safe: Vec<Effect> = Effect::ALL
            .into_iter()
            .filter(|e| e.is_retry_safe())
            .collect();
        assert_eq!(
            safe,
            [
                Effect::Clock,
                Effect::Console,
                Effect::DbRead,
                Effect::Env,
                Effect::MayPanic,
                Effect::Random
            ]
        );
    }

    #[test]
    fn what_idempotent_may_call() {
        let allowed = [
            claims(&[], &[Property::Pure]),
            claims(&[], &[Property::Idempotent]),
            claims(&[], &[Property::Idempotent, Property::Pure]),
            claims(&[Effect::DbRead], &[]),
            claims(&[Effect::MayPanic], &[]),
            claims(&[Effect::DbRead, Effect::MayPanic], &[]),
            claims(
                &[Effect::Clock, Effect::Console, Effect::Env, Effect::Random],
                &[],
            ),
            claims(&[Effect::DbWrite], &[Property::Idempotent]),
            claims(&Effect::ALL, &[Property::Idempotent]),
        ];
        for callee in allowed {
            assert_eq!(callee.retry_hazards(), [], "{callee:?}");
            assert!(callee.may_be_called_from_idempotent(), "{callee:?}");
        }

        let forbidden = [
            (claims(&[Effect::DbWrite], &[]), vec![Effect::DbWrite]),
            (claims(&[Effect::Fs], &[]), vec![Effect::Fs]),
            (claims(&[Effect::Network], &[]), vec![Effect::Network]),
            (
                claims(&[Effect::DbRead, Effect::DbWrite, Effect::MayPanic], &[]),
                vec![Effect::DbWrite],
            ),
            (claims(&[Effect::Process], &[]), vec![Effect::Process]),
            (
                claims(&Effect::ALL, &[]),
                vec![
                    Effect::DbWrite,
                    Effect::Fs,
                    Effect::Network,
                    Effect::Process,
                ],
            ),
        ];
        for (callee, hazards) in forbidden {
            assert_eq!(callee.retry_hazards(), hazards, "{callee:?}");
            assert!(!callee.may_be_called_from_idempotent(), "{callee:?}");
        }
    }

    #[test]
    fn what_fits_within_a_bound() {
        use Effect::*;
        use Property::*;
        let excess = |claims: Claims, bound: Claims| {
            let excess = claims.excess_over(&bound);
            (excess.effects, excess.retry_hazards)
        };
        let none: Vec<Effect> = Vec::new();

        // A `pure` bound allows no effects; its implied idempotency is not
        // reported again.
        let pure = claims(&[], &[Pure]);
        assert_eq!(
            excess(claims(&[], &[Pure]), pure.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[], &[Idempotent]), pure.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[], &[]), pure.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[DbWrite, MayPanic], &[]), pure.clone()),
            (vec![DbWrite, MayPanic], none.clone())
        );

        // Effects must be a subset.
        let reads = claims(&[DbRead, DbWrite], &[]);
        assert_eq!(
            excess(claims(&[DbRead], &[]), reads.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[DbRead, Fs, Network], &[]), reads.clone()),
            (vec![Fs, Network], none.clone())
        );

        // An `idempotent` bound needs claims that are safe to retry.
        let upsert = claims(&[DbWrite], &[Idempotent]);
        assert_eq!(
            excess(claims(&[DbWrite], &[Idempotent]), upsert.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[DbRead], &[]), upsert.clone()),
            (vec![DbRead], none.clone())
        );
        assert_eq!(
            excess(claims(&[], &[Pure]), upsert.clone()),
            (none.clone(), none.clone())
        );
        assert_eq!(
            excess(claims(&[DbWrite], &[]), upsert.clone()),
            (none.clone(), vec![DbWrite])
        );
        assert_eq!(
            excess(claims(&[DbWrite, Network], &[]), upsert.clone()),
            (vec![Network], vec![DbWrite, Network])
        );
        assert!(
            claims(&[MayPanic], &[])
                .excess_over(&claims(&[MayPanic], &[Idempotent]))
                .is_empty()
        );

        // No properties on the bound: only effects matter.
        assert!(
            claims(&[Fs], &[])
                .excess_over(&claims(&[Fs], &[]))
                .is_empty()
        );
    }

    #[test]
    fn deterministic_markers() {
        use Property::*;
        assert_eq!(
            claims(&[], &[Idempotent, Pure]).to_marker(),
            "**Warrant:** `idempotent, pure` <!-- warrant/2 -->"
        );
        assert_eq!(
            asserting_deterministic(&[Effect::MayPanic], &[]).to_marker(),
            "**Warrant:** `assert(deterministic), effects(may_panic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            asserting_deterministic(&[], &[Pure]).to_marker(),
            "**Warrant:** `pure, assert(deterministic)` <!-- warrant/2 -->"
        );
        // Asserting both is a contradiction the grammar rejects, so such a
        // marker is never read back.
        let mut both = asserting_deterministic(&[], &[Idempotent]);
        both.asserted.insert(Idempotent);
        assert_eq!(
            both.to_marker(),
            "**Warrant:** `assert(deterministic, idempotent)` <!-- warrant/2 -->"
        );
        assert!(matches!(
            Claims::from_marker(&both.to_marker()),
            Some(Err(MarkerError::Claims(SyntaxError::Contradiction(_))))
        ));
    }

    #[test]
    fn deterministic_contradictions() {
        use Effect::*;
        use Property::*;
        assert!(claims(&[], &[Deterministic]).validate().is_ok());
        assert!(claims(&[MayPanic], &[Deterministic]).validate().is_ok());
        assert!(claims(&[], &[Deterministic, Pure]).validate().is_ok());
        assert!(claims(&[], &[Deterministic, Idempotent]).validate().is_ok());
        assert!(asserting_deterministic(&[], &[Pure]).validate().is_ok());
        assert!(
            asserting_deterministic(&[MayPanic], &[Idempotent])
                .validate()
                .is_ok()
        );
        assert_eq!(
            claims(&[Fs, MayPanic, Network], &[Deterministic]).validate(),
            Err(ClaimError::DeterministicWithEffects(vec![Fs, Network]))
        );
        assert_eq!(
            asserting_deterministic(&[Clock], &[]).validate(),
            Err(ClaimError::DeterministicWithEffects(vec![Clock]))
        );
        // `pure` with effects is reported as before, even with `deterministic`.
        assert_eq!(
            claims(&[Fs], &[Deterministic, Pure]).validate(),
            Err(ClaimError::PureWithEffects(vec![Fs]))
        );
        let mut asserts_idempotent = claims(&[], &[Deterministic, Idempotent]);
        asserts_idempotent.asserted.insert(Idempotent);
        assert_eq!(
            asserts_idempotent.validate(),
            Err(ClaimError::DeterministicWithAssertedIdempotent)
        );
        asserts_idempotent.asserted.insert(Deterministic);
        assert_eq!(
            asserts_idempotent.validate(),
            Err(ClaimError::DeterministicWithAssertedIdempotent)
        );
        assert_eq!(
            ClaimError::DeterministicWithEffects(vec![Fs]).to_string(),
            "`deterministic` allows no effect except `may_panic`, so it contradicts the declared \
             effects: fs"
        );
    }

    #[test]
    fn what_deterministic_may_call() {
        use Effect::*;
        use Property::*;
        let caller = claims(&[MayPanic], &[Deterministic]);
        let fits = |callee: Claims| callee.excess_in_body_of(&caller).is_empty();

        assert!(fits(claims(&[], &[Deterministic])));
        assert!(fits(claims(&[], &[Deterministic, Pure])));
        assert!(fits(claims(&[MayPanic], &[Deterministic])));
        assert!(fits(asserting_deterministic(&[MayPanic], &[])));

        // `pure` does not imply `deterministic`.
        let pure = claims(&[], &[Pure]).excess_in_body_of(&caller);
        assert_eq!(
            pure,
            Excess {
                nondeterministic: true,
                ..Excess::default()
            }
        );
        assert!(
            claims(&[MayPanic], &[])
                .excess_in_body_of(&caller)
                .nondeterministic
        );
        assert!(
            claims(&[], &[Idempotent])
                .excess_in_body_of(&caller)
                .nondeterministic
        );

        // An effect a `deterministic` function can't have is reported as an
        // effect, not a second time as nondeterminism.
        let fs = claims(&[Fs], &[]).excess_in_body_of(&caller);
        assert_eq!((fs.effects, fs.nondeterministic), (vec![Fs], false));
        // `may_panic` alone is a separate problem from determinism: both.
        let strict = claims(&[], &[Deterministic]);
        let panics = claims(&[MayPanic], &[]).excess_in_body_of(&strict);
        assert_eq!(
            (panics.effects, panics.nondeterministic),
            (vec![MayPanic], true)
        );

        // An asserted caller is not checked for determinism; its effects are.
        let asserted = asserting_deterministic(&[], &[]);
        assert!(claims(&[], &[Pure]).excess_in_body_of(&asserted).is_empty());
        let excess = claims(&[MayPanic], &[]).excess_in_body_of(&asserted);
        assert_eq!(
            (excess.effects, excess.nondeterministic),
            (vec![MayPanic], false)
        );
        // But as a bound for trait conformance, it is not excused.
        assert!(claims(&[], &[Pure]).excess_over(&asserted).nondeterministic);
        assert!(asserted.excess_over(&caller).is_empty());

        // Callers that are not `deterministic` don't care.
        assert!(
            claims(&[], &[Pure])
                .excess_over(&claims(&[], &[Pure]))
                .is_empty()
        );
    }

    /// The existing `idempotent` rule already lets an `idempotent` function
    /// call a `deterministic` one: its only possible effect, `may_panic`, is
    /// safe to retry.
    #[test]
    fn idempotent_may_call_deterministic() {
        use Effect::*;
        use Property::*;
        let caller = claims(&[MayPanic], &[Idempotent]);
        for callee in [
            claims(&[], &[Deterministic]),
            claims(&[MayPanic], &[Deterministic]),
            asserting_deterministic(&[MayPanic], &[]),
        ] {
            assert!(callee.may_be_called_from_idempotent(), "{callee:?}");
            assert!(callee.excess_in_body_of(&caller).is_empty(), "{callee:?}");
        }
    }

    #[test]
    fn names_round_trip() {
        for effect in Effect::ALL {
            assert_eq!(Effect::from_name(effect.name()), Some(effect));
        }
        for property in Property::ALL {
            assert_eq!(Property::from_name(property.name()), Some(property));
        }
    }
}
