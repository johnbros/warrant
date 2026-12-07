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
//! - The marker the macro leaves for the lint: [`Claims::to_marker`],
//!   [`Claims::from_marker`].
//! - Tables of claims for code without attributes: [`Table`].

mod grammar;
mod table;

use std::collections::BTreeSet;
use std::fmt;

pub use grammar::{ClaimsBuilder, SyntaxError};
pub use table::{Entry, EntryError, EntryErrorKind, Pattern, PatternError, Table};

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
    /// May panic.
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Property {
    /// Safe to call more than once with the same arguments.
    Idempotent,
    /// Has none of the effects in the vocabulary ([`Effect`]).
    ///
    /// In-process memory is not an effect: allocation, atomics, locks,
    /// channels, threads and interior mutability (`Cell`, `RefCell`) are all
    /// allowed in a `pure` function. So `pure` is not "a deterministic
    /// function of its arguments" in the strict sense: a `pure` function can
    /// read a shared counter. This definition is provisional (#10).
    Pure,
}

impl Property {
    /// Every property, in canonical order.
    pub const ALL: [Property; 2] = [Property::Idempotent, Property::Pure];

    /// The name used in `#[warrant(...)]`.
    pub const fn name(self) -> &'static str {
        match self {
            Property::Idempotent => "idempotent",
            Property::Pure => "pure",
        }
    }

    /// Looks a property up by its name.
    pub fn from_name(name: &str) -> Option<Property> {
        Property::ALL.into_iter().find(|p| p.name() == name)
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
    /// Properties the function declares it holds.
    pub properties: BTreeSet<Property>,
}

/// What one set of claims allows beyond another; see [`Claims::excess_over`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Excess {
    /// Effects not declared by the bound, in canonical order.
    pub effects: Vec<Effect>,
    /// When the bound is `idempotent`: the effects that make the claims
    /// unsafe to retry, in canonical order (see [`Claims::retry_hazards`]).
    pub retry_hazards: Vec<Effect>,
}

impl Excess {
    /// Whether the claims fit within the bound.
    pub fn is_empty(&self) -> bool {
        self.effects.is_empty() && self.retry_hazards.is_empty()
    }
}

/// Why a set of claims contradicts itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// `pure` was declared together with one or more effects.
    PureWithEffects(Vec<Effect>),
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
        }
    }
}

impl std::error::Error for ClaimError {}

/// Why a marker string could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarkerError {
    /// The marker was written by a version of Warrant this one cannot read.
    UnsupportedVersion(String),
    /// A field was not `effects=` or `properties=`.
    UnknownField(String),
    /// An effect name is not in the vocabulary.
    UnknownEffect(String),
    /// A property name is not in the vocabulary.
    UnknownProperty(String),
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkerError::UnsupportedVersion(v) => write!(f, "unsupported marker version `{v}`"),
            MarkerError::UnknownField(x) => write!(f, "unknown marker field `{x}`"),
            MarkerError::UnknownEffect(x) => write!(f, "unknown effect `{x}`"),
            MarkerError::UnknownProperty(x) => write!(f, "unknown property `{x}`"),
        }
    }
}

impl std::error::Error for MarkerError {}

/// Prefix that identifies a Warrant marker.
pub const MARKER_PREFIX: &str = "@warrant/";

/// Version of the marker format this crate writes.
pub const MARKER_VERSION: &str = "1";

impl Claims {
    /// Whether the function is declared `pure`.
    pub fn is_pure(&self) -> bool {
        self.properties.contains(&Property::Pure)
    }

    /// Whether the function is declared `idempotent`.
    pub fn is_idempotent(&self) -> bool {
        self.properties.contains(&Property::Idempotent)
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
    /// would not make it safe to repeat (an upsert, say). Every `idempotent`
    /// function above that point is checked against this.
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
    /// claims have no excess over the caller's. An implementation of a trait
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
    /// ```
    pub fn excess_over(&self, bound: &Claims) -> Excess {
        Excess {
            effects: self.effects.difference(&bound.effects).copied().collect(),
            retry_hazards: if bound.is_idempotent() {
                self.retry_hazards()
            } else {
                Vec::new()
            },
        }
    }

    /// Checks that the claims do not contradict each other.
    pub fn validate(&self) -> Result<(), ClaimError> {
        if self.is_pure() && !self.effects.is_empty() {
            return Err(ClaimError::PureWithEffects(
                self.effects.iter().copied().collect(),
            ));
        }
        Ok(())
    }

    /// Encodes the claims as a marker string.
    ///
    /// The encoding is canonical: equal claims always give the same string,
    /// whatever order they were written in.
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
    ///     "@warrant/1 effects=db_write,network properties=idempotent"
    /// );
    /// ```
    pub fn to_marker(&self) -> String {
        let effects: Vec<&str> = self.effects.iter().map(|e| e.name()).collect();
        let properties: Vec<&str> = self.properties.iter().map(|p| p.name()).collect();
        format!(
            "{MARKER_PREFIX}{MARKER_VERSION} effects={} properties={}",
            effects.join(","),
            properties.join(",")
        )
    }

    /// Decodes a marker string.
    ///
    /// Returns `None` if `text` is not a Warrant marker at all, so callers can
    /// skip ordinary doc comments cheaply. Returns `Some(Err(_))` if it is a
    /// marker but cannot be read.
    pub fn from_marker(text: &str) -> Option<Result<Claims, MarkerError>> {
        let rest = text.trim().strip_prefix(MARKER_PREFIX)?;
        Some(Self::decode(rest))
    }

    fn decode(rest: &str) -> Result<Claims, MarkerError> {
        let mut fields = rest.split(' ');
        let version = fields.next().unwrap_or_default();
        if version != MARKER_VERSION {
            return Err(MarkerError::UnsupportedVersion(version.to_owned()));
        }
        let mut claims = Claims::default();
        for field in fields.filter(|f| !f.is_empty()) {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| MarkerError::UnknownField(field.to_owned()))?;
            let names = value.split(',').filter(|n| !n.is_empty());
            match key {
                "effects" => {
                    for name in names {
                        let effect = Effect::from_name(name)
                            .ok_or_else(|| MarkerError::UnknownEffect(name.to_owned()))?;
                        claims.effects.insert(effect);
                    }
                }
                "properties" => {
                    for name in names {
                        let property = Property::from_name(name)
                            .ok_or_else(|| MarkerError::UnknownProperty(name.to_owned()))?;
                        claims.properties.insert(property);
                    }
                }
                _ => return Err(MarkerError::UnknownField(key.to_owned())),
            }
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
        }
    }

    #[test]
    fn marker_round_trips() {
        let cases = [
            claims(&[], &[]),
            claims(&[], &[Property::Pure]),
            claims(&[Effect::DbWrite], &[Property::Idempotent]),
            claims(&Effect::ALL, &[Property::Idempotent]),
        ];
        for case in cases {
            let marker = case.to_marker();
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
            "@warrant/1 effects=db_read,network properties="
        );
    }

    #[test]
    fn ordinary_docs_are_not_markers() {
        assert_eq!(Claims::from_marker("Returns the user."), None);
        assert_eq!(Claims::from_marker(""), None);
    }

    #[test]
    fn bad_markers_are_errors() {
        assert_eq!(
            Claims::from_marker("@warrant/2 effects="),
            Some(Err(MarkerError::UnsupportedVersion("2".into())))
        );
        assert_eq!(
            Claims::from_marker("@warrant/1 effects=teleport"),
            Some(Err(MarkerError::UnknownEffect("teleport".into())))
        );
        assert_eq!(
            Claims::from_marker("@warrant/1 properties=fast"),
            Some(Err(MarkerError::UnknownProperty("fast".into())))
        );
        assert_eq!(
            Claims::from_marker("@warrant/1 cost=cheap"),
            Some(Err(MarkerError::UnknownField("cost".into())))
        );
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
    fn names_round_trip() {
        for effect in Effect::ALL {
            assert_eq!(Effect::from_name(effect.name()), Some(effect));
        }
        for property in Property::ALL {
            assert_eq!(Property::from_name(property.name()), Some(property));
        }
    }
}
