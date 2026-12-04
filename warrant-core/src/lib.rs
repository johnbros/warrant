//! Claim vocabulary and marker encoding for Warrant.
//!
//! This crate is the single source of truth for what a claim is. Both
//! `warrant-macros` (which declares claims) and `warrant-lint` (which checks
//! them) depend on it, so the two can never disagree about the vocabulary or
//! about how a claim is written down.
//!
//! It has no dependencies and builds on stable and on the pinned nightly.

use std::collections::BTreeSet;
use std::fmt;

/// Something a function does besides returning a value.
///
/// Variants are declared in alphabetical order of their names, so the derived
/// `Ord` gives a stable, human-predictable order in markers and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Reads from a database.
    DbRead,
    /// Writes to a database.
    DbWrite,
    /// Touches the filesystem.
    Fs,
    /// May panic.
    MayPanic,
    /// Performs network I/O.
    Network,
}

impl Effect {
    /// Every effect, in canonical order.
    pub const ALL: [Effect; 5] = [
        Effect::DbRead,
        Effect::DbWrite,
        Effect::Fs,
        Effect::MayPanic,
        Effect::Network,
    ];

    /// The name used in `#[warrant(effects(...))]`.
    pub const fn name(self) -> &'static str {
        match self {
            Effect::DbRead => "db_read",
            Effect::DbWrite => "db_write",
            Effect::Fs => "fs",
            Effect::MayPanic => "may_panic",
            Effect::Network => "network",
        }
    }

    /// Looks an effect up by its name.
    pub fn from_name(name: &str) -> Option<Effect> {
        Effect::ALL.into_iter().find(|e| e.name() == name)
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
    /// Has no effects at all.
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
    fn names_round_trip() {
        for effect in Effect::ALL {
            assert_eq!(Effect::from_name(effect.name()), Some(effect));
        }
        for property in Property::ALL {
            assert_eq!(Property::from_name(property.name()), Some(property));
        }
    }
}
