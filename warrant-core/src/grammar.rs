//! The claim grammar: what may appear inside `#[warrant(...)]`, and the same
//! text written as a string in a claims table.
//!
//! ```text
//! claims := claim ("," claim)* ","?
//! claim  := property
//!         | "effects" "(" effect ("," effect)* ","? ")"
//!         | "assert" "(" property ("," property)* ","? ")"
//! ```
//!
//! Only `idempotent` (#11) and `deterministic` (#14) may be asserted, and a
//! property is either declared or asserted, not both.
//!
//! The rules (which names exist, what may be repeated, what contradicts what)
//! live in [`ClaimsBuilder`]. `warrant-macros` drives it from the attribute's
//! tokens so it can point errors at the offending token; [`Claims::parse`]
//! drives it from plain text for tables, which have no tokens to point at.

use std::fmt;
use std::str::FromStr;

use crate::{ClaimError, Claims, Effect, Property};

/// Why claim text is not a valid list of claims.
///
/// The messages are the ones `#[warrant(...)]` reports, so a claim is
/// rejected for the same reason in the same words wherever it is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyntaxError {
    /// No claims at all.
    Empty,
    /// `effects(...)` appears twice.
    EffectsGivenTwice,
    /// `effects()` with nothing inside.
    EmptyEffects,
    /// The same effect twice inside `effects(...)`.
    EffectListedTwice(Effect),
    /// A property such as `pure` inside `effects(...)`.
    PropertyInEffects(Property),
    /// A name inside `effects(...)` that is not an effect.
    UnknownEffect(String),
    /// The same property twice.
    PropertyGivenTwice(Property),
    /// An effect such as `fs` outside `effects(...)`.
    EffectAtTopLevel(Effect),
    /// A top-level name that is neither a property nor `effects`.
    UnknownClaim(String),
    /// `assert(...)` appears twice.
    AssertGivenTwice,
    /// `assert()` with nothing inside.
    EmptyAssert,
    /// A name inside `assert(...)` that cannot be asserted: `pure`,
    /// `effects`, an effect, or an unknown name.
    NotAssertable(String),
    /// A property both declared and asserted, as in
    /// `idempotent, assert(idempotent)`.
    DeclaredAndAsserted(Property),
    /// The claims are well formed but contradict each other.
    Contradiction(ClaimError),
    /// Text that does not have the shape of a claim list. Only plain-text
    /// parsing reports this; the macro gets the same mistakes from `syn`.
    Malformed(String),
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyntaxError::Empty => f.write_str("no claims given; write at least one, e.g. `pure`"),
            SyntaxError::EffectsGivenTwice => f.write_str("`effects(...)` is given more than once"),
            SyntaxError::EmptyEffects => {
                f.write_str("`effects()` is empty; write `pure` to declare no effects")
            }
            SyntaxError::EffectListedTwice(effect) => {
                write!(f, "effect `{effect}` is listed twice")
            }
            SyntaxError::PropertyInEffects(property) => write!(
                f,
                "`{property}` is a property, not an effect; write it outside `effects(...)`"
            ),
            SyntaxError::UnknownEffect(name) => write!(
                f,
                "unknown effect `{name}`; expected one of: {}",
                Effect::ALL.map(Effect::name).join(", ")
            ),
            SyntaxError::PropertyGivenTwice(property) => {
                write!(f, "`{property}` is given more than once")
            }
            SyntaxError::EffectAtTopLevel(effect) => {
                write!(
                    f,
                    "`{effect}` is an effect; write it as `effects({effect})`"
                )
            }
            SyntaxError::UnknownClaim(name) => write!(
                f,
                "unknown claim `{name}`; expected `effects(...)` or one of: {}",
                Property::ALL.map(Property::name).join(", ")
            ),
            SyntaxError::AssertGivenTwice => f.write_str("`assert(...)` is given more than once"),
            SyntaxError::EmptyAssert => write!(
                f,
                "`assert()` is empty; only {} can be asserted, as in `assert(idempotent)`",
                Property::assertable_list()
            ),
            SyntaxError::NotAssertable(name) => {
                let name = if name == "effects" {
                    "effects(...)"
                } else {
                    name
                };
                write!(
                    f,
                    "`{name}` cannot be asserted; only {} can be asserted, as in \
                     `assert(idempotent)`",
                    Property::assertable_list()
                )
            }
            SyntaxError::DeclaredAndAsserted(property) => write!(
                f,
                "`{property}` is both declared and asserted; write only `assert({property})`"
            ),
            SyntaxError::Contradiction(error) => error.fmt(f),
            SyntaxError::Malformed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SyntaxError {}

/// Builds [`Claims`] one name at a time and enforces the grammar's rules.
///
/// A front end reads names in the order they are written and feeds them in:
/// [`property`](Self::property) for a bare name at the top level,
/// [`effects`](Self::effects) when it opens `effects(...)`, then
/// [`effect`](Self::effect) for each name inside, likewise
/// [`assert`](Self::assert) and [`asserted`](Self::asserted) for
/// `assert(...)`, and finally [`finish`](Self::finish).
#[derive(Clone, Debug, Default)]
pub struct ClaimsBuilder {
    claims: Claims,
    seen_effects: bool,
    seen_assert: bool,
}

impl ClaimsBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// A bare name at the top level, which must be a property.
    pub fn property(&mut self, name: &str) -> Result<Property, SyntaxError> {
        match Property::from_name(name) {
            Some(property) => {
                if self.claims.asserted.contains(&property) {
                    return Err(SyntaxError::DeclaredAndAsserted(property));
                }
                if !self.claims.properties.insert(property) {
                    return Err(SyntaxError::PropertyGivenTwice(property));
                }
                Ok(property)
            }
            None => Err(match Effect::from_name(name) {
                Some(effect) => SyntaxError::EffectAtTopLevel(effect),
                None => SyntaxError::UnknownClaim(name.to_owned()),
            }),
        }
    }

    /// Opens `effects(...)`. `is_empty` says whether nothing is inside.
    pub fn effects(&mut self, is_empty: bool) -> Result<(), SyntaxError> {
        if self.seen_effects {
            return Err(SyntaxError::EffectsGivenTwice);
        }
        self.seen_effects = true;
        if is_empty {
            return Err(SyntaxError::EmptyEffects);
        }
        Ok(())
    }

    /// One name inside `effects(...)`.
    pub fn effect(&mut self, name: &str) -> Result<Effect, SyntaxError> {
        match Effect::from_name(name) {
            Some(effect) => {
                if !self.claims.effects.insert(effect) {
                    return Err(SyntaxError::EffectListedTwice(effect));
                }
                Ok(effect)
            }
            None => Err(match Property::from_name(name) {
                Some(property) => SyntaxError::PropertyInEffects(property),
                None => SyntaxError::UnknownEffect(name.to_owned()),
            }),
        }
    }

    /// Opens `assert(...)`. `is_empty` says whether nothing is inside.
    pub fn assert(&mut self, is_empty: bool) -> Result<(), SyntaxError> {
        if self.seen_assert {
            return Err(SyntaxError::AssertGivenTwice);
        }
        self.seen_assert = true;
        if is_empty {
            return Err(SyntaxError::EmptyAssert);
        }
        Ok(())
    }

    /// One name inside `assert(...)`, which must be an
    /// [assertable](Property::is_assertable) property. It is declared, as if
    /// written bare, and recorded as asserted.
    pub fn asserted(&mut self, name: &str) -> Result<Property, SyntaxError> {
        let property = Property::from_name(name)
            .filter(|property| property.is_assertable())
            .ok_or_else(|| SyntaxError::NotAssertable(name.to_owned()))?;
        if self.claims.asserted.contains(&property) {
            return Err(SyntaxError::PropertyGivenTwice(property));
        }
        if self.claims.properties.contains(&property) {
            return Err(SyntaxError::DeclaredAndAsserted(property));
        }
        self.claims.properties.insert(property);
        self.claims.asserted.insert(property);
        Ok(property)
    }

    /// The claims read so far, checked for contradictions.
    pub fn finish(self) -> Result<Claims, ClaimError> {
        self.claims.validate()?;
        Ok(self.claims)
    }
}

impl Claims {
    /// Parses claims written as text, in the same grammar as the arguments of
    /// `#[warrant(...)]`.
    ///
    /// ```
    /// use warrant_core::{Claims, Effect, Property};
    ///
    /// let claims = Claims::parse("idempotent, effects(db_write)").unwrap();
    /// assert!(claims.properties.contains(&Property::Idempotent));
    /// assert!(claims.effects.contains(&Effect::DbWrite));
    ///
    /// assert!(Claims::parse("pure, effects(fs)").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Claims, SyntaxError> {
        Parser::new(text).claims()
    }
}

impl FromStr for Claims {
    type Err = SyntaxError;

    fn from_str(text: &str) -> Result<Claims, SyntaxError> {
        Claims::parse(text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Name(&'a str),
    Open,
    Close,
    Comma,
    Other(char),
}

impl fmt::Display for Token<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Token::Name(name) => write!(f, "`{name}`"),
            Token::Open => f.write_str("`(`"),
            Token::Close => f.write_str("`)`"),
            Token::Comma => f.write_str("`,`"),
            Token::Other(c) => write!(f, "`{c}`"),
        }
    }
}

struct Parser<'a> {
    rest: &'a str,
    builder: ClaimsBuilder,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Parser {
            rest: text,
            builder: ClaimsBuilder::new(),
        }
    }

    fn next(&mut self) -> Option<Token<'a>> {
        self.rest = self.rest.trim_start();
        let c = self.rest.chars().next()?;
        let token = match c {
            '(' => Token::Open,
            ')' => Token::Close,
            ',' => Token::Comma,
            c if c == '_' || c.is_ascii_alphabetic() => {
                let end = self
                    .rest
                    .find(|c: char| c != '_' && !c.is_ascii_alphanumeric())
                    .unwrap_or(self.rest.len());
                let (name, rest) = self.rest.split_at(end);
                self.rest = rest;
                return Some(Token::Name(name));
            }
            other => Token::Other(other),
        };
        self.rest = &self.rest[c.len_utf8()..];
        Some(token)
    }

    fn claims(mut self) -> Result<Claims, SyntaxError> {
        let mut token = self.next().ok_or(SyntaxError::Empty)?;
        loop {
            let Token::Name(name) = token else {
                return Err(malformed(format!("expected a claim, found {token}")));
            };
            match name {
                "effects" => self.list(List::Effects)?,
                "assert" => self.list(List::Assert)?,
                _ => {
                    self.builder.property(name)?;
                }
            }
            match self.next() {
                None => break,
                Some(Token::Comma) => match self.next() {
                    None => break,
                    Some(next) => token = next,
                },
                Some(other) => {
                    return Err(malformed(format!(
                        "expected `,` between claims, found {other}"
                    )));
                }
            }
        }
        self.builder.finish().map_err(SyntaxError::Contradiction)
    }

    /// Reads `(a, b, ...)` after `effects` or `assert`.
    fn list(&mut self, list: List) -> Result<(), SyntaxError> {
        let keyword = list.keyword();
        if self.next() != Some(Token::Open) {
            return Err(malformed(format!("expected `(` after `{keyword}`")));
        }
        let mut token = self.next();
        let is_empty = token == Some(Token::Close);
        match list {
            List::Effects => self.builder.effects(is_empty)?,
            List::Assert => self.builder.assert(is_empty)?,
        }
        let not_closed = || malformed(format!("`{keyword}(` is not closed"));
        loop {
            match token {
                Some(Token::Name(name)) => match list {
                    List::Effects => {
                        self.builder.effect(name)?;
                    }
                    List::Assert => {
                        self.builder.asserted(name)?;
                    }
                },
                Some(other) => {
                    return Err(malformed(format!(
                        "expected {} inside `{keyword}(...)`, found {other}",
                        list.item()
                    )));
                }
                None => return Err(not_closed()),
            }
            match self.next() {
                Some(Token::Close) => return Ok(()),
                Some(Token::Comma) => {}
                Some(other) => {
                    return Err(malformed(format!(
                        "expected `,` or `)` after {}, found {other}",
                        list.item()
                    )));
                }
                None => return Err(not_closed()),
            }
            token = self.next();
            if token == Some(Token::Close) {
                return Ok(()); // trailing comma
            }
        }
    }
}

/// The two parenthesized lists in the grammar.
#[derive(Clone, Copy)]
enum List {
    Effects,
    Assert,
}

impl List {
    fn keyword(self) -> &'static str {
        match self {
            List::Effects => "effects",
            List::Assert => "assert",
        }
    }

    /// What one item of the list is called in messages.
    fn item(self) -> &'static str {
        match self {
            List::Effects => "an effect",
            List::Assert => "a property",
        }
    }
}

fn malformed(message: String) -> SyntaxError {
    SyntaxError::Malformed(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(text: &str) -> String {
        Claims::parse(text)
            .unwrap_or_else(|e| panic!("`{text}` should parse: {e}"))
            .to_marker()
    }

    fn error(text: &str) -> SyntaxError {
        Claims::parse(text).expect_err(text)
    }

    #[test]
    fn parses_properties_and_effects() {
        assert_eq!(marker("pure"), "**Warrant:** `pure` <!-- warrant/2 -->");
        assert_eq!(
            marker("idempotent, effects(network, db_write)"),
            "**Warrant:** `idempotent, effects(db_write, network)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("effects(may_panic)"),
            "**Warrant:** `effects(may_panic)` <!-- warrant/2 -->"
        );
    }

    #[test]
    fn whitespace_order_and_trailing_commas_do_not_matter() {
        let canonical = marker("idempotent, effects(db_read, fs)");
        for text in [
            "effects(fs, db_read), idempotent",
            "  idempotent ,effects( db_read ,fs )  ",
            "idempotent,effects(db_read,fs,),",
            "effects(\n  fs,\n  db_read,\n),\nidempotent",
        ] {
            assert_eq!(marker(text), canonical, "{text:?}");
        }
    }

    #[test]
    fn accepts_pure_with_idempotent() {
        assert_eq!(
            marker("pure, idempotent"),
            "**Warrant:** `idempotent, pure` <!-- warrant/2 -->"
        );
    }

    #[test]
    fn rejects_what_the_attribute_rejects() {
        assert_eq!(error(""), SyntaxError::Empty);
        assert_eq!(error("   "), SyntaxError::Empty);
        assert_eq!(error("effects()"), SyntaxError::EmptyEffects);
        assert_eq!(error("fast"), SyntaxError::UnknownClaim("fast".into()));
        assert_eq!(
            error("effects(teleport)"),
            SyntaxError::UnknownEffect("teleport".into())
        );
        assert_eq!(
            error("db_write"),
            SyntaxError::EffectAtTopLevel(Effect::DbWrite)
        );
        assert_eq!(
            error("effects(pure)"),
            SyntaxError::PropertyInEffects(Property::Pure)
        );
        assert_eq!(
            error("pure, pure"),
            SyntaxError::PropertyGivenTwice(Property::Pure)
        );
        assert_eq!(
            error("effects(fs, fs)"),
            SyntaxError::EffectListedTwice(Effect::Fs)
        );
        assert_eq!(
            error("effects(fs), effects(network)"),
            SyntaxError::EffectsGivenTwice
        );
    }

    #[test]
    fn rejects_pure_with_effects() {
        // Decided in issue #4: a function that may panic is not `pure`.
        for text in ["pure, effects(db_write)", "effects(may_panic), pure"] {
            assert!(
                matches!(
                    error(text),
                    SyntaxError::Contradiction(ClaimError::PureWithEffects(_))
                ),
                "{text}"
            );
        }
        assert_eq!(
            error("pure, effects(may_panic)").to_string(),
            "`pure` contradicts the declared effects: may_panic"
        );
    }

    #[test]
    fn parses_assertions() {
        let canonical = "**Warrant:** `assert(idempotent), effects(fs)` <!-- warrant/2 -->";
        for text in [
            "assert(idempotent), effects(fs)",
            "effects(fs), assert(idempotent)",
            " assert( idempotent , ) ,effects(fs),",
        ] {
            assert_eq!(marker(text), canonical, "{text:?}");
        }
        let claims = Claims::parse("assert(idempotent)").unwrap();
        assert!(claims.is_idempotent());
        assert!(claims.is_asserted(Property::Idempotent));
        assert!(
            !Claims::parse("idempotent")
                .unwrap()
                .is_asserted(Property::Idempotent)
        );
    }

    #[test]
    fn rejects_bad_assertions() {
        let not_assertable = |name: &str| SyntaxError::NotAssertable(name.into());
        assert_eq!(error("assert(pure)"), not_assertable("pure"));
        assert_eq!(error("assert(fast)"), not_assertable("fast"));
        assert_eq!(error("assert(fs)"), not_assertable("fs"));
        assert_eq!(error("assert(effects(fs))"), not_assertable("effects"));
        assert_eq!(error("assert()"), SyntaxError::EmptyAssert);
        assert_eq!(
            error("assert(idempotent), assert(idempotent)"),
            SyntaxError::AssertGivenTwice
        );
        assert_eq!(
            error("assert(idempotent, idempotent)"),
            SyntaxError::PropertyGivenTwice(Property::Idempotent)
        );
        for text in [
            "idempotent, assert(idempotent)",
            "assert(idempotent), idempotent",
        ] {
            assert_eq!(
                error(text),
                SyntaxError::DeclaredAndAsserted(Property::Idempotent),
                "{text}"
            );
        }
        for text in ["pure, assert(idempotent)", "assert(idempotent), pure"] {
            assert_eq!(
                error(text),
                SyntaxError::Contradiction(ClaimError::PureWithAssertion(Property::Idempotent)),
                "{text}"
            );
        }
        assert_eq!(error("assert").to_string(), "expected `(` after `assert`");
        assert_eq!(
            error("assert(idempotent").to_string(),
            "`assert(` is not closed"
        );
    }

    #[test]
    fn assertion_messages_say_what_can_be_asserted() {
        let cases = [
            (
                "assert(pure)",
                "`pure` cannot be asserted; only `deterministic` and `idempotent` can be \
                 asserted, as in `assert(idempotent)`",
            ),
            (
                "assert(effects(fs))",
                "`effects(...)` cannot be asserted; only `deterministic` and `idempotent` can be \
                 asserted, as in `assert(idempotent)`",
            ),
            (
                "assert()",
                "`assert()` is empty; only `deterministic` and `idempotent` can be asserted, as \
                 in `assert(idempotent)`",
            ),
            (
                "idempotent, assert(idempotent)",
                "`idempotent` is both declared and asserted; write only `assert(idempotent)`",
            ),
            (
                "pure, assert(idempotent)",
                "`pure` already implies `idempotent`, and is checked, so there is nothing to \
                 assert; drop `assert(idempotent)`",
            ),
            (
                "assert(idempotent pure)",
                "expected `,` or `)` after a property, found `pure`",
            ),
        ];
        for (text, message) in cases {
            assert_eq!(error(text).to_string(), message, "{text:?}");
        }
    }

    #[test]
    fn rejects_malformed_text() {
        let cases = [
            ("effects", "expected `(` after `effects`"),
            ("effects fs", "expected `(` after `effects`"),
            ("effects(fs", "`effects(` is not closed"),
            ("effects(fs,", "`effects(` is not closed"),
            (
                "effects(fs db_read)",
                "expected `,` or `)` after an effect, found `db_read`",
            ),
            (
                "effects(,)",
                "expected an effect inside `effects(...)`, found `,`",
            ),
            (
                "pure idempotent",
                "expected `,` between claims, found `idempotent`",
            ),
            ("pure; idempotent", "expected `,` between claims, found `;`"),
            (",pure", "expected a claim, found `,`"),
            ("pure,,", "expected a claim, found `,`"),
            ("\"pure\"", "expected a claim, found `\"`"),
            ("pure)", "expected `,` between claims, found `)`"),
        ];
        for (text, message) in cases {
            assert_eq!(error(text).to_string(), message, "{text:?}");
        }
    }

    #[test]
    fn messages_name_the_vocabulary() {
        assert_eq!(
            error("effects(teleport)").to_string(),
            "unknown effect `teleport`; expected one of: clock, console, db_read, db_write, env, fs, may_panic, network, process, random"
        );
        assert_eq!(
            error("fast").to_string(),
            "unknown claim `fast`; expected `effects(...)` or one of: deterministic, idempotent, \
             pure"
        );
    }

    #[test]
    fn parses_deterministic() {
        assert_eq!(
            marker("deterministic"),
            "**Warrant:** `deterministic` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("pure, deterministic"),
            "**Warrant:** `deterministic, pure` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("effects(may_panic), deterministic"),
            "**Warrant:** `deterministic, effects(may_panic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("deterministic, idempotent"),
            "**Warrant:** `deterministic, idempotent` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("pure, assert(deterministic)"),
            "**Warrant:** `pure, assert(deterministic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("assert(deterministic), effects(may_panic)"),
            "**Warrant:** `assert(deterministic), effects(may_panic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker("assert(deterministic), idempotent"),
            "**Warrant:** `idempotent, assert(deterministic)` <!-- warrant/2 -->"
        );
        // Printed back in the attribute's syntax, and read back the same.
        for (text, printed) in [
            ("pure, deterministic", "deterministic, pure"),
            (
                "effects(may_panic), deterministic",
                "deterministic, effects(may_panic)",
            ),
            ("assert(deterministic), pure", "pure, assert(deterministic)"),
            (
                "assert(deterministic), effects(may_panic)",
                "assert(deterministic), effects(may_panic)",
            ),
        ] {
            let claims = Claims::parse(text).unwrap();
            assert_eq!(claims.to_string(), printed, "{text}");
            assert_eq!(Claims::parse(printed), Ok(claims), "{text}");
        }
    }

    #[test]
    fn rejects_bad_deterministic_claims() {
        for text in [
            "deterministic, effects(fs)",
            "effects(may_panic, fs), deterministic",
            "assert(deterministic), effects(fs)",
        ] {
            assert_eq!(
                error(text),
                SyntaxError::Contradiction(ClaimError::DeterministicWithEffects(vec![Effect::Fs])),
                "{text}"
            );
        }
        assert_eq!(
            error("deterministic, effects(clock, random)").to_string(),
            "`deterministic` allows no effect except `may_panic`, so it contradicts the declared \
             effects: clock, random"
        );
        for text in [
            "deterministic, assert(idempotent)",
            "assert(idempotent, deterministic)",
            "assert(deterministic, idempotent), effects(may_panic)",
        ] {
            assert_eq!(
                error(text),
                SyntaxError::Contradiction(ClaimError::DeterministicWithAssertedIdempotent),
                "{text}"
            );
        }
        assert_eq!(
            error("deterministic, assert(idempotent)").to_string(),
            "`deterministic` already implies `idempotent`: it allows no effect except \
             `may_panic`, and effects are always checked, so there is nothing to assert; drop \
             `assert(idempotent)`"
        );
        for text in [
            "deterministic, assert(deterministic)",
            "assert(deterministic), deterministic",
        ] {
            assert_eq!(
                error(text),
                SyntaxError::DeclaredAndAsserted(Property::Deterministic),
                "{text}"
            );
        }
        assert_eq!(
            error("deterministic, deterministic"),
            SyntaxError::PropertyGivenTwice(Property::Deterministic)
        );
        assert_eq!(
            error("effects(deterministic)"),
            SyntaxError::PropertyInEffects(Property::Deterministic)
        );
        // `pure` with an effect is still reported as `pure`'s contradiction.
        assert!(matches!(
            error("pure, deterministic, effects(fs)"),
            SyntaxError::Contradiction(ClaimError::PureWithEffects(_))
        ));
    }
}
