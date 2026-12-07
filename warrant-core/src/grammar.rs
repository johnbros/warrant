//! The claim grammar: what may appear inside `#[warrant(...)]`, and the same
//! text written as a string in a claims table.
//!
//! ```text
//! claims := claim ("," claim)* ","?
//! claim  := property | "effects" "(" effect ("," effect)* ","? ")"
//! ```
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
/// [`effect`](Self::effect) for each name inside, and finally
/// [`finish`](Self::finish).
#[derive(Clone, Debug, Default)]
pub struct ClaimsBuilder {
    claims: Claims,
    seen_effects: bool,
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
            if name == "effects" {
                self.effects()?;
            } else {
                self.builder.property(name)?;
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

    /// Reads `(a, b, ...)` after `effects`.
    fn effects(&mut self) -> Result<(), SyntaxError> {
        if self.next() != Some(Token::Open) {
            return Err(malformed("expected `(` after `effects`".into()));
        }
        let mut token = self.next();
        self.builder.effects(token == Some(Token::Close))?;
        loop {
            match token {
                Some(Token::Name(name)) => {
                    self.builder.effect(name)?;
                }
                Some(other) => {
                    return Err(malformed(format!(
                        "expected an effect inside `effects(...)`, found {other}"
                    )));
                }
                None => return Err(malformed("`effects(` is not closed".into())),
            }
            match self.next() {
                Some(Token::Close) => return Ok(()),
                Some(Token::Comma) => {}
                Some(other) => {
                    return Err(malformed(format!(
                        "expected `,` or `)` after an effect, found {other}"
                    )));
                }
                None => return Err(malformed("`effects(` is not closed".into())),
            }
            token = self.next();
            if token == Some(Token::Close) {
                return Ok(()); // trailing comma
            }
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
        assert_eq!(marker("pure"), "@warrant/1 effects= properties=pure");
        assert_eq!(
            marker("idempotent, effects(network, db_write)"),
            "@warrant/1 effects=db_write,network properties=idempotent"
        );
        assert_eq!(
            marker("effects(may_panic)"),
            "@warrant/1 effects=may_panic properties="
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
            "@warrant/1 effects= properties=idempotent,pure"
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
            "unknown claim `fast`; expected `effects(...)` or one of: idempotent, pure"
        );
    }
}
