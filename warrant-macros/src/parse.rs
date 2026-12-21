//! Parses the arguments of `#[warrant(...)]` into [`Claims`].

use proc_macro2::TokenStream;
use syn::meta::ParseNestedMeta;
use syn::parse::Parser;
use warrant_core::{ClaimError, Claims, ClaimsBuilder, Property};

/// What the attribute's arguments say: the effects-level claims, if any
/// are given, the version constants of a `wire(version = PATH, also =
/// PATH, ...)` claim (M4a, #106), if one is, and the decoders of
/// `roundtrip(PATH)` and `canonical(PATH)` claims (M4b).
pub(crate) struct Parsed {
    /// The claims the marker records; `None` when the attribute has only
    /// wire or codec claims, which write no marker.
    pub(crate) claims: Option<Claims>,
    /// The path `wire(version = ...)` names.
    pub(crate) wire: Option<syn::Path>,
    /// The paths each `also = ...` of the `wire(...)` claim names, in
    /// order (#106): further version constants of the group.
    pub(crate) also: Vec<syn::Path>,
    /// The decoder `roundtrip(...)` names: a path, which may be qualified
    /// (`<Frame as Decode>::decode`).
    pub(crate) roundtrip: Option<syn::TypePath>,
    /// The decoder `canonical(...)` names.
    pub(crate) canonical: Option<syn::TypePath>,
}

impl Parsed {
    /// Whether the attribute has a claim that puts an item into the body:
    /// `wire(...)`, `roundtrip(...)` or `canonical(...)`.
    pub(crate) fn inserts(&self) -> bool {
        self.wire.is_some() || self.roundtrip.is_some() || self.canonical.is_some()
    }
}

/// Reads the attribute's arguments. The grammar's rules live in
/// `warrant_core::ClaimsBuilder`, shared with the plain-text parser that reads
/// claims tables; this function only walks the tokens and attaches each
/// error to the token it is about. A `wire(version = PATH)` claim (M4a)
/// and the `roundtrip(PATH)` and `canonical(PATH)` claims (M4b) are read
/// here and not by the grammar, since their paths are Rust tokens rather
/// than claim text.
pub(crate) fn claims(args: TokenStream) -> syn::Result<Parsed> {
    if args.is_empty() {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "`#[warrant]` needs at least one claim, e.g. `#[warrant(pure)]`",
        ));
    }

    let mut builder = ClaimsBuilder::new();
    let mut pure = None;
    let mut deterministic = None;
    let mut wire: Option<syn::Path> = None;
    let mut also: Vec<syn::Path> = Vec::new();
    let mut roundtrip: Option<syn::TypePath> = None;
    let mut canonical: Option<syn::TypePath> = None;
    let mut effects_level = false;

    let parser = syn::meta::parser(|meta| {
        let ident = ident_of(&meta)?;
        let name = ident.to_string();

        if name == "wire" {
            if wire.is_some() {
                return Err(meta.error(
                    "`wire(...)` is given more than once: a root names one version constant",
                ));
            }
            if meta.input.is_empty() || meta.input.peek(syn::Token![,]) {
                return Err(meta.error(
                    "write the version constant as `wire(version = PATH)`, e.g. \
                     `wire(version = PROTOCOL_VERSION)`",
                ));
            }
            let fork = meta.input.fork();
            let content;
            syn::parenthesized!(content in fork);
            if content.is_empty() {
                return Err(
                    meta.error("`wire(...)` needs the version constant: `wire(version = PATH)`")
                );
            }
            let mut version: Option<syn::Path> = None;
            meta.parse_nested_meta(|inner| {
                if inner.path.is_ident("also") {
                    let path: syn::Path = inner.value()?.parse()?;
                    let written = quote::quote!(#path).to_string();
                    if also
                        .iter()
                        .any(|known| quote::quote!(#known).to_string() == written)
                    {
                        return Err(inner.error(format!(
                            "`also = {}` is given more than once",
                            written.replace(" :: ", "::")
                        )));
                    }
                    also.push(path);
                    return Ok(());
                }
                if !inner.path.is_ident("version") {
                    return Err(inner.error(
                        "`wire(...)` takes the keys `version` and `also`: `wire(version = PATH)`, \
                         or `wire(version = PATH, also = PATH)` for a further version constant",
                    ));
                }
                if version.is_some() {
                    return Err(inner.error("`version` is given more than once"));
                }
                version = Some(inner.value()?.parse()?);
                Ok(())
            })?;
            let version = version.ok_or_else(|| {
                meta.error("`wire(...)` needs the version constant: `wire(version = PATH)`")
            })?;
            let written = quote::quote!(#version).to_string();
            if also
                .iter()
                .any(|known| quote::quote!(#known).to_string() == written)
            {
                return Err(meta.error(format!(
                    "`also = {}` names the version constant itself, which versions the group \
                     already",
                    written.replace(" :: ", "::")
                )));
            }
            wire = Some(version);
            return Ok(());
        }
        if name == "roundtrip" || name == "canonical" {
            let slot = if name == "roundtrip" {
                &mut roundtrip
            } else {
                &mut canonical
            };
            if slot.is_some() {
                return Err(meta.error(format!(
                    "`{name}(...)` is given more than once: the claim names one decoder"
                )));
            }
            if meta.input.is_empty() || meta.input.peek(syn::Token![,]) {
                return Err(meta.error(format!(
                    "write the decoder as `{name}(PATH)`, e.g. `{name}(decode_frame)`"
                )));
            }
            let content;
            syn::parenthesized!(content in meta.input);
            if content.is_empty() {
                return Err(meta.error(format!(
                    "`{name}(...)` needs the decoder: `{name}(PATH)`, e.g. `{name}(decode_frame)`"
                )));
            }
            // A type path's grammar is an expression path's: a qualified
            // path (`<Frame as Decode>::decode`) and generic arguments with
            // `::<...>` read, and rustc checks the rest where it is
            // inserted.
            let path: syn::TypePath = content.parse()?;
            let _: Option<syn::Token![,]> = content.parse()?;
            if !content.is_empty() {
                return Err(content.error(format!(
                    "`{name}(...)` names one decoder, the function that reads what this one \
                     writes: `{name}(PATH)`"
                )));
            }
            *slot = Some(path);
            return Ok(());
        }
        effects_level = true;

        if name == "effects" || name == "assert" {
            let fork = meta.input.fork();
            let content;
            syn::parenthesized!(content in fork);
            let is_empty = content.is_empty();
            let opened = if name == "effects" {
                builder.effects(is_empty)
            } else {
                builder.assert(is_empty)
            };
            opened.map_err(|error| meta.error(error))?;
            return meta.parse_nested_meta(|inner| {
                let inner_name = ident_of(&inner)?.to_string();
                if name == "effects" {
                    builder
                        .effect(&inner_name)
                        .map_err(|error| inner.error(error))?;
                } else {
                    let property = builder
                        .asserted(&inner_name)
                        .map_err(|error| inner.error(error))?;
                    if property == Property::Deterministic {
                        deterministic = Some(ident_of(&inner)?.span());
                    }
                }
                Ok(())
            });
        }

        match builder.property(&name).map_err(|error| meta.error(error))? {
            Property::Pure => pure = Some(ident.span()),
            Property::Deterministic => deterministic = Some(ident.span()),
            Property::Idempotent => {}
        }
        Ok(())
    });
    parser.parse2(args)?;

    if !effects_level {
        return Ok(Parsed {
            claims: None,
            wire,
            also,
            roundtrip,
            canonical,
        });
    }
    // Every contradiction is about `pure` or `deterministic` (with effects,
    // or with an assertion either already implies); point at that word.
    let claims = builder.finish().map_err(|error| {
        let span = match error {
            ClaimError::PureWithEffects(_) | ClaimError::PureWithAssertion(_) => pure,
            ClaimError::DeterministicWithEffects(_)
            | ClaimError::DeterministicWithAssertedIdempotent => deterministic,
        };
        syn::Error::new(span.unwrap_or_else(proc_macro2::Span::call_site), error)
    })?;
    Ok(Parsed {
        claims: Some(claims),
        wire,
        also,
        roundtrip,
        canonical,
    })
}

fn ident_of(meta: &ParseNestedMeta<'_>) -> syn::Result<syn::Ident> {
    meta.path
        .get_ident()
        .cloned()
        .ok_or_else(|| meta.error("expected a single identifier"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    fn marker(args: TokenStream) -> String {
        claims(args)
            .expect("claims should parse")
            .claims
            .expect("effects-level claims")
            .to_marker()
    }

    fn error(args: TokenStream) -> String {
        match claims(args) {
            Ok(_) => panic!("claims should not parse"),
            Err(error) => error.to_string(),
        }
    }

    fn wire(args: TokenStream) -> (Option<String>, String) {
        let parsed = claims(args).expect("claims should parse");
        let path = parsed.wire.expect("a wire claim");
        (
            parsed.claims.map(|claims| claims.to_marker()),
            quote!(#path).to_string(),
        )
    }

    #[test]
    fn parses_wire_claims() {
        // Alone: no marker.
        assert_eq!(
            wire(quote!(wire(version = PROTOCOL_VERSION))),
            (None, "PROTOCOL_VERSION".to_owned())
        );
        assert_eq!(
            wire(quote!(wire(version = crate::wire::PROTOCOL_VERSION,))),
            (None, "crate :: wire :: PROTOCOL_VERSION".to_owned())
        );
        // With effects claims, in any order: their marker, unchanged.
        assert_eq!(
            wire(quote!(pure, deterministic, wire(version = V))),
            (
                Some("**Warrant:** `deterministic, pure` <!-- warrant/2 -->".to_owned()),
                "V".to_owned()
            )
        );
        // `also`, in any order, repeated.
        let parsed = claims(quote!(wire(also = R, version = V, also = m::S))).expect("parses");
        let also: Vec<String> = parsed
            .also
            .iter()
            .map(|path| quote!(#path).to_string())
            .collect();
        assert_eq!(also, ["R", "m :: S"]);
        assert!(parsed.inserts());
        assert_eq!(
            wire(quote!(wire(version = V), effects(fs))),
            (
                Some("**Warrant:** `effects(fs)` <!-- warrant/2 -->".to_owned()),
                "V".to_owned()
            )
        );
    }

    fn codec(args: TokenStream) -> (Option<String>, Option<String>, Option<String>) {
        let parsed = claims(args).expect("claims should parse");
        let text = |path: Option<syn::TypePath>| path.map(|path| quote!(#path).to_string());
        (
            parsed.claims.map(|claims| claims.to_marker()),
            text(parsed.roundtrip),
            text(parsed.canonical),
        )
    }

    #[test]
    fn parses_codec_claims() {
        // Alone: no marker.
        assert_eq!(
            codec(quote!(roundtrip(decode_frame))),
            (None, Some("decode_frame".to_owned()), None)
        );
        assert_eq!(
            codec(quote!(
                canonical(crate::wire::decode,),
                roundtrip(Frame::decode)
            )),
            (
                None,
                Some("Frame :: decode".to_owned()),
                Some("crate :: wire :: decode".to_owned())
            )
        );
        assert_eq!(
            codec(quote!(roundtrip(decode_log::<Entry>))),
            (None, Some("decode_log :: < Entry >".to_owned()), None)
        );
        assert_eq!(
            codec(quote!(canonical(<Frame as Decode>::decode))),
            (None, None, Some("< Frame as Decode > :: decode".to_owned()))
        );
        // With effects and wire claims, in any order.
        let parsed = claims(quote!(pure, roundtrip(d), wire(version = V), canonical(d)))
            .expect("claims should parse");
        assert!(parsed.inserts() && parsed.wire.is_some());
        assert_eq!(
            parsed.claims.map(|claims| claims.to_marker()),
            Some("**Warrant:** `pure` <!-- warrant/2 -->".to_owned())
        );
        assert!(!claims(quote!(pure)).expect("parses").inserts());
    }

    #[test]
    fn rejects_bad_codec_claims() {
        assert!(error(quote!(roundtrip(a), roundtrip(b))).contains("more than once"));
        assert!(error(quote!(canonical)).contains("`canonical(PATH)`"));
        assert!(error(quote!(roundtrip, pure)).contains("`roundtrip(PATH)`"));
        assert!(error(quote!(roundtrip())).contains("needs the decoder"));
        assert!(error(quote!(roundtrip(a, b))).contains("names one decoder"));
        assert!(error(quote!(roundtrip(decoder = a))).contains("names one decoder"));
        assert!(error(quote!(canonical(7))).contains("expected identifier"));
    }

    #[test]
    fn rejects_bad_wire_claims() {
        assert!(error(quote!(wire(version = A), wire(version = B))).contains("more than once"));
        assert!(error(quote!(wire)).contains("`wire(version = PATH)`"));
        assert!(error(quote!(wire, pure)).contains("`wire(version = PATH)`"));
        let message = error(quote!(wire()));
        assert!(message.contains("needs the version constant"), "{message}");
        assert!(error(quote!(wire(versoin = A))).contains("takes the keys `version` and `also`"));
        let message = error(quote!(wire(also = B)));
        assert!(message.contains("needs the version constant"), "{message}");
        let message = error(quote!(wire(version = A, also = B, also = B)));
        assert!(
            message.contains("`also = B` is given more than once"),
            "{message}"
        );
        let message = error(quote!(wire(version = m::A, also = m::A)));
        assert!(
            message.contains("names the version constant itself"),
            "{message}"
        );
        assert!(error(quote!(wire(version = A, also))).contains("expected `=`"));
        assert!(error(quote!(wire(version = A, also = 7))).contains("expected identifier"));
        assert!(error(quote!(wire(version = A, version = B))).contains("more than once"));
        assert!(error(quote!(wire(version = 7))).contains("expected identifier"));
        // The effects-level rules still apply beside it.
        assert!(error(quote!(pure, effects(fs), wire(version = A))).contains("`pure` contradicts"));
    }

    #[test]
    fn parses_properties_and_effects() {
        assert_eq!(
            marker(quote!(pure)),
            "**Warrant:** `pure` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(idempotent, effects(network, db_write))),
            "**Warrant:** `idempotent, effects(db_write, network)` <!-- warrant/2 -->"
        );
    }

    #[test]
    fn accepts_pure_with_idempotent() {
        // `pure` implies `idempotent`; saying both is redundant, not wrong.
        assert_eq!(
            marker(quote!(pure, idempotent)),
            "**Warrant:** `idempotent, pure` <!-- warrant/2 -->"
        );
    }

    #[test]
    fn order_does_not_matter() {
        assert_eq!(
            marker(quote!(effects(fs, db_read), idempotent)),
            marker(quote!(idempotent, effects(db_read, fs)))
        );
    }

    #[test]
    fn rejects_empty() {
        assert!(error(quote!()).contains("needs at least one claim"));
    }

    #[test]
    fn rejects_empty_effects() {
        assert!(error(quote!(effects())).contains("write `pure`"));
        assert!(error(quote!(effects)).contains("expected parentheses"));
    }

    #[test]
    fn rejects_unknown_names() {
        assert!(error(quote!(fast)).contains("unknown claim `fast`"));
        assert!(error(quote!(effects(teleport))).contains("unknown effect `teleport`"));
    }

    #[test]
    fn points_misplaced_names_at_the_right_spot() {
        assert!(error(quote!(db_write)).contains("write it as `effects(db_write)`"));
        assert!(error(quote!(effects(pure))).contains("outside `effects(...)`"));
    }

    #[test]
    fn rejects_duplicates() {
        assert!(error(quote!(pure, pure)).contains("more than once"));
        assert!(error(quote!(effects(fs, fs))).contains("listed twice"));
        assert!(error(quote!(effects(fs), effects(network))).contains("more than once"));
    }

    #[test]
    fn parses_assertions() {
        assert_eq!(
            marker(quote!(assert(idempotent), effects(fs))),
            "**Warrant:** `assert(idempotent), effects(fs)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(effects(fs), assert(idempotent,))),
            marker(quote!(assert(idempotent), effects(fs)))
        );
    }

    #[test]
    fn only_idempotent_and_deterministic_can_be_asserted() {
        for args in [
            quote!(assert(pure)),
            quote!(assert(effects(fs))),
            quote!(assert(fs)),
            quote!(assert(fast)),
            quote!(assert()),
        ] {
            let message = error(args.clone());
            assert!(
                message.contains("only `deterministic` and `idempotent` can be asserted"),
                "{args}: {message}"
            );
        }
        assert!(error(quote!(assert)).contains("expected parentheses"));
    }

    #[test]
    fn rejects_asserting_twice_or_also_declaring() {
        assert!(error(quote!(assert(idempotent), assert(idempotent))).contains("more than once"));
        assert!(error(quote!(assert(idempotent, idempotent))).contains("more than once"));
        for args in [
            quote!(idempotent, assert(idempotent)),
            quote!(assert(idempotent), idempotent),
        ] {
            assert!(
                error(args.clone()).contains("both declared and asserted"),
                "{args}"
            );
        }
    }

    #[test]
    fn rejects_pure_with_an_assertion() {
        assert!(error(quote!(pure, assert(idempotent))).contains("nothing to assert"));
    }

    #[test]
    fn parses_deterministic() {
        assert_eq!(
            marker(quote!(deterministic)),
            "**Warrant:** `deterministic` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(pure, deterministic)),
            "**Warrant:** `deterministic, pure` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(deterministic, effects(may_panic))),
            "**Warrant:** `deterministic, effects(may_panic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(pure, assert(deterministic))),
            "**Warrant:** `pure, assert(deterministic)` <!-- warrant/2 -->"
        );
        assert_eq!(
            marker(quote!(assert(deterministic), effects(may_panic))),
            "**Warrant:** `assert(deterministic), effects(may_panic)` <!-- warrant/2 -->"
        );
    }

    #[test]
    fn rejects_bad_deterministic_claims() {
        assert!(
            error(quote!(deterministic, effects(fs)))
                .contains("`deterministic` allows no effect except `may_panic`")
        );
        assert!(
            error(quote!(assert(deterministic), effects(network)))
                .contains("`deterministic` allows no effect except `may_panic`")
        );
        assert!(
            error(quote!(deterministic, assert(idempotent)))
                .contains("`deterministic` already implies `idempotent`")
        );
        assert!(
            error(quote!(assert(idempotent, deterministic)))
                .contains("`deterministic` already implies `idempotent`")
        );
        assert!(
            error(quote!(deterministic, assert(deterministic)))
                .contains("both declared and asserted")
        );
    }

    #[test]
    fn rejects_pure_with_effects() {
        assert!(error(quote!(pure, effects(db_write))).contains("`pure` contradicts"));
    }
}
