//! Parses the arguments of `#[warrant(...)]` into [`Claims`].

use proc_macro2::TokenStream;
use syn::meta::ParseNestedMeta;
use syn::parse::Parser;
use warrant_core::{ClaimError, Claims, ClaimsBuilder, Property};

/// Reads the attribute's arguments. The grammar's rules live in
/// `warrant_core::ClaimsBuilder`, shared with the plain-text parser that reads
/// claims tables; this function only walks the tokens and attaches each
/// error to the token it is about.
pub(crate) fn claims(args: TokenStream) -> syn::Result<Claims> {
    if args.is_empty() {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "`#[warrant]` needs at least one claim, e.g. `#[warrant(pure)]`",
        ));
    }

    let mut builder = ClaimsBuilder::new();
    let mut pure = None;
    let mut deterministic = None;

    let parser = syn::meta::parser(|meta| {
        let ident = ident_of(&meta)?;
        let name = ident.to_string();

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

    // Every contradiction is about `pure` or `deterministic` (with effects,
    // or with an assertion either already implies); point at that word.
    builder.finish().map_err(|error| {
        let span = match error {
            ClaimError::PureWithEffects(_) | ClaimError::PureWithAssertion(_) => pure,
            ClaimError::DeterministicWithEffects(_)
            | ClaimError::DeterministicWithAssertedIdempotent => deterministic,
        };
        syn::Error::new(span.unwrap_or_else(proc_macro2::Span::call_site), error)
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
        claims(args).expect("claims should parse").to_marker()
    }

    fn error(args: TokenStream) -> String {
        claims(args)
            .expect_err("claims should not parse")
            .to_string()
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
