//! Parses the arguments of `#[warrant(...)]` into [`Claims`].

use proc_macro2::TokenStream;
use syn::meta::ParseNestedMeta;
use syn::parse::Parser;
use warrant_core::{Claims, Effect, Property};

pub(crate) fn claims(args: TokenStream) -> syn::Result<Claims> {
    if args.is_empty() {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "`#[warrant]` needs at least one claim, e.g. `#[warrant(pure)]`",
        ));
    }

    let mut claims = Claims::default();
    let mut seen_effects = false;
    let mut pure = None;

    let parser = syn::meta::parser(|meta| {
        let ident = ident_of(&meta)?;
        let name = ident.to_string();

        if name == "effects" {
            if seen_effects {
                return Err(meta.error("`effects(...)` is given more than once"));
            }
            seen_effects = true;
            let fork = meta.input.fork();
            let content;
            syn::parenthesized!(content in fork);
            if content.is_empty() {
                return Err(meta.error("`effects()` is empty; write `pure` to declare no effects"));
            }
            return meta.parse_nested_meta(|inner| {
                let name = ident_of(&inner)?.to_string();
                match Effect::from_name(&name) {
                    Some(effect) => {
                        if !claims.effects.insert(effect) {
                            return Err(inner.error(format!("effect `{name}` is listed twice")));
                        }
                        Ok(())
                    }
                    None if Property::from_name(&name).is_some() => Err(inner.error(format!(
                        "`{name}` is a property, not an effect; write it outside `effects(...)`"
                    ))),
                    None => Err(inner.error(format!(
                        "unknown effect `{name}`; expected one of: {}",
                        names(Effect::ALL.map(Effect::name))
                    ))),
                }
            });
        }

        match Property::from_name(&name) {
            Some(property) => {
                if !claims.properties.insert(property) {
                    return Err(meta.error(format!("`{name}` is given more than once")));
                }
                if property == Property::Pure {
                    pure = Some(ident.span());
                }
                Ok(())
            }
            None if Effect::from_name(&name).is_some() => Err(meta.error(format!(
                "`{name}` is an effect; write it as `effects({name})`"
            ))),
            None => Err(meta.error(format!(
                "unknown claim `{name}`; expected `effects(...)` or one of: {}",
                names(Property::ALL.map(Property::name))
            ))),
        }
    });
    parser.parse2(args)?;

    // The only contradiction is `pure` with effects; point at `pure`.
    claims.validate().map_err(|error| {
        syn::Error::new(pure.unwrap_or_else(proc_macro2::Span::call_site), error)
    })?;
    Ok(claims)
}

fn ident_of(meta: &ParseNestedMeta<'_>) -> syn::Result<syn::Ident> {
    meta.path
        .get_ident()
        .cloned()
        .ok_or_else(|| meta.error("expected a single identifier"))
}

fn names<const N: usize>(names: [&str; N]) -> String {
    names.join(", ")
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
        assert_eq!(marker(quote!(pure)), "@warrant/1 effects= properties=pure");
        assert_eq!(
            marker(quote!(idempotent, effects(network, db_write))),
            "@warrant/1 effects=db_write,network properties=idempotent"
        );
    }

    #[test]
    fn accepts_pure_with_idempotent() {
        // `pure` implies `idempotent`; saying both is redundant, not wrong.
        assert_eq!(
            marker(quote!(pure, idempotent)),
            "@warrant/1 effects= properties=idempotent,pure"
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
    fn rejects_pure_with_effects() {
        assert!(error(quote!(pure, effects(db_write))).contains("`pure` contradicts"));
    }
}
