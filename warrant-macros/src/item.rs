//! Checks the item `#[warrant(...)]` is attached to, without parsing it.
//!
//! The crate avoids `syn`'s `full` feature to keep build times down, so it
//! never parses the item. These checks look only at the item's top-level
//! tokens: its outer attributes, then the visibility and qualifiers in front
//! of the `fn` keyword.

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use warrant_core::Claims;

/// Checks that the item is a function or method and carries no other claim.
pub(crate) fn check(item: TokenStream) -> syn::Result<()> {
    let tokens = flatten(item);
    let (attrs, rest) = split_attrs(&tokens);
    let errors = [is_fn(rest).err(), not_claimed(&attrs).err()];
    match errors.into_iter().flatten().reduce(|mut all, next| {
        all.combine(next);
        all
    }) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Accepts the item if its first token after the visibility and function
/// qualifiers is `fn`.
///
/// This is stricter than looking for `fn` anywhere before the body. It
/// rejects `const F: fn() = ...`, `type F = fn();`, `struct S { f: fn() }`,
/// `impl` blocks, and `extern "C" { fn f(); }`, all of which contain `fn`.
///
/// The error points at the first token after the visibility, which starts
/// the item's kind (`struct`, `impl`, `const`, `unsafe extern`, ...).
fn is_fn(rest: &[TokenTree]) -> syn::Result<()> {
    let mut tokens = rest.iter().peekable();
    if is_ident(tokens.peek().copied(), "pub") {
        tokens.next();
        // `pub(crate)`, `pub(super)`, `pub(in path)`
        if matches!(tokens.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        {
            tokens.next();
        }
    }
    let start = tokens
        .peek()
        .map_or_else(Span::call_site, |token| token.span());
    loop {
        let token = tokens.next();
        match token {
            Some(TokenTree::Ident(ident)) if ident == "fn" => return Ok(()),
            Some(TokenTree::Ident(ident))
                if ["const", "async", "unsafe", "safe", "default"]
                    .iter()
                    .any(|q| ident == q) => {}
            Some(TokenTree::Ident(ident)) if ident == "extern" => {
                if let Some(TokenTree::Literal(_)) = tokens.peek() {
                    tokens.next();
                }
            }
            _ => {
                return Err(syn::Error::new(
                    start,
                    "`#[warrant]` claims go on functions and methods, and this is not one",
                ));
            }
        }
    }
}

/// Rejects a second `#[warrant]` on the same item.
///
/// When two `#[warrant]` attributes sit on one item, rustc expands the first,
/// whose output still carries the second, and then expands the second. So
/// the second always sees the marker the first appended. Looking for that
/// marker, rather than for an attribute spelled `warrant`, works whatever
/// path or `use ... as` name either attribute is written with, and it uses
/// exactly the test `warrant-lint` uses to find a claim, so it flags precisely
/// the items the lint would otherwise read only one claim from. The cost is
/// that the error lands on the second attribute, and that it is missed when
/// the first one failed (and so wrote no marker) until that is fixed.
fn not_claimed(attrs: &[TokenStream]) -> syn::Result<()> {
    if attrs.iter().any(|attr| is_marker(attr.clone())) {
        return Err(syn::Error::new(
            Span::call_site(),
            "this item already has a `#[warrant(...)]` claim; merge the two into one \
             attribute, e.g. `#[warrant(idempotent, effects(db_write))]`",
        ));
    }
    Ok(())
}

/// Whether an attribute's contents are `doc = "<a Warrant marker>"`.
fn is_marker(attr: TokenStream) -> bool {
    let tokens = flatten(attr);
    let [
        TokenTree::Ident(name),
        TokenTree::Punct(eq),
        TokenTree::Literal(lit),
    ] = &tokens[..]
    else {
        return false;
    };
    if name != "doc" || eq.as_char() != '=' {
        return false;
    }
    match syn::Lit::new(lit.clone()) {
        syn::Lit::Str(text) => Claims::from_marker(&text.value()).is_some(),
        _ => false,
    }
}

/// Splits flattened item tokens into the contents of its outer attributes
/// and everything after them.
fn split_attrs(tokens: &[TokenTree]) -> (Vec<TokenStream>, &[TokenTree]) {
    let mut attrs = Vec::new();
    let mut rest = tokens;
    while let [TokenTree::Punct(pound), TokenTree::Group(group), tail @ ..] = rest {
        if pound.as_char() != '#' || group.delimiter() != Delimiter::Bracket {
            break;
        }
        attrs.push(group.stream());
        rest = tail;
    }
    (attrs, rest)
}

/// Lists top-level tokens, opening the invisible groups `macro_rules!` wraps
/// around substituted fragments such as `$vis` or `$item`.
fn flatten(tokens: TokenStream) -> Vec<TokenTree> {
    let mut out = Vec::new();
    for token in tokens {
        match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::None => {
                out.extend(flatten(group.stream()));
            }
            token => out.push(token),
        }
    }
    out
}

fn is_ident(token: Option<&TokenTree>, name: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quote::quote;

    fn accepts(item: TokenStream) -> bool {
        check(item).is_ok()
    }

    #[test]
    fn accepts_functions() {
        assert!(accepts(quote!(
            fn f() {}
        )));
        assert!(accepts(quote!(
            fn f();
        )));
        assert!(accepts(quote!(
            #[inline]
            /// Doc.
            pub(crate) const unsafe fn f() {}
        )));
        assert!(accepts(quote!(
            pub async fn f() {}
        )));
        assert!(accepts(quote!(
            pub(in crate::a) unsafe extern "C" fn f() {}
        )));
        assert!(accepts(quote!(
            extern "C" fn f() {}
        )));
        assert!(accepts(quote!(default fn f() {})));
        assert!(accepts(quote!(
            fn f<T>(t: T)
            where
                T: Copy,
            {
            }
        )));
    }

    #[test]
    fn rejects_other_items() {
        for item in [
            quote!(
                struct S;
            ),
            quote!(
                struct S {
                    f: fn(),
                }
            ),
            quote!(
                pub enum E {
                    A,
                }
            ),
            quote!(
                mod m {
                    fn f() {}
                }
            ),
            quote!(impl S { fn f() {} }),
            quote!(
                unsafe impl Send for S {}
            ),
            quote!(
                trait T {
                    fn f();
                }
            ),
            quote!(
                const F: fn() = f;
            ),
            quote!(
                static F: fn() = f;
            ),
            quote!(
                type F = fn();
            ),
            quote!(
                extern "C" {
                    fn f();
                }
            ),
            quote!(
                unsafe extern "C" {
                    fn f();
                }
            ),
            quote!(
                extern crate core;
            ),
            quote!(
                use std::fmt;
            ),
            quote!(m! { fn f() {} }),
        ] {
            let text = item.to_string();
            assert!(!accepts(item), "{text}");
        }
    }

    #[test]
    fn rejects_a_second_claim() {
        assert!(!accepts(quote!(
            #[doc = ""]
            #[doc = "**Warrant:** `pure` <!-- warrant/2 -->"]
            fn f() {}
        )));
        // Wherever the first claim's marker ends up among the attributes.
        assert!(!accepts(quote!(
            /// Before.
            #[doc = ""]
            #[doc = "**Warrant:** `pure` <!-- warrant/2 -->"]
            /// After.
            fn f() {}
        )));
        // A look-alike is not read as claims, but it still blocks a second
        // claim, as the lint stops at it too.
        assert!(!accepts(quote!(
            #[doc = "**Warrant:** `pure,deterministic` <!-- warrant/2 -->"]
            fn f() {}
        )));
        assert!(accepts(quote!(
            #[doc = "Mentions **Warrant:** `pure` in passing."]
            fn f() {}
        )));
        // A version 1 marker is not a marker any more.
        assert!(accepts(quote!(
            #[doc = "@warrant/1 effects= properties=pure"]
            fn f() {}
        )));
    }
}
