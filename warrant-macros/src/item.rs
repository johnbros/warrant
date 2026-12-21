//! Checks the item `#[warrant(...)]` is attached to, without parsing it.
//!
//! The crate avoids `syn`'s `full` feature to keep build times down, so it
//! never parses the item. These checks look only at the item's top-level
//! tokens: its outer attributes, then the visibility and qualifiers in front
//! of the `fn` keyword.

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};
use warrant_core::Claims;

/// The name of the item a `wire(version = PATH)` claim puts into the
/// function's body (M4a): `const __WARRANT_WIRE: () = { let _ = PATH; };`,
/// inside an anonymous constant ([`insert_wire`]).
/// `warrant-lint` finds the root and its version constant through it, and
/// leaves it out of fingerprints, as it is not in the source.
pub(crate) const WIRE_ITEM: &str = "__WARRANT_WIRE";

/// The names of the items `roundtrip(PATH)` and `canonical(PATH)` claims
/// (M4b) put into the encoder's body, as [`WIRE_ITEM`] is put: `const
/// __WARRANT_ROUNDTRIP: () = { let _ = PATH; };`, naming the decoder.
pub(crate) const ROUNDTRIP_ITEM: &str = "__WARRANT_ROUNDTRIP";
pub(crate) const CANONICAL_ITEM: &str = "__WARRANT_CANONICAL";

/// The name of the item each `also = PATH` of a `wire(...)` claim puts
/// into the body (#106), as [`WIRE_ITEM`] is put, naming a further version
/// constant of the group.
pub(crate) const ALSO_ITEM: &str = "__WARRANT_WIRE_ALSO";

/// Every name of an item an attribute inserts.
const INSERTED: [&str; 4] = [WIRE_ITEM, ALSO_ITEM, ROUNDTRIP_ITEM, CANONICAL_ITEM];

/// The body of an inserted item that names `path` as a value, `let _ =
/// PATH;`: rustc resolves and type-checks it.
pub(crate) fn by_value(path: TokenStream) -> TokenStream {
    quote::quote!(let _ = #path;)
}

/// The body of an inserted item that names a codec claim's decoder
/// (M4b). A plain path through modules to a function (no qualified `Self`,
/// no generic arguments, every segment starting with a lowercase letter or
/// `_`, none a primitive type's name) is named by a `use` item, which
/// rustc resolves by name before types are checked (#107), so a decoder
/// whose type arguments can't be inferred from the path alone (an
/// argument-position `impl Trait`, `fn read_frame(r: &mut impl Read)`)
/// works with no turbofish: `#[allow(unused_imports)] use PATH as _;`.
/// Any other path (`Frame::decode`, `<Frame as Decode>::decode`,
/// `decode_log::<Entry>`) can't be imported, and is named as a value
/// ([`by_value`]). The segments' case is the naming convention rustc's own
/// lints hold modules and functions to, and types (`Frame`) to the other.
pub(crate) fn decoder(path: &syn::TypePath) -> TokenStream {
    const PRIMITIVES: [&str; 17] = [
        "bool", "char", "str", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32",
        "i64", "i128", "isize", "f32", "f64",
    ];
    let plain = path.qself.is_none()
        && path.path.segments.iter().all(|segment| {
            let name = segment.ident.to_string();
            let name = name.strip_prefix("r#").unwrap_or(&name);
            segment.arguments.is_none()
                && name.starts_with(|c: char| c.is_lowercase() || c == '_')
                && !PRIMITIVES.contains(&name)
        });
    if plain {
        // Spanned at the path, so an unresolved import points at it.
        let span = quote::quote!(#path)
            .into_iter()
            .next()
            .map_or_else(Span::call_site, |token| token.span());
        quote::quote_spanned! {span=>
            #[allow(unused_imports)]
            use #path as _;
        }
    } else {
        by_value(quote::quote!(#path))
    }
}

/// Checks that the item is a function or method and carries no other claim,
/// and, for a claim that inserts an item (`inserts`: `wire`, `roundtrip`,
/// `canonical`), that it has a body to put it into.
pub(crate) fn check(item: TokenStream, inserts: bool) -> syn::Result<()> {
    let tokens = flatten(item);
    let (attrs, rest) = split_attrs(&tokens);
    let fn_error = is_fn(rest).err();
    let body_error = (inserts && fn_error.is_none())
        .then(|| has_body(rest).err())
        .flatten();
    let errors = [
        fn_error,
        body_error,
        not_claimed(&attrs).err(),
        no_wire_item(rest).err(),
    ];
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

/// Rejects a function whose body already holds an inserted item
/// ([`WIRE_ITEM`], [`ROUNDTRIP_ITEM`], [`CANONICAL_ITEM`]): an earlier
/// `#[warrant]` on it had a wire or codec claim. Such an attribute writes
/// no marker when it has nothing else, so [`not_claimed`] can't see it.
fn no_wire_item(rest: &[TokenTree]) -> syn::Result<()> {
    let Some(TokenTree::Group(body)) = rest.last() else {
        return Ok(());
    };
    if body.delimiter() != Delimiter::Brace {
        return Ok(());
    }
    // In the body, or in a block at its top level (the anonymous
    // constant [`insert_wire`] wraps it in).
    let holds = |tokens: &[TokenTree]| {
        tokens.windows(2).any(|pair| {
            matches!(pair, [TokenTree::Ident(kw), TokenTree::Ident(name)]
                if kw == "const" && INSERTED.iter().any(|item| name == item))
        })
    };
    let tokens = flatten(body.stream());
    let found = holds(&tokens)
        || tokens.iter().any(|token| {
            matches!(token, TokenTree::Group(group)
                if group.delimiter() == Delimiter::Brace && holds(&flatten(group.stream())))
        });
    if found {
        return Err(syn::Error::new(
            Span::call_site(),
            "this item already has a `#[warrant(...)]` claim; merge the two into one \
             attribute, e.g. `#[warrant(pure, wire(version = PROTOCOL_VERSION))]`",
        ));
    }
    Ok(())
}

/// Accepts a function with a body, the brace group its tokens end with. A
/// function with none (a trait method's declaration, `fn f();`) has
/// nowhere to put an inserted item, so it can't be a root or an encoder.
fn has_body(rest: &[TokenTree]) -> syn::Result<()> {
    match rest.last() {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace => Ok(()),
        last => Err(syn::Error::new(
            last.map_or_else(Span::call_site, TokenTree::span),
            "a `wire(...)`, `roundtrip(...)` or `canonical(...)` claim goes on a function with \
             a body, which writes or reads the encoding; this one has none",
        )),
    }
}

/// The function's tokens, `rest` (after its outer attributes), with, for
/// each `(name, BODY)` of `items`, `const _: () = { const <name>: () = {
/// BODY }; <name> };` put first in its body, after the body's inner
/// attributes (M4a, M4b). `BODY` names a path, `let _ = PATH;`
/// ([`by_value`]) or a `use` item ([`decoder`]): `rustc` then resolves
/// each path, so a typo is a compile error, and `warrant-lint` reads the
/// path's resolution from the item. The caller has checked that the
/// tokens end with a body ([`has_body`]).
pub(crate) fn insert(rest: TokenStream, items: &[(&str, TokenStream)]) -> TokenStream {
    let mut tokens = flatten(rest);
    let Some(TokenTree::Group(body)) = tokens.pop() else {
        unreachable!("checked: the function has a body");
    };
    let inner = flatten(body.stream());
    let mut split = 0;
    while let [
        TokenTree::Punct(pound),
        TokenTree::Punct(bang),
        TokenTree::Group(group),
        ..,
    ] = &inner[split..]
    {
        if pound.as_char() != '#' || bang.as_char() != '!' {
            break;
        }
        if group.delimiter() != Delimiter::Bracket {
            break;
        }
        split += 3;
    }
    // Each wrapped in an anonymous constant, which rustc counts as used, so
    // what it names is used too: a version constant used only by claims
    // would be `dead_code` otherwise.
    let inserted: TokenStream = items
        .iter()
        .map(|(name, body)| {
            let name = proc_macro2::Ident::new(name, Span::call_site());
            quote::quote! {
                const _: () = {
                    const #name: () = {
                        #body
                    };
                    #name
                };
            }
        })
        .collect();
    let stream: TokenStream = inner[..split]
        .iter()
        .cloned()
        .chain(inserted)
        .chain(inner[split..].iter().cloned())
        .collect();
    let mut new_body = proc_macro2::Group::new(Delimiter::Brace, stream);
    new_body.set_span(body.span());
    tokens.push(TokenTree::Group(new_body));
    tokens.into_iter().collect()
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
        check(item, false).is_ok()
    }

    #[test]
    fn wire_claims_need_a_body() {
        assert!(
            check(
                quote!(
                    fn f() {}
                ),
                true
            )
            .is_ok()
        );
        assert!(
            check(
                quote!(
                    fn f<const N: usize>() -> A<{ N }> {}
                ),
                true
            )
            .is_ok()
        );
        assert!(
            check(
                quote!(
                    fn f();
                ),
                true
            )
            .is_err()
        );
        assert!(
            check(
                quote!(
                    fn f<const N: usize>() -> A<{ N }>;
                ),
                true
            )
            .is_err()
        );
        // Only for a wire claim.
        assert!(
            check(
                quote!(
                    fn f();
                ),
                false
            )
            .is_ok()
        );
    }

    #[test]
    fn the_wire_item_goes_first_in_the_body() {
        let path: syn::Path = syn::parse_quote!(crate::V);
        let out = insert(
            quote!(
                fn f() {
                    #![allow(x)]
                    1
                }
            ),
            &[(WIRE_ITEM, by_value(quote!(#path)))],
        )
        .to_string();
        assert_eq!(
            out,
            quote!(
                fn f() {
                    #![allow(x)]
                    const _: () = {
                        const __WARRANT_WIRE: () = {
                            let _ = crate::V;
                        };
                        __WARRANT_WIRE
                    };
                    1
                }
            )
            .to_string()
        );
        // A second attribute sees it, whatever else it claims.
        let claimed = insert(
            quote!(
                fn f() {}
            ),
            &[(WIRE_ITEM, by_value(quote!(#path)))],
        );
        assert!(check(claimed.clone(), false).is_err());
        assert!(check(claimed, true).is_err());
    }

    #[test]
    fn codec_items_go_first_in_the_body_in_order() {
        let decoder: syn::Path = syn::parse_quote!(decode);
        let out = insert(
            quote!(
                fn f() {}
            ),
            &[
                (ROUNDTRIP_ITEM, by_value(quote!(#decoder))),
                (CANONICAL_ITEM, by_value(quote!(#decoder))),
            ],
        );
        assert_eq!(
            out.to_string(),
            quote!(
                fn f() {
                    const _: () = {
                        const __WARRANT_ROUNDTRIP: () = {
                            let _ = decode;
                        };
                        __WARRANT_ROUNDTRIP
                    };
                    const _: () = {
                        const __WARRANT_CANONICAL: () = {
                            let _ = decode;
                        };
                        __WARRANT_CANONICAL
                    };
                }
            )
            .to_string()
        );
        // A second attribute sees each.
        for name in [ROUNDTRIP_ITEM, CANONICAL_ITEM] {
            let claimed = insert(
                quote!(
                    fn f() {}
                ),
                &[(name, by_value(quote!(#decoder)))],
            );
            assert!(check(claimed, false).is_err(), "{name}");
        }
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
    fn decoders_by_name_or_by_value() {
        let body = |path: syn::TypePath| decoder(&path).to_string();
        let by_name = |path: &str| {
            format!(
                "# [allow (unused_imports)] use {path} as _ ;",
                path = path.replace("::", " :: ")
            )
        };
        // Plain paths to functions: imported, so no type is inferred
        // (#107).
        for path in [
            "read_frame",
            "crate::wire::read_frame",
            "self::decode",
            "super::_decode",
            "::codec::decode",
        ] {
            let parsed: syn::TypePath = syn::parse_str(path).unwrap();
            assert_eq!(
                body(parsed).replace("  ", " "),
                by_name(path).replace(":: ::", "::").replace("  ", " "),
                "{path}"
            );
        }
        // Through a type, qualified, or with generic arguments: a value.
        for path in [
            "Frame::decode",
            "wire::Frame::decode",
            "<Frame as Decode>::decode",
            "decode_log::<Entry>",
            "u32::from_le_bytes",
            "Self::decode",
        ] {
            let parsed: syn::TypePath = syn::parse_str(path).unwrap();
            assert!(body(parsed).starts_with("let _ ="), "{path}");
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
