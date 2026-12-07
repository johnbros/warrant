//! Attribute macros for declaring Warrant claims.
//!
//! ```
//! use warrant_macros::warrant;
//!
//! #[warrant(pure)]
//! fn add(a: u32, b: u32) -> u32 {
//!     a + b
//! }
//!
//! #[warrant(idempotent, effects(db_write))]
//! fn upsert_user(id: u64) {
//!     let _ = id;
//! }
//!
//! #[warrant(assert(idempotent), effects(fs))]
//! fn save_snapshot(text: &str) {
//!     let _ = std::fs::write("snapshot.txt", text);
//! }
//! ```
//!
//! The macro only *declares*. It checks that the claim is well formed, then
//! leaves the item exactly as written and attaches a marker that `warrant-lint`
//! reads. A proc macro sees one item's tokens and nothing else, so checking a
//! claim against the code it describes is the lint's job.
//!
//! The marker is a `#[doc]` attribute placed after the item's own attributes,
//! so it shows up as the last paragraph of the item's documentation. A doc
//! attribute is the one free-text attribute stable Rust keeps through
//! compilation and writes into crate metadata, which lets the lint read claims
//! on functions from other crates without any build flags.

mod item;
mod parse;

use proc_macro::TokenStream;
use proc_macro2::{TokenStream as TokenStream2, TokenTree};
use quote::quote;

/// Declares claims about a function or method.
///
/// Accepted arguments:
///
/// - `pure`: the function has none of the effects below. In-process memory
///   is not an effect: allocation, atomics, locks, channels, threads and
///   interior mutability (`Cell`, `RefCell`) are allowed. So `pure` does not
///   mean "a deterministic function of its arguments" in the strict sense; a
///   `pure` function may read a shared counter. This definition is
///   provisional.
/// - `idempotent`: calling it again with the same arguments is safe. The
///   lint checks this: everything the function calls must be `pure`,
///   `idempotent`, or have only effects that are harmless to repeat.
/// - `assert(idempotent)`: the same claim, *asserted*: callers see the
///   function as `idempotent`, but its own body is not checked for it. Use it
///   on a leaf that nothing below can prove safe to retry, such as a function
///   that writes a whole file with `std::fs::write`. Its effects are still
///   checked. Only `idempotent` can be asserted, it cannot be combined with
///   a plain `idempotent`, and a `pure` function needs no assertion.
///   Provisional.
/// - `effects(...)`: the effects it may have:
///   - `clock`: reads wall-clock or monotonic time, or sleeps;
///   - `console`: reads or writes stdin, stdout or stderr;
///   - `db_read`, `db_write`: reads from or writes to a database;
///   - `env`: reads or writes environment variables, program arguments or
///     the current directory;
///   - `fs`: touches the filesystem;
///   - `may_panic`: panics explicitly (`panic!`, `unwrap`, ...);
///   - `network`: performs network I/O;
///   - `process`: spawns, signals or exits processes;
///   - `random`: draws from the OS's random source or a generator seeded
///     from it.
///
/// `pure` cannot be combined with a non-empty `effects(...)`. The attribute
/// goes on functions and methods only, at most once per item.
#[proc_macro_attribute]
pub fn warrant(args: TokenStream, item: TokenStream) -> TokenStream {
    let item = TokenStream2::from(item);

    // The three checks are independent, so report every failure at once.
    let mut errors: Vec<syn::Error> = item::check(item.clone()).err().into_iter().collect();
    let claims = parse::claims(args.into());

    match claims {
        Ok(claims) if errors.is_empty() => {
            let marker = claims.to_marker();
            let (attrs, rest) = split_attrs(item);
            quote! {
                #attrs
                #[doc = ""]
                #[doc = #marker]
                #rest
            }
        }
        result => {
            errors.extend(result.err());
            let error = errors
                .into_iter()
                .reduce(|mut all, next| {
                    all.combine(next);
                    all
                })
                .map(|error| error.to_compile_error());
            // Keep the item so one bad claim doesn't cascade into
            // "cannot find function" errors everywhere it is used.
            quote! {
                #error
                #item
            }
        }
    }
    .into()
}

/// Splits an item's tokens into its leading outer attributes and everything
/// after them, so the marker can go last and not displace the item's own
/// first doc line as the rustdoc summary.
fn split_attrs(item: TokenStream2) -> (TokenStream2, TokenStream2) {
    let mut attrs = Vec::new();
    let mut tokens = item.into_iter().peekable();
    while let Some(TokenTree::Punct(punct)) = tokens.peek() {
        if punct.as_char() != '#' {
            break;
        }
        attrs.extend(tokens.next());
        attrs.extend(tokens.next());
    }
    (attrs.into_iter().collect(), tokens.collect())
}
