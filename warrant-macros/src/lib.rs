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
//!
//! #[warrant(pure, deterministic)]
//! fn step(position: i64, velocity: i64) -> i64 {
//!     position.wrapping_add(velocity)
//! }
//! ```
//!
//! The macro only *declares*. It checks that the claim is well formed, then
//! leaves the item exactly as written and attaches a marker that `warrant-lint`
//! reads. A proc macro sees one item's tokens and nothing else, so checking a
//! claim against the code it describes is the lint's job.
//!
//! The marker is a `#[doc]` attribute placed after the item's own attributes,
//! so it shows up as the last paragraph of the item's documentation, written
//! the way the claim was:
//!
//! > **Warrant:** `assert(idempotent), effects(fs)`
//!
//! The line ends with an HTML comment, `<!-- warrant/2 -->`, which the page
//! does not show and which tells the lint which format it is reading. A doc
//! attribute is the one free-text attribute stable Rust keeps through
//! compilation and writes into crate metadata, which lets the lint read claims
//! on functions from other crates without any build flags. One consequence:
//! a function with no docs of its own counts as documented for `missing_docs`.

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
///   `pure` function may read a shared counter; that is what `deterministic`
///   (below) is for. This definition is provisional.
/// - `idempotent`: calling it again with the same arguments is safe. The
///   lint checks this: everything the function calls must be `pure`,
///   `idempotent`, or have only effects that are harmless to repeat.
/// - `assert(idempotent)`: the same claim, *asserted*: callers see the
///   function as `idempotent`, but its own body is not checked for it. Use it
///   on a leaf that nothing below can prove safe to retry, such as a function
///   that writes a whole file with `std::fs::write`. Its effects are still
///   checked. It cannot be combined with a plain `idempotent`, and a `pure`
///   or `deterministic` function needs no assertion. Provisional.
/// - `deterministic`: the same arguments give the same result on every run
///   and every machine. It allows no effect except `may_panic`, and the lint
///   checks that everything the function calls is `deterministic` too.
///   `pure` does not imply it (a `pure` function may read an atomic or
///   iterate a `HashMap`), and it does not imply `pure` (it may panic), so
///   `pure, deterministic` is the strongest claim. Not checked: built-in
///   arithmetic on floats, `usize`'s width on 32- and 64-bit targets,
///   `unsafe` code and `Drop` impls. It assumes the same build of the same
///   source with the same toolchain on 64-bit little-endian targets, and
///   the same build profile: with overflow checks on (debug builds) integer
///   `+` panics on overflow, with them off (release builds) it wraps, and
///   `debug_assert!` checks only in debug builds. For the same behaviour in
///   every profile, set `overflow-checks = true` in `[profile.release]` or
///   use `wrapping_*`, `checked_*` or `saturating_*`. Provisional (#14).
/// - `assert(deterministic)`: `deterministic`, asserted: callers see it as
///   `deterministic`, its body is not checked for it, and its effects still
///   are. Use it on a leaf whose result is deterministic although what it
///   calls is not, such as one that collects from a `HashMap` and then
///   sorts. `pure, assert(deterministic)` checks `pure` and asserts the
///   rest. Only `idempotent` and `deterministic` can be asserted.
/// - `effects(...)`: the effects it may have:
///   - `clock`: reads wall-clock or monotonic time, or sleeps;
///   - `console`: reads or writes stdin, stdout or stderr;
///   - `db_read`, `db_write`: reads from or writes to a database;
///   - `env`: reads or writes environment variables, program arguments or
///     the current directory;
///   - `fs`: touches the filesystem;
///   - `may_panic`: panics explicitly (`panic!`, `unwrap`, ...), or calls a
///     library function documented to panic on its arguments. Not the
///     implicit panics of built-in indexing and integer arithmetic (an
///     index out of range, an overflow, a division by zero): charging every
///     `+` and `v[i]` would make `pure` unusable. `clippy::indexing_slicing`
///     and `clippy::arithmetic_side_effects` check those;
///   - `network`: performs network I/O;
///   - `process`: spawns, signals or exits processes;
///   - `random`: draws from the OS's random source or a generator seeded
///     from it.
///
/// `pure` cannot be combined with a non-empty `effects(...)`, nor
/// `deterministic` with any effect but `may_panic`. The attribute goes on
/// functions and methods only, at most once per item.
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
