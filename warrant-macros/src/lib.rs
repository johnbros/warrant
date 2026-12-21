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
/// - `wire(version = PATH)` (M4a, provisional): the function writes or
///   reads an encoding whose bytes change only with the integer constant
///   `PATH` (`PROTOCOL_VERSION`). Every function naming one constant is a
///   root of its *wire group*; `cargo warrant wire` records the group's
///   fingerprint, the digest of the code its roots reach, in a `.wire`
///   file, and `cargo warrant check` fails when the fingerprint changes and
///   the version does not. It combines with the claims above
///   (`#[warrant(pure, wire(version = PROTOCOL_VERSION))]`); alone, it
///   writes no marker, and the function is unclaimed at the effects level.
///   The macro puts `const __WARRANT_WIRE: () = { let _ = PATH; };` first in
///   the body, so `rustc` resolves the path where the function is; the path
///   must name an item (not a generic parameter or `Self`), and the
///   function needs a body.
///   A format whose header carries further version numbers (a rules
///   version beside the layout's, or the version of a format whose bytes it
///   embeds) names each with `also`: `wire(version = FORMAT, also = RULES)`,
///   repeatable (#106). Each is an integer constant, as `version` is; the
///   wire file records its value beside the version, it is left out of
///   the fingerprint as the version is, and raising it counts as a bump.
///   Each gets its own item, `const __WARRANT_WIRE_ALSO: () = { let _ =
///   PATH; };`.
/// - `roundtrip(DECODER)` and `canonical(DECODER)` (M4b, provisional), on
///   an encoder: `DECODER` is the function that reads what this one
///   writes, and it promises `decode(encode(x)) == x` for every value
///   (round trip), or that it accepts no bytes the encoder never writes,
///   so each value has one encoding (canonical form). Neither can be
///   proven; a test backs one by running `warrant_testing::roundtrip` or
///   `warrant_testing::canonical` with closures that reach both functions,
///   which `cargo warrant wire` records in the encoder crate's wire file
///   as *tested* (or *not tested*). Like `wire(...)`, each puts an item
///   first in the body, `const __WARRANT_ROUNDTRIP: () = { let _ = DECODER;
///   };`, writes no marker on its own, and needs a body; `DECODER` must
///   name a function where the encoder is (`decode_frame`,
///   `Frame::decode`, `<Frame as Decode>::decode`, `decode_log::<Entry>`),
///   not through `Self` or a generic parameter. A plain path whose
///   segments all start with a lowercase letter or `_` (`decode_frame`,
///   `wire::read_frame`) names a function, and is named by a `use` item
///   instead, `#[allow(unused_imports)] use DECODER as _;`, which rustc
///   resolves by name without inferring the function's type arguments
///   (#107): a decoder generic over its input, `fn read_frame(r: &mut impl
///   Read)`, needs no turbofish and no change to its signature. A
///   qualified path, a path with generic arguments or one through a type
///   (`Frame::decode`) keeps the `let`.
///
/// `pure` cannot be combined with a non-empty `effects(...)`, nor
/// `deterministic` with any effect but `may_panic`. The attribute goes on
/// functions and methods only, at most once per item.
#[proc_macro_attribute]
pub fn warrant(args: TokenStream, item: TokenStream) -> TokenStream {
    let item = TokenStream2::from(item);

    // The checks are independent, so report every failure at once.
    let parsed = parse::claims(args.into());
    let inserts = matches!(&parsed, Ok(parsed) if parsed.inserts());
    let mut errors: Vec<syn::Error> = item::check(item.clone(), inserts)
        .err()
        .into_iter()
        .collect();

    match parsed {
        Ok(parsed) if errors.is_empty() => {
            let (attrs, rest) = split_attrs(item);
            // Wire and codec claims alone write no marker (M4a, M4b).
            let marker = parsed.claims.map(|claims| {
                let marker = claims.to_marker();
                quote! {
                    #[doc = ""]
                    #[doc = #marker]
                }
            });
            let mut items: Vec<(&str, TokenStream2)> = Vec::new();
            if let Some(path) = &parsed.wire {
                items.push((item::WIRE_ITEM, item::by_value(quote!(#path))));
            }
            for path in &parsed.also {
                items.push((item::ALSO_ITEM, item::by_value(quote!(#path))));
            }
            if let Some(path) = &parsed.roundtrip {
                items.push((item::ROUNDTRIP_ITEM, item::decoder(path)));
            }
            if let Some(path) = &parsed.canonical {
                items.push((item::CANONICAL_ITEM, item::decoder(path)));
            }
            let rest = if items.is_empty() {
                rest
            } else {
                item::insert(rest, &items)
            };
            quote! {
                #attrs
                #marker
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
