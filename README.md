# Warrant

Contracts for AI-written code.

When agents write most of the code, nobody reads the diffs. What a human can still review is the **contract**: what a function claims about itself, and who depends on that claim. Warrant is a deterministic tool for declaring those claims, checking them, and tracing which consumers break when one changes.

It is very early. The full design, and everything that is still undecided, is in [docs/DESIGN.md](docs/DESIGN.md).

## What works today

Milestone 1 is in progress: **effects within one crate**. You declare what a function does besides returning, and a lint that runs inside the compiler checks every call against it.

```rust
use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save_user(id: u32) { /* ... */ }

#[warrant(pure)]
fn display_name(id: u32) -> String {
    save_user(id);
    String::new()
}
```

```text
error: `display_name` is declared `pure` but calls `save_user`, which has effect `db_write`
  |
  |     save_user(id);
  |     ^^^^^^^^^^^^^
  |
note: `save_user` is declared here
```

Claims:

| Claim | Meaning |
|---|---|
| `pure` | no effects |
| `idempotent` | safe to call again with the same arguments |
| `effects(...)` | the effects the function may have: `db_read`, `db_write`, `fs`, `may_panic`, `network` |

A function may only call functions whose declared effects it also declares. An `idempotent` function may only call functions that are `pure`, `idempotent`, or whose effects are all safe to repeat (`db_read`, `may_panic`); a callee that writes, touches files or the network must say `idempotent` itself. So `idempotent` is asserted where it is first claimed, on something like an upsert, and checked on everything above it. `pure` and `effects(may_panic)` can't be combined: a function that can abort its caller isn't pure.

`may_panic` means an *explicit* panic: `panic!`, `assert!`, `assert_eq!`, `unreachable!`, `todo!`, `unimplemented!`, or `unwrap`/`expect`, in the function or anything it calls, including standard-library functions documented to panic on their arguments (`Vec::remove`, `slice::split_at`, …). Indexing, arithmetic overflow, division by zero and allocation failure are out of scope, so a function without `may_panic` can still panic that way.

The standard library comes with claims: a built-in table ([`warrant-lint/std.toml`](warrant-lint/std.toml)) says `std::fs` touches the filesystem, sockets touch the network, `unwrap` may panic, and collections, strings, iterators, `Option`/`Result` and formatting to a `String` are pure. Standard-library code whose effect the vocabulary can't name (stdout, environment variables, clocks, threads, processes, and `HashMap::new`'s random seed) is deliberately left out. A call to a function with no claim is reported as unknown (`warrant_unknown_callee`, a warning); Warrant never assumes undeclared code is pure.

```text
warning: `reads_the_environment` calls `std::env::var`, which has no `#[warrant]` claim or table entry
  |
  |     std::env::var("HOME").ok()
  |     ^^^^^^^^^^^^^^^^^^^^^
  |
  = note: its effects are unknown, so this call cannot be checked
  = help: declare its claims in `dylint.toml`, written as in `#[warrant(...)]`:
          [warrant_lint.claims]
          "std::env::var" = "..."
```

## Using it on your crate

The checker is a [Dylint](https://github.com/trailofbits/dylint) library, so you run it with `cargo dylint`. Install the runner once:

```sh
cargo install --locked cargo-dylint@6.4.0 dylint-link@6.4.0
```

Depend on the attribute macro, and tell Dylint where the lint lives, in your `Cargo.toml`:

```toml
[dependencies]
warrant-macros = { git = "https://github.com/johnbros/warrant" }

[workspace.metadata.dylint]
libraries = [{ git = "https://github.com/johnbros/warrant", pattern = "warrant-lint" }]
```

Then, from your workspace:

```sh
cargo dylint --all
```

Or skip the metadata and name the library on the command line, either from git or from a local checkout:

```sh
cargo dylint --git https://github.com/johnbros/warrant --pattern warrant-lint
cargo dylint --path path/to/warrant/warrant-lint
```

Your crate does not need a nightly toolchain or a `rust-toolchain.toml`. Dylint builds the lint, and checks your code, with the nightly pinned in `warrant-lint/rust-toolchain.toml`; that toolchain has to be available through `rustup`.

`warrant_effects` and `warrant_idempotent` are deny by default, so a violation in a library crate stops `cargo` before it checks the crates that depend on it. Fix the dependency first, as you would a type error.

To accept one call that breaks a claim, allow the lint on that statement. Plain `cargo check` doesn't know the lint and warns about `#[allow(warrant_effects)]`, so put the `allow` behind the `cfg` that Dylint sets, and declare that `cfg`:

```rust
#[warrant(effects(db_read))]
fn replay(id: u32) {
    #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
    save_user(id);
}
```

```toml
[lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(dylint_lib, values(any()))'] }
```

## Declaring effects for code you don't own

Functions in other crates can't carry your `#[warrant]` attributes. Declare their claims in a `dylint.toml` at your workspace root, in the same syntax as the attribute:

```toml
[warrant_lint.claims]
"store::legacy::*" = "effects(db_read)"
"std::collections::HashMap::new" = "pure"
"std::fs::read_to_string" = "idempotent, effects(fs)"
```

- A key is a path, or a path ending in `::*` for everything below it. The most specific key wins: an exact path beats a prefix, and a longer prefix beats a shorter one.
- Your entries are layered over the built-in table. An entry with the same key replaces the built-in one; above, `HashMap::new` fills a gap the built-in table leaves on purpose, and `std::fs::read_to_string` replaces the claim it would get from the built-in `"std::fs::*" = "effects(fs)"`.
- Write paths the way the unknown-callee warning prints them: public paths without generic arguments (`std::vec::Vec::new`, not `alloc::vec::Vec::<T>::new`), trait methods under the trait (`std::clone::Clone::clone`), methods on primitives under the primitive (`str::trim`).
- `#[warrant]` on the function itself always wins, and the table never applies to the crate being checked: annotate your own functions instead. Your other crates in the same workspace count as "other crates".
- A malformed entry is a compile error that names it.

`cargo dylint` picks up `dylint.toml` by itself; there is nothing to pass on the command line. When a claim from a table breaks a caller's claim, the error names the entry:

```text
error: `receipt::receipt_sku` is declared `pure` but calls `store::legacy::sku`, which has effect `db_read`
  |
  = note: the claims on `store::legacy::sku` come from `dylint.toml`: `"store::legacy::*" = "effects(db_read)"`
```

[`fixtures/shop/`](fixtures/shop/) is a small two-crate workspace wired up this way (with path dependencies instead of git), including a claim checked across the crate boundary, a `dylint.toml` entry, and an `allow` at one call site.

## Layout

| Crate | Purpose | Toolchain |
|---|---|---|
| `warrant-core` | claim vocabulary and grammar, the marker format, claims tables | stable |
| `warrant-macros` | the `#[warrant(...)]` attribute | stable |
| `warrant-lint` | the [Dylint](https://github.com/trailofbits/dylint) library that checks claims | pinned nightly |

## Development

```sh
# stable crates
cargo test

# the lint
cargo install --locked cargo-dylint@6.4.0 dylint-link@6.4.0
cd warrant-lint && cargo test
```

`warrant-lint` picks up its nightly from `warrant-lint/rust-toolchain.toml`. Fixtures are in `warrant-lint/ui/`: `pass.rs` and `std_pass.rs` must produce no diagnostics, and every other fixture must produce exactly its `.stderr`; `config.rs` and `bad_config.rs` run with the `*.dylint.toml` next to them. `warrant-lint/tests/shop.rs` runs `cargo dylint` on `fixtures/shop/` twice and checks that both runs report exactly the expected diagnostics.

## Roadmap

1. **Effects within one crate** (in progress)
2. Contract diff between two git revisions: which warrants are voided, which consumers are affected
3. Warrant metadata: proven / tested / monitored / asserted per claim, and the risk map of unwarranted claims
4. Claims that survive serialization, with runtime validators at trust boundaries
5. Agents open the follow-up PRs on affected consumers

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
