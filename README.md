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

A function may only call functions whose declared effects it also declares. An `idempotent` function may only call functions that are `pure`, `idempotent`, or whose effects are all safe to repeat (`db_read`, `may_panic`); a callee that writes, touches files or the network must say `idempotent` itself. So `idempotent` is asserted where it is first claimed, on something like an upsert, and checked on everything above it. A call to a function with no claim is reported as unknown; Warrant never assumes undeclared code is pure. That currently includes the standard library, which makes the unknown-callee warning noisy on real code. See the open issues.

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

[`fixtures/shop/`](fixtures/shop/) is a small two-crate workspace wired up this way (with path dependencies instead of git), including a claim checked across the crate boundary and an `allow` at one call site.

## Layout

| Crate | Purpose | Toolchain |
|---|---|---|
| `warrant-core` | claim vocabulary and the marker format | stable |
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

`warrant-lint` picks up its nightly from `warrant-lint/rust-toolchain.toml`. Fixtures are in `warrant-lint/ui/`: `pass.rs` must produce no diagnostics and `fail.rs` must produce exactly `fail.stderr`. `warrant-lint/tests/shop.rs` runs `cargo dylint` on `fixtures/shop/` twice and checks that both runs report exactly the expected diagnostics.

## Roadmap

1. **Effects within one crate** (in progress)
2. Contract diff between two git revisions: which warrants are voided, which consumers are affected
3. Warrant metadata: proven / tested / monitored / asserted per claim, and the risk map of unwarranted claims
4. Claims that survive serialization, with runtime validators at trust boundaries
5. Agents open the follow-up PRs on affected consumers

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
