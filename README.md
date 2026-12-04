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
| `idempotent` | safe to call again with the same arguments (declared, not yet checked) |
| `effects(...)` | the effects the function may have: `db_read`, `db_write`, `fs`, `may_panic`, `network` |

A function may only call functions whose declared effects it also declares. A call to a function with no claim is reported as unknown; Warrant never assumes undeclared code is pure. That currently includes the standard library, which makes the unknown-callee warning noisy on real code. See the open issues.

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
cargo install dylint-link
cd warrant-lint && cargo test
```

`warrant-lint` picks up its nightly from `warrant-lint/rust-toolchain.toml`. Fixtures are in `warrant-lint/ui/`: `pass.rs` must produce no diagnostics and `fail.rs` must produce exactly `fail.stderr`.

## Roadmap

1. **Effects within one crate** (in progress)
2. Contract diff between two git revisions: which warrants are voided, which consumers are affected
3. Warrant metadata: proven / tested / monitored / asserted per claim, and the risk map of unwarranted claims
4. Claims that survive serialization, with runtime validators at trust boundaries
5. Agents open the follow-up PRs on affected consumers

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
