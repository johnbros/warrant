# Working on Warrant

Read `docs/DESIGN.md` first. It is the source of truth for what Warrant is and
which decisions are made. Everything in it is provisional this early; if a
decision gets in the way, raise it instead of working around it.

## Scope

Current scope is **Milestone 1 only**: effects declared with `#[warrant(...)]`,
checked by the Dylint lint, proven by fixtures. Don't start later milestones
without being asked.

## Layout

- `warrant-core/`: claim vocabulary and marker encoding. No dependencies. The
  only place the vocabulary is defined.
- `warrant-macros/`: the `#[warrant(...)]` attribute. Must build on stable.
- `warrant-lint/`: the Dylint library. Its own workspace, on the nightly pinned
  in `warrant-lint/rust-toolchain.toml`.
- `warrant-lint/ui/`: fixtures. `pass.rs` must produce no diagnostics;
  `fail.rs` must produce exactly `fail.stderr`.

## Commands

```sh
# stable crates, from the repo root
cargo fmt --all --check && cargo clippy --all-targets -- -D warnings && cargo test

# the lint, from warrant-lint/ (needs `cargo install cargo-dylint dylint-link`)
cargo test
cargo +stable fmt   # the pinned nightly has no rustfmt component
```

The macro's error messages are checked by `trybuild` against
`warrant-macros/tests/ui/*.stderr`. CI uses the latest stable, so a Rust
release can change how rustc renders them. If that is all that changed,
re-bless with `TRYBUILD=overwrite cargo test -p warrant-macros --test trybuild`
and check the diff still points at the same tokens.

When lint output changes on purpose, rerun the UI test, read the new stderr it
saves under `/tmp`, and copy it over `ui/<name>.stderr` only once it says what
you meant.

## Rules

- **Determinism.** Same code in, same diagnostics out. No LLM calls, network
  access, clocks, or hash-map iteration order in anything the tool outputs.
- **Unknown is not pure.** An undeclared callee is reported, never assumed safe.
- **Every lint behavior change comes with a fixture change.**
- **Run tests locally first.** CI only confirms. Don't push to debug.
- **CI stays small**, runs on `main` and pull requests only, and only on
  GitHub-hosted runners. This is a public repo: never attach a self-hosted
  runner.
- **Keep `README.md` in sync** with `docs/DESIGN.md` when decisions change.
- Work is tracked in GitHub issues. Design questions carry the `question`
  label; settle them in the issue, then record the outcome in
  `docs/DESIGN.md`.
