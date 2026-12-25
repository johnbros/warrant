# Working on Warrant

Read `docs/DESIGN.md` first. It is the source of truth for what Warrant is and
which decisions are made. Everything in it is provisional this early; if a
decision gets in the way, raise it instead of working around it.

## Scope

Current scope is **Milestone 4**, as designed in `docs/DESIGN.md`'s
"Milestone 4: edges (design)": a version-bump check for any codec
(`#[warrant(wire(version = CONST))]`, a fingerprint per version group,
`cargo warrant wire`), then round-trip and canonical-form claims backed by
tests, built in the slices M4a, M4b and M4c listed there. M4a, the
version-bump check, M4b, round trip and canonical form, and M4c, golden
bytes for kept fingerprints, are built.
Milestone 1
(effects declared with `#[warrant(...)]`, checked by the Dylint lint, proven
by fixtures), Milestone 2 (`cargo warrant diff`, `--consumers` and `check`)
and Milestone 3 (warrant levels, `cargo warrant risk`, and proofs from Flux
with `cargo warrant prove`) are closed.
Don't start later milestones without being asked.

## Layout

- `warrant-core/`: claim vocabulary and marker encoding. No dependencies. The
  only place the vocabulary is defined. `warrant-core/src/fingerprint.rs` is
  the fingerprint (M3c-1): SHA-256, the lexer, the item digest and the
  closure over the facts' `item`, `uses` and `end` records, which
  `warrant-lint/src/fingerprint.rs` writes. `warrant-core/src/golden.rs`
  reads golden files (M4c), the format `warrant-testing` writes.
- `warrant-macros/`: the `#[warrant(...)]` attribute. Must build on stable.
  A `wire(version = PATH)` claim (M4a) writes no marker; it inserts a
  `__WARRANT_WIRE` constant naming `PATH` at the top of the body, which the
  lint reads (`warrant-lint/src/wire.rs`). `roundtrip(PATH)` and
  `canonical(PATH)` (M4b) insert `__WARRANT_ROUNDTRIP` and
  `__WARRANT_CANONICAL` the same way (`warrant-lint/src/codec.rs`), with
  a plain path as a `use PATH as _;` item inside (#107). Each `also = PATH`
  of a `wire(...)` claim (#106) inserts `__WARRANT_WIRE_ALSO`.
- `warrant-testing/`: the round-trip and canonical-form checks
  (`roundtrip`, `canonical`, `mutations`, M4b) whose calls in tests the
  lint links to codec claims, and `golden` (M4c), which compares encodings
  with a committed hex file and rewrites it on a difference, linked to wire
  groups. Stable, no dependencies, a member of the root workspace;
  `tests/faults.rs` runs the checks on codecs with known faults,
  `tests/golden.rs` runs `golden`.
- `cargo-warrant/`: the CLI. `cargo warrant diff` (M2a) compares committed
  snapshots between two revisions; `--consumers` (M2b) runs `cargo dylint`
  and joins the facts files the lint writes beside each unit's output in
  `target/` (`warrant-core/src/facts.rs` is the format, `consumers.rs` the
  join); `check` (M2c) runs `cargo dylint` the same way and reports the
  lint's errors, the cross-crate join of the facts' `exceeds` and `vouched`
  records (`warrant-core/src/check.rs`) and stale snapshot files; with
  `--since <base>` (#59) it checks only the members that changed or may
  hold claims, and what they depend on (`warrant-core/src/since.rs` is the
  selection, `cargo-warrant/src/since.rs` reads its inputs); `risk` (M3a,
  #61) reads one revision's snapshots and `dylint.toml` as `diff` reads a
  side and prints the risk map, each claim item's warrant
  (`warrant-core/src/risk.rs`; `cargo-warrant/tests/risk.rs` checks the
  shop's map against `cargo-warrant/tests/shop_risk.txt`, which it rewrites
  in place on a difference, to review and commit); every subcommand's text
  goes to stdout through `main.rs`'s `finish`, never `print!`, which panics
  on a closed stdout (#121), and to stderr through `say!`
  (`cargo-warrant/src/say.rs`), never `eprintln!` (#127; clippy denies
  both); `--version` (#84)
  prints the commit `cargo-warrant/build.rs` asks `git` for
  (`cargo-warrant/src/version.rs`, with the note that the workspace pins
  the lint at another rev). Proofs files from Flux (M3c-2) are read:
  `warrant-core/src/proofs.rs` is the format, `check` reports stale ones
  (`check::stale_proofs`, from the lint's `fp` facts records), and `diff`
  and `risk` read their headers and the snapshots' `by(flux[..])` marks,
  which list the kinds of panic discharged (#120,
  `warrant_core::implicit::Panics`). `prove` (M3c-3) writes
  them: it runs `cargo dylint` for the `fp`, `site` and `flux` records
  (Flux's attributes, read from the source, `warrant-core/src/flux.rs`),
  then Flux, at the commit `[warrant_lint] verifier = { name = "flux",
  commit = ... }` pins, once per width `pointer_widths` lists, with
  `cargo-warrant` as rustc wrapper (`cargo-warrant/src/prove.rs`; Flux's
  output read in `prove/flux.rs`, judged in `warrant-core/src/prove.rs`);
  `--check` compares instead. `wire` (M4a) runs `cargo dylint` as `check`
  does, groups the roots of `wire(...)` claims by constant across the
  workspace and writes each group's fingerprint to
  `<snapshot>/<crate>.<lib|bin>.wire`, against the files there or, with
  `--base <rev>` (#123), those committed at a revision
  (`warrant-core/src/wire.rs` is the format, the groups, `write`,
  `write_against` and `check`; `fingerprint.rs`'s `Joined` the
  workspace closure); `check` compares the wire files, and `diff` and
  `risk` read them. When a unit makes a `roundtrip(...)` or `canonical(...)`
  claim or a wire file has evidence lines (M4b), `check` and `wire` run
  `cargo dylint` a second time with `-- --tests`, after a first run that
  passed and checked every target (`collect::collect_tests`,
  `main.rs`'s `evidence_pass`), and join the test units' `tested` records
  with the `codec` records into the wire files' evidence lines
  (`warrant_core::wire::evidence`). Golden lines (M4c) join the test
  units' `golden` records with the groups' roots
  (`warrant_core::wire::golden`), counting each golden file's values, with
  outside lines for what of a group no covered root reaches (each root's
  own reach is `Group::reach`); the
  test pass also runs for them, and when a unit has a wire root and a
  member depends on `warrant-testing`. `diff` reads both revisions' golden
  files from git (`warrant_core::diff::GoldenBytes`), and a kept group
  whose golden files did not change and whose changed members are all
  inside is coverage; `risk` lists a kept group with golden bytes and no
  outside lines as tested. The lint and `check` honour a proofs file
  only if its header matches the pin, `prove`'s settings and the widths
  (#102); raise `warrant_core::prove::RULES`, one of the settings, when
  `prove` comes to record less (#118).
  `WARRANT_PROVE_REPLAY=<dir>` reads a recording of Flux's output instead of
  running it, and `WARRANT_PROVE_RECORD=<dir>` writes one after a real run;
  `cargo-warrant/tests/flux/` is Flux's output on `fixtures/fx`. Stable, no rustc
  dependency, a member of the root workspace; the parsing, diff, risk and
  join logic it calls live in `warrant-core`.
- `warrant-lint/`: the Dylint library. Its own workspace, on the nightly pinned
  in `warrant-lint/rust-toolchain.toml`. With `[warrant_lint] verifier`, it
  reads the crate's proofs file (`src/proofs.rs`) and computes each
  function's fingerprint before checking bodies (`src/fingerprint.rs`), and
  writes the Flux attributes on each function and around it
  (`src/flux_attrs.rs`), and what Flux passes without checking in it and
  the workspace functions it may run, which its proof rests on
  (`src/gaps.rs`, `gap` and `rests` records, #118). It writes the roots of `wire(...)` claims, their
  constants and values to the facts (`src/wire.rs`, M4a) and reports
  `warrant_wire`. It writes codec claims as `codec` records
  (`src/codec.rs`, M4b, with the bad ones under `warrant_wire`), and in a
  test unit (a `--test` build) only `tested` records: the
  `warrant_testing` checks whose arguments reach an encoder and its
  decoder (`src/tested.rs`), reported under `warrant_tested`, allowed by
  default, and `golden` records: the `warrant_testing::golden` calls whose
  encode argument reaches a wire root, with the file's path from the
  workspace root (M4c).
- `warrant-lint/ui/`: UI fixtures, each an example target in
  `warrant-lint/Cargo.toml` and listed in the tests at the bottom of
  `warrant-lint/src/lib.rs`. `pass.rs` and the `*_pass.rs` files must produce
  no diagnostics (their `.stderr` is empty); every other fixture must produce
  exactly its `.stderr`. `config.rs`, `bad_config.rs`, `default_*.rs`,
  `implicit_*.rs`, `det_width_*.rs`, `proofs_*.rs`, `consts_pass.rs` and
  `capped_fail.rs` (no snapshot is written under a lint cap, #110) run
  with the `*.dylint.toml` next to
  them, through `ui_with_config`. Grouped by topic: plain calls (`pass`/`fail`), the
  standard library's claims table (`std_*`; calls whose only panic an
  index of `0` or a range with one bound rules out in `std_shape_*`, #83), traits and impl conformance
  (`traits_*`; traits whose claims come from the table in
  `traits_table_*`), indirect calls, closures, macros, FFI and `async`
  (`calls_*`), callbacks: functions passed to and called by functions with
  claims (`callbacks_*`), local functions with no claims followed from
  functions with claims (`helpers_*`, #66), lazy statics forced where the
  lint sees their initialiser, and elsewhere (`lazy_*`, #85), the
  `deterministic` claim
  (`det_*`; `as` casts whose result depends on the pointer width, under
  `pointer_widths = [32, 64]`, in `det_width_*`, #72; with
  `implicit_panics = "charge"` too, in `det_width_panics_*`, #79), I/O streams (`io_*`), formatting (`fmt_*`), destructors run
  where values are dropped (`drop_*`), a `Stdio` made from a handle, charged at
  the conversion (`stdio_*`, #78), default claims for a crate or module from
  `[warrant_lint.default]` (`default_*`; the fixture's crate is named after
  the file, e.g. `default_fail`), std's implicit panics charged under
  `implicit_panics = "charge"` (`implicit_*`, #57; operators whose operands'
  ranges rule the panic out in `implicit_range_*`, #82; per module, from
  `[warrant_lint.implicit_panics]`, in `implicit_modules_fail`,
  `implicit_requires_fail`, with a proofs file and its snapshot in
  `ui/proofs/`, and `implicit_both_config`, both forms at once, #113), anonymous constants
  (array lengths, repeat counts, const generic arguments, discriminants) and inline
  `const { }` blocks in bodies and derived impls (`consts_pass`, #24), and
  proofs by Flux read from hand-written proofs files in `ui/proofs/`, whose
  fingerprints are the ones the lint computes (`proofs_*`, M3c-2; the
  claims snapshots they write there, with the `by(..)` marks, must stay as
  committed), `wire(version = PATH)` claims and `warrant_wire`
  (`wire_*`, M4a), codec claims (`codec_*`, M4b), and the evidence for
  them in test harnesses (`tested_*`, built with `--test`, listed in
  `ui_tests` at the bottom of `src/lib.rs`; golden bytes in
  `tested_golden`, M4c).
- `fixtures/shop/`: a two-crate workspace (plus `labels`, a proc-macro crate
  `app` uses, and `sim`, a crate covered by a default claim and called from
  `app`) that `warrant-lint/tests/shop.rs`
  runs `cargo dylint` on, asserting the exact diagnostics. A denied lint in
  `store` or `sim` stops `cargo` before it checks `app`, so violations go in
  `app`.
  Its `dylint.toml` turns on the claims snapshot, and the test requires the
  lint to reproduce `fixtures/shop/warrant/*.claims` byte for byte. When a
  fixture's claims change on purpose, the failing test leaves the new files
  in place: read the `git diff` and commit them. The root workspace's
  `cargo test` then rewrites `cargo-warrant/tests/shop_risk.txt`, the
  shop's risk map, the same way.
  `warrant-lint/tests/consumers.rs` builds `cargo-warrant` and runs it with
  the lint: `cargo warrant facts` on the shop must print
  `warrant-lint/tests/shop_facts.txt` (on a difference it writes the new dump
  in place, to review and commit the same way), `diff --consumers` runs on
  a voiding change to a temporary copy of the shop, `check` runs on the
  shop and on a temporary copy with impls in `store` that do more than their
  table entries and stale snapshot files, and `check --since` on a copy in a
  git repository with an unclaimed `viewer` crate added, never changing the
  fixture itself; `facts` and `check` also run on a temporary workspace of
  its own that decodes through a facade crate re-exporting another's traits,
  the shape of serde and `serde_core` (#87, #88); and `check` runs on a
  copy with a proofs file for `store`, fresh then stale.
  `keys_whatever_is_cached` there runs `check` on a temporary workspace
  whose keys in `dylint.toml` name nothing, as a binary comes and goes
  (#126; `warrant-core/src/unmatched.rs` decides, not the lint).
  `warrant-lint/tests/fingerprint.rs` runs `cargo warrant facts` on a
  temporary one-crate codec and its edits, and checks which move a
  function's fingerprint (the design's F1).
- `fixtures/wire/`: a two-crate workspace with a hand-written codec (`types`
  and `codec`, with `adler2` from the registry and `vendor/le`, a path
  dependency outside the workspace) for the version-bump check (M4a),
  with codec claims on `encode_frame` and `encode_log` and their tests
  (a unit test over a list, `codec/tests/frames.rs` with proptest, M4b),
  golden tests for the protocol's, the index's and the action log's
  groups, whose files are committed in `codec/golden/` (M4c),
  a document format under two constants (`wire(version = DOC_FORMAT, also
  = DOC_RULES)`, its decoder generic through `impl Read`) and `relay`'s
  bundle, an envelope naming `codec::DOC_FORMAT` with `also`, whose group
  is in `warrant/relay.lib.wire` (#106, #107).
  `warrant-lint/tests/wire.rs` runs `cargo warrant wire` on a copy of it,
  which must write the fixture's `warrant/` files byte for byte (on a
  difference the new files are copied into the fixture: read the `git
  diff` and commit them), then `check`, `wire`, `wire --keep`, `diff` and
  `risk` on a temporary copy in a git repository; in `evidence_on_a_copy`,
  the evidence lines as tests stop covering a claim, a test target breaks
  and the claims are removed; in `golden_on_a_copy`, kept fingerprints
  with and without golden bytes (it runs the fixture's golden tests with
  `cargo test`); in `also_on_a_copy`, the `also` constants raised,
  lowered and removed, and an inner bump; and in `base_on_a_copy`,
  `wire --base` after a bump not yet merged, and with a revision too old.
  `golden_on_rules` writes a crate of its own whose wire roots encode
  nothing, and backs a keep of them with golden bytes.
  `wire_files` also runs the fixture's tests, which must leave
  `codec/golden/` as committed (on a difference the new files are copied
  into the fixture, to review and commit).
- `fixtures/fx/`: a one-package workspace of fixed-point kernels that Flux
  checks (`[package.metadata.flux] enabled = true`, `flux::` attributes
  behind `cfg(flux)`), with a runtime shift, a call by pointer and a
  destructor, which Flux passes unchecked, and their callers (#118), a lib
  and a bin (`src/main.rs`) calling verified, failed and unrecorded lib
  functions (#110), with their claims snapshots
  and the proofs files `cargo warrant prove` wrote for them. `warrant-lint/tests/prove.rs` runs
  `check`, `prove` and `prove --check` on a temporary copy with the
  recording in `cargo-warrant/tests/flux/` (no Flux needed): `prove` must
  write the committed proofs file byte for byte, and a change to `mul24`
  must make it stale; `what_flux_does_not_check` reads the lint's `gap`
  and `rests` records for a temporary workspace (#118);
  `a_unit_not_checked` replays the recording without the bin's further run
  (exit 2, and 1 with `--lib`); `a_package_not_enabled_any_more` takes
  Flux's metadata away, and `prove` must remove the proofs files of the
  units it is asked for alone (#125); `a_crate_that_does_not_compile`
  checks that `prove` prints rustc's errors, though not the lint's (#127).
  Its `prove_with_flux` is `#[ignore]`d and
  runs the real Flux. When the fixture or the Flux pin changes, rerun `cargo warrant
  prove` in a copy with Flux at the pin and `WARRANT_PROVE_RECORD` set to
  `cargo-warrant/tests/flux`, and review and commit the recording and the
  fixture's `warrant/` files.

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
saves as `/tmp/<name>.stage-id.stderr`, and copy it over `ui/<name>.stderr`
only once it says what you meant. The test stops at the first fixture that
differs, so rerun until all pass.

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
