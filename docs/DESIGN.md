# Warrant: Contracts for AI-Written Code

Warrant is the successor to Software Graph (v1). It's a deterministic system for declaring, checking and tracing contracts across code. It's built for a world where agents write most of the code and humans review contracts, not diffs.

This document is the source of truth for the design. It is early: everything here is provisional and expected to change. Open questions are tracked as GitHub issues with the `question` label.

## Thesis
AI made writing code cheap and knowing what's true about code expensive. When agents produce millions of lines, no human reads the diffs. The thing a human reviews has to move up a level: from code to **contracts**, plus the **graph** of who depends on them.

Most agent failures aren't a function that's wrong in isolation. They're a change at a boundary that quietly breaks callers the agent never looked at. Warrant makes those boundaries explicit, checkable and traceable.

The ideas behind it (refinement types, effect systems, typestate, design by contract) have existed for decades. They never went mainstream because writing the annotations cost humans more than it paid back. Agents flip both sides of that: annotations are now nearly free to write, and worth far more, because the declared contract is the only part a human still reads.

## Vocabulary
- **Claim:** one statement a contract makes ("`email` is non-null", "this function is idempotent").
- **Warrant:** what backs a claim: proven, tested, monitored, or asserted.
- **Unwarranted claim:** a claim backed only by assertion. The risk map is the list of unwarranted claims.
- **Voiding a warrant:** a change that breaks a claim consumers rely on. Warrant reports which consumers are affected and why.

## Core model
- **Nodes:** functions, methods, endpoints, modules. Each carries a contract made of claims.
- **Edges:** consumer relationships. A calls B, client X uses endpoint Y.
- **Boundaries:** trust boundaries (process, network, user input, third-party code), where enforcement has to change.
- **Determinism:** the graph and its checks are built by analysis tools, not inferred by an LLM. Agents may *write* claims; deterministic tools *verify* them. The output is reproducible and can gate a merge.

## Contract levels
Types today mostly capture shape. A real contract has more levels, and each needs its own kind of check.

| Level | What it says | Example | Prior art | Typical warrant |
|---|---|---|---|---|
| Shape | Structure and fields | returns `User { id, email }` | ordinary type systems | proven (compiler) |
| Value | Constraints on values | `email` non-null; `players` in 1..=8; list non-empty, sorted | refinement types (Liquid Haskell, F*, Flux) | proven or checked at runtime |
| Protocol | How to interact over time | paginated: call, get cursor, repeat until empty; must `open` before `read` | typestate, session types | proven (typestate) or tested |
| Effects | What it does besides returning | pure / db_write / network / may throw / idempotent (safe to retry) | effect systems (Koka) | proven via call-graph propagation |
| Trust and provenance | Where data came from and what it carries | validated vs. raw input; contains PII; crossed which boundary | taint tracking, information-flow types | proven inside, checked at the edges |
| Cost | Resource behavior | p99 < 200ms; O(n); compile work bounded no matter how small the input | rarely formalized | monitored, or bounded by limits |
| Stability | Evolution promises | stable / experimental / deprecated-since | semver conventions | asserted, then diffed between versions |

Nullability shows how the line moves. It was once a "semantic" property and is now an ordinary type (Kotlin, Swift, TypeScript). Warrant pushes that line further on purpose.

## Warrant levels
Not every claim can be proven, so every claim records its warrant:
- **Proven:** a compiler or static analysis guarantees it.
- **Tested:** tests (including property and contract tests) exercise it.
- **Monitored:** checked at runtime in production.
- **Asserted:** declared and trusted, with nothing backing it yet (unwarranted).

## Trust boundaries
- Use one contract language internally and at the API edge.
- A trust boundary is where a **proven** claim must become a **checked** claim. Inside the code, the compiler guarantees non-null. At the edge, data arrives from something you don't control, so the same claim is validated at runtime.
- Today's edge formats (e.g. OpenAPI) keep shape and drop almost everything else when serialized. Claims should survive serialization so both sides of a boundary enforce the same contract.

## Change propagation
- Compatibility is computed **per level**, with variance:
  - Output goes non-null → nullable: breaking for consumers.
  - Input accepts nullable where it once required non-null: safe.
  - Adding pagination: a protocol break, even with identical shape.
  - Idempotent → not idempotent: an effects break; anything that retries is now wrong.
  - Pure function gains a db_write three calls deep: effects break, found by call-graph propagation.
- When a warrant is voided, Warrant lists **which consumers break, at which level, and why**, not just "something changed."
- With agents, this goes beyond warning: an agent can open the follow-up PRs on every affected consumer, and the checks confirm each one is back in line with the contract.

## Example: resource contracts
A fuzzer found that a 54-byte Cards rules file declaring a billion players hung the compiler at 1.6 GB. A 24 KB size cap on input did not bound the work. Fixing it needs a value claim (`players` in a sane range, checked at compile time) plus a cost claim (time and memory limits on the compiler). Size limits and work limits are different contracts.

## Implementation (Rust first)
Rust already covers shape (types), nullability (`Option`) and part of protocol (typestate, ownership); Flux covers value refinements. The open gaps are **effects**, **trust**, and the **cross-consumer change graph**. Warrant starts there.

Hooks into the compiler, from easiest to most powerful:
1. **Proc-macro attributes** to *declare* claims: `#[warrant(idempotent, effects(db_write))]`. Stable Rust, but a macro sees only one item's tokens, so it can't check across functions.
2. **Dylint** lint libraries to *check* them: runs inside rustc with typed code and the call graph, no fork. Needs a pinned nightly.
3. **Custom rustc driver** (`rustc_plugin`) for full MIR access if Dylint isn't enough. This is how Flux and Prusti are built.

Related tools to study: Flux, Prusti, Creusot, Kani, Verus (Rust verification); cargo-semver-checks (shape-level breaking changes between versions); Pact (consumer-driven contract tests); `buf breaking` and OpenAPI diff tools (schema compatibility); SCIP / rust-analyzer (cross-crate references).

### Crates and naming
- Project: **Warrant**. Public repo under the owner's personal GitHub account.
- `warrant-core`: the claim vocabulary and marker encoding, shared by the two crates below.
- `warrant-macros`: the attribute macros for declaring claims.
- `warrant-lint`: the Dylint lint library that checks claims.
- `cargo-warrant`: the CLI (the bare `warrant` name on crates.io is taken; `cargo-warrant` is free and follows the `cargo-*` convention). Not started; not needed until Milestone 2.
- License: dual MIT / Apache-2.0.

### Milestones
1. **Effects within one crate.** Declare effects; propagate them through the call graph; error when code reaches an effect it does not declare (so `pure` code reaches none), and when `idempotent` code calls something that is not safe to retry.
2. **Contract diff.** Compare contracts between two git revisions; report voided warrants and the consumers affected, by level.
3. **Warrant metadata.** Record proven/tested/monitored/asserted per claim; report the unwarranted-claims risk map.
4. **Edges.** Carry claims across serialization boundaries; generate runtime validators at trust boundaries.
5. **Propagation.** Let agents open consumer PRs automatically when a warrant is voided.

## Milestone 1 as built so far

A walking skeleton exists: a claim written with `#[warrant(...)]` reaches the lint, and the lint reports calls that break it. What follows describes that skeleton. All of it is a provisional default, chosen to get something running, and each point with an open issue is up for change.

- **Syntax.** `#[warrant(pure)]`, `#[warrant(idempotent)]`, `#[warrant(effects(db_read, db_write, fs, may_panic, network))]`, combined with commas. `pure` and `idempotent` are *properties* of the whole function; the rest are *effects*. `pure` with a non-empty `effects(...)` is rejected by the macro.
- **Declared effects are an upper bound.** A function may call anything whose declared effects are a subset of its own.
- **The check is modular.** A function is checked against what its callees *declare*, not against their bodies. An effect three calls deep is still caught, because every function in between had to declare it or fail its own check. This keeps the analysis local and order-independent, and it means a diagnostic lands on the exact call where a claim stops holding.
- **`idempotent` is asserted at the leaves and checked above them.** Idempotency is not an effect: it does not add up through calls, and one non-idempotent call makes the caller non-idempotent whatever else it does. So a function declared `idempotent` may only call functions that are `pure`, `idempotent`, or declared with effects that are all retry-safe by nature. The retry-safe effects are `db_read` (reading twice is harmless) and `may_panic`. `db_write`, `fs` and `network` are not: such a callee is only safe to repeat if it says `idempotent` itself. Where `idempotent` is first claimed (an upsert, say) nothing can prove it, so the claim is *asserted* there; every `idempotent` function above it is *checked*, which is the split the warrant levels describe. An `idempotent` function that writes is fine and is the point of the claim: it tells callers a retry is safe. The rule lives in `warrant-core` (`Effect::is_retry_safe`, `Claims::retry_hazards`); the lint only resolves calls and reports. `pure` implies `idempotent`, and the macro accepts the two together without comment.
- **Unknown is not pure.** A call from a declared function to an undeclared one is reported by a separate lint, `warrant_unknown_callee` (warn); it is not an idempotency error either. Effect violations are `warrant_effects` (deny). Idempotency violations are `warrant_idempotent` (deny), a lint of its own so it can be allowed separately: the two claims fail for different reasons and are fixed in different places (declare the effect, versus make the callee idempotent or drop the claim). One call can break both, and then gets one diagnostic from each.
- **Undeclared functions are not checked themselves.** Adoption can start at one function and spread.
- **How a claim reaches the lint.** The macro leaves the item untouched and appends a `#[doc = "@warrant/1 effects=… properties=…"]` attribute. The lint reads that. A doc attribute is the one free-text attribute stable Rust preserves into crate metadata, so this needs no build flags and works across crates: the lint reads a dependency's claims with the same query it uses for local ones (`fixtures/shop` checks this). The cost is that the marker shows in rustdoc. The first attempt hid the marker behind `cfg_attr(dylint_lib = "warrant_lint", …)`; that made every user crate warn about an unexpected `cfg`, and the marker would be absent from dependencies built without the lint.
- **Fixtures** live in `warrant-lint/ui/` as example targets (`pass.rs`, `fail.rs` with its expected `fail.stderr`), not in a separate `tests/` crate, because that is how Dylint's UI test harness gives fixtures access to `warrant-macros`. Whole-workspace fixtures live in `fixtures/` (excluded from the root workspace) and are run through `cargo dylint` by `warrant-lint/tests/`.

Not handled yet, each with an issue: effects of `std` and third-party code; calls through trait objects, generics, function pointers and closures passed as values; what counts as `may_panic`; claims on things that aren't functions.

## Lessons from Software Graph

Software Graph kept its dependency graph in git plus GitHub Actions, and there was no central place for state. Each repo's workflow saw only its own repo, so the graph was spread across N repos' YAML, submodule pointers and PR notices, and nothing held the whole picture. Cross-repo coordination meant workflows triggering each other, multiplied by every open branch. It was a distributed system with GitHub Actions as the message bus.

This is recorded as experience, not as a decision. What it suggests for Warrant, when Milestones 2 and 5 come up:

- The contract graph should be one artifact that one command computes from source, so any machine can rebuild the whole picture without asking CI.
- CI should confirm a result that was computed locally, not be the place where state lives or where coordination happens.
- Propagation across repos needs somewhere to keep "which consumers are affected and which are fixed" that isn't a chain of workflow triggers.

## Open questions
- What exactly counts as part of a contract, and at what granularity (function, module, endpoint)?
- How do you get agents to state behavioral claims explicitly instead of leaving them implicit?
- How do you adopt this on existing code without annotating everything up front? (Infer a draft, have humans or agents confirm, assert first, prove later?)
- How do contracts cross language boundaries (Rust core ↔ Swift UI ↔ TypeScript client)?
- Which levels deserve dedicated syntax, and which belong in generic attributes?

## For agents working on this repo
- **Current scope is Milestone 1 only.** Effects declared via `#[warrant(...)]` in `warrant-macros`; checked by a Dylint lint in `warrant-lint`; fixtures with code that should pass and code that should fail. Don't start later milestones without being asked.
- **Effects vocabulary for M1:** `pure`, `idempotent`, `db_read`, `db_write`, `network`, `fs`, `may_panic`. A function's effects are the union of its own declared effects and those of everything it calls. Undeclared functions are treated as unknown and reported, not silently assumed pure.
- **Determinism is a requirement.** Same code in, same diagnostics out. No LLM calls inside the tool.
- **Pin the nightly toolchain** in `rust-toolchain.toml` for `warrant-lint`; `warrant-macros` must build on stable.
- **Testing:** run tests locally first; CI only confirms. Don't rerun full CI to debug a single test. Keep CI small and fast.
- **CI runs on GitHub-hosted runners only.** This is a public repo: never attach a self-hosted runner.
- **Keep the README in sync** with this document as decisions change.
