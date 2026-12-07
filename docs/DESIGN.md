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
- `warrant-core`: the claim vocabulary, its grammar, the marker encoding and claims tables, shared by the two crates below.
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

- **Syntax.** `#[warrant(pure)]`, `#[warrant(idempotent)]`, `#[warrant(effects(clock, console, db_read, db_write, env, fs, may_panic, network, process, random))]`, combined with commas. `pure` and `idempotent` are *properties* of the whole function; the rest are *effects*. `pure` with a non-empty `effects(...)` is rejected, including `pure, effects(may_panic)`: a function that can abort its caller is not something a reviewer should read as pure (decided in #4). The grammar and its rules live in `warrant-core` (`ClaimsBuilder`); the macro drives it from tokens so errors point at the right token, and `Claims::parse` drives it from plain text for claims tables, so a claim is accepted or rejected for the same reason in the same words wherever it is written.
- **The effects** (#10, provisional). `db_read`, `db_write`, `fs` and `network` are I/O on a database, the filesystem and the network; `may_panic` is defined below. The *ambient* effects name what a function reads from or does to the process's surroundings: `clock` (reads wall-clock or monotonic time, or sleeps), `console` (reads or writes stdin, stdout or stderr), `env` (reads or writes environment variables, program arguments or the current directory), `process` (spawns, signals or exits processes, including this one), `random` (draws from the OS's random source or a generator seeded from it; per-process hasher seeding in `HashMap::new` does not count). They were added because a trial found functions wrongly declared `pure` that printed, read the clock or read the environment, and with no name for those effects they could not be told apart from gaps in the std table.
- **What `pure` means** (#10, provisional). None of the effects in the vocabulary. In-process memory is not an effect: allocation, atomics, locks, channels, spawning and joining threads, and interior mutability (`Cell`, `RefCell`) are allowed in a `pure` function (`may_panic` still applies to the ones std documents as panicking, such as `Mutex::lock`). So `pure` is not "a deterministic function of its arguments" in the strict sense: a `pure` function can read a counter another thread changes. It promises that the function touches nothing outside the process's memory and does not panic explicitly.
- **Declared effects are an upper bound.** A function may call anything whose declared effects are a subset of its own.
- **The check is modular.** A function is checked against what its callees *declare*, not against their bodies. An effect three calls deep is still caught, because every function in between had to declare it or fail its own check. This keeps the analysis local and order-independent, and it means a diagnostic lands on the exact call where a claim stops holding.
- **`idempotent` is asserted at the leaves and checked above them.** Idempotency is not an effect: it does not add up through calls, and one non-idempotent call makes the caller non-idempotent whatever else it does. So a function declared `idempotent` may only call functions that are `pure`, `idempotent`, or declared with effects that are all retry-safe by nature. The retry-safe effects are `db_read` (reading twice is harmless), `may_panic`, and, provisionally (#10), `clock`, `random`, `env` (reading again may give a different answer but changes nothing) and `console` (a retry repeats a line of output). `db_write`, `fs`, `network` and `process` are not: such a callee is only safe to repeat if it says `idempotent` itself. Where `idempotent` is first claimed (an upsert, say) nothing can prove it, so the claim is *asserted* there; every `idempotent` function above it is *checked*, which is the split the warrant levels describe. An `idempotent` function that writes is fine and is the point of the claim: it tells callers a retry is safe. The rule lives in `warrant-core` (`Effect::is_retry_safe`, `Claims::retry_hazards`); the lint only resolves calls and reports. `pure` implies `idempotent`, and the macro accepts the two together without comment.
- **Unknown is not pure.** A call from a declared function to one with no known claims is reported by a separate lint, `warrant_unknown_callee` (warn); it is not an idempotency error either. The warning says how to fix it: add `#[warrant(...)]` to the callee if it is in this crate, or add a `dylint.toml` entry, and it prints the exact table key to use. Effect violations are `warrant_effects` (deny). Idempotency violations are `warrant_idempotent` (deny), a lint of its own so it can be allowed separately: the two claims fail for different reasons and are fixed in different places (declare the effect, versus make the callee idempotent or drop the claim). One call can break both, and then gets one diagnostic from each.
- **Undeclared functions are not checked themselves.** Adoption can start at one function and spread.
- **How a claim reaches the lint.** The macro leaves the item untouched and appends a `#[doc = "@warrant/1 effects=… properties=…"]` attribute. The lint reads that. A doc attribute is the one free-text attribute stable Rust preserves into crate metadata, so this needs no build flags and works across crates: the lint reads a dependency's claims with the same query it uses for local ones (`fixtures/shop` checks this). The cost is that the marker shows in rustdoc. The first attempt hid the marker behind `cfg_attr(dylint_lib = "warrant_lint", …)`; that made every user crate warn about an unexpected `cfg`, and the marker would be absent from dependencies built without the lint.
- **Fixtures** live in `warrant-lint/ui/` as example targets (`pass.rs`, `std_pass.rs`, `traits_pass.rs` and `calls_pass.rs`, which must produce no diagnostics; `fail.rs`, `std_fail.rs`, `traits_fail.rs` and `calls_fail.rs` with their expected `.stderr`; `config.rs` and `bad_config.rs`, run with the `dylint.toml` next to them), not in a separate `tests/` crate, because that is how Dylint's UI test harness gives fixtures access to `warrant-macros`. Whole-workspace fixtures live in `fixtures/` (excluded from the root workspace) and are run through `cargo dylint` by `warrant-lint/tests/`.

- **Claims for code you can't annotate** (#2). A *claims table* maps paths to claims written in the attribute's grammar:

  ```toml
  [warrant_lint.claims]
  "sqlx::query" = "effects(db_read, db_write)"
  "std::fs::*" = "effects(fs)"
  "std::fs::Metadata::*" = "pure"
  ```

  - *Two layers, one format.* The built-in table for the standard library is `warrant-lint/std.toml`, compiled into the lint. The user's table is the `[warrant_lint.claims]` section of `dylint.toml` in the workspace root, read through Dylint's config mechanism. Both are read by the same code; `std.toml` is a `dylint.toml` fragment, so lines can be copied between them. Changing a table entry changes contracts, which is why the built-in table is a reviewed file in the repo rather than code.
  - *Matching.* A key is an exact path (`std::fs::read`) or a prefix ending in `::*` (`std::fs::*`, which matches everything strictly below `std::fs`). The most specific match wins: exact beats prefix, a longer prefix beats a shorter one. An entry in `dylint.toml` with the same key as a built-in one replaces it; otherwise specificity decides whichever layer an entry came from. Lookup depends only on the set of entries, never their order (`warrant-core`'s `Table`).
  - *Precedence.* A `#[warrant]` attribute on the callee always wins. The table applies only to functions outside the crate being checked. Local code should be annotated, so an unannotated local function stays unknown even if a table key would match it. A user's other crates in the same workspace are "outside" and can be covered by the table (`fixtures/shop` does this), which is the simplest rule that needs no knowledge of workspace layout.
  - *Keys.* Paths are computed from the callee's definition, not the call's text. Free functions and types use rustc's visible path, which is the public `std` path even for items defined in `core` or `alloc` (`std::vec::Vec`, `std::iter::Iterator`). Methods in an inherent `impl` are named after the type with no generic arguments (`std::vec::Vec::push`); methods on primitives after the primitive (`str::trim`, `slice::iter`, `u32::checked_add`). A method call through a trait resolves to the trait's method (`std::clone::Clone::clone`), so that is the key. When a trait method is called on a concrete type from another crate, the table is first asked for `<type>::<method>` (`std::fs::File::read_to_string`, `std::fs::ReadDir::next`) and only then for the trait's key, so `std::fs::*` covers I/O on a `File` through `std::io::Read`. Known limits: in a `#![no_std]` crate items print as `core::…`/`alloc::…` and miss `std::…` entries, and a direct dependency that re-exports a std item at a shorter path changes its key; in both cases the call is reported unknown (never silently accepted) and the warning shows the key to use.
  - *Errors.* A malformed entry (bad path, bad claims, a value that is not a string, an unknown key under `[warrant_lint]`) is a compile error naming the entry. The other entries still apply.
  - *Diagnostics.* An effect or idempotency error on a callee whose claims came from the table says which entry matched and where it came from (`the claims on std::fs::write come from the built-in table: "std::fs::*" = "effects(fs)"`), instead of pointing at a declaration.
  - *Built-in coverage.* `std::fs` is `fs` (plain values such as `Metadata` are `pure`); sockets in `std::net` and `ToSocketAddrs` are `network` (addresses are `pure`); `print!`/`println!`/`eprint!`/`eprintln!`/`dbg!` (which call `std::io::_print` and `_eprint`), `stdin`/`stdout`/`stderr`, their locks and the I/O methods called on them are `console`; `std::env` is `env` (except `split_paths`/`join_paths`); `Instant::now`, `SystemTime::now`, their `elapsed`, `thread::sleep` and timed waits are `clock` (arithmetic on readings already taken is `pure`); `std::process` is `process` (except building a `Command` and reading an `ExitStatus`); the unstable `std::random` is `random`; threads, channels, atomics, `Mutex`/`RwLock`/`Condvar`/`OnceLock` and `Cell`/`RefCell`/`OnceCell` are `pure`, or `may_panic` where std documents a panic the caller can trigger (`Mutex::lock`, `RwLock::read`/`write` and `JoinHandle::join` "might panic" when the thread already holds the lock or joins itself; `RefCell::borrow_mut`; an atomic `load`/`store`/`compare_exchange`/`fetch_update` given an ordering it can't use); the panicking entry points are `may_panic`; formatting to strings, the `?` and `for` desugarings, collections, strings, slices, numbers, `Option`/`Result` combinators, iterators, `cmp`, `convert`, safe `mem` functions and `Duration` are listed function by function, mostly as `pure`. An entry that wrongly says `pure` is worse than a missing one, so `pure` prefixes are used only for whole types that are plain values.
  - *Deliberately unlisted*, so calls stay unknown: `Read`/`Write`/`BufRead` in general (except on `File`, sockets, the standard streams and a child's pipes, whose type says what they touch), `HashMap`/`HashSet` construction with the default hasher (seeded from per-process randomness, so iteration order differs between runs; not `random`, since no random value reaches the caller, but not `pure` either), and ambient reads the vocabulary has no name for (`thread::available_parallelism`, `io::Error::last_os_error`). A project that accepts one can say so in its own `dylint.toml`.
  - *Generic functions.* Std functions that call trait methods on their arguments (`Vec::sort` calls `Ord::cmp`, `str::parse` calls `FromStr::from_str`, `Iterator::map` calls the closure) are listed `pure` because std's own impls of those traits are. A closure written inline is checked anyway, because the calls in its body count against the enclosing function. A function passed by name to a table function (`ids.iter().map(save_user)`) is checked as if it were called there; a function value the lint can't see into (a function pointer, a generic `F: Fn`, a closure from elsewhere) is reported as unknown. A trait entry binds the project's own impls of that trait (see *Trait impls* below); std's own impls, and other crates', are vouched for by the entry, not checked.
- **What `may_panic` means** (#4). The function, or something it calls, panics *explicitly*: the `panic!` family (`panic!`, `assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*!`, `unreachable!`, `todo!`, `unimplemented!`) or an `unwrap`/`expect`-style method. It is not checked by a special rule: the built-in table marks what those macros expand to on the pinned toolchain (`core::panicking::*`, `std::rt::panic_fmt`, `std::rt::panic_display`, `std::rt::begin_panic`, `std::panic::panic_any`), `Option::unwrap`/`expect`, `Result::unwrap`/`expect`/`unwrap_err`/`expect_err`, and the std functions whose documented panics a caller can trigger through arguments or state (`Vec::remove`, `slice::split_at`, `str::split_at`, `Iterator::step_by`, `Ord::clamp`, `char::to_digit`, …) as `effects(may_panic)`, and the ordinary check does the rest. Out of scope: indexing, arithmetic overflow, division by zero, allocation failure and capacity overflow, and panics that only happen when a trait impl breaks its contract (an `Ord` that is not a total order, a `Display` impl that returns `Err` spuriously). **A function without `may_panic` can still panic** in those ways; the absence of `may_panic` does not mean "cannot panic".
- **Calls produced by macros.** rustc drops a lint reported inside a macro from another crate, so calls that `panic!`, `assert!`, `format!`, `println!`, `vec!`, `?` or a `#[derive]` expand to were silently skipped. They are now checked like any other call and reported at the macro call in the user's code. Inside a third-party macro this can mean several unknown-callee warnings on one line, one per callee; a prefix entry covers them. A call written by the user as a macro argument (`vec![save(id)]`) is reported where it is written, and a call from a `macro_rules!` macro in the same crate is reported inside the macro with rustc's "in this macro invocation" note.
- **Trait impls** (#3). A call through a trait (`dyn Store`, `impl Store`, `T: Store`, `x.clone()`) resolves to the trait method and is checked against its claims: its `#[warrant]`, or, for a trait from another crate, its table entry. That only holds if whatever runs in its place keeps to those claims, so every impl method in the crate being checked is held to the claims on the trait method it implements (*conformance*). A trait method with no claims imposes nothing; callers through it already get an unknown-callee warning.
  - *An impl with its own `#[warrant]`* must claim no more than the trait method: no effects the trait method does not declare (so none under `pure`), and, under `idempotent`, nothing that makes it unsafe to retry, by the same rule as for an `idempotent` caller. A violation is `warrant_effects` or `warrant_idempotent` on the impl method, pointing at the trait method's `#[warrant]` or naming the table entry. The rule is `Claims::excess_over` in `warrant-core`; calls are checked with the same function (the callee's excess over the caller).
  - *An impl without one inherits* the trait method's claims: its body is checked exactly as if the attribute were written on it, and each diagnostic says the claim is inherited and where it came from. This was chosen over requiring a claim on every impl. It makes `impl Clone for Order { fn clone(&self) -> Self { save(..); .. } }` an error with no annotation, which is the hole this closes, and it leaves the many ordinary `Display`, `From`, `Iterator`, `Default` and derived impls unannotated: they pass because their bodies only call `pure` things. Requiring a claim could not work for derived impls at all, since the user can't annotate generated code. The cost is that an inherited body's calls to undeclared functions are reported like any declared function's (a local helper called from a `Display` impl, say).
  - *Derived impls* are checked like any other and produce nothing: their bodies call the same trait method on each field, which is `pure` in the table, plus `std::intrinsics::discriminant_value` for enums, which is listed. A `#[derive]` from another crate can call that crate's private helpers, which are unknown: `thiserror` 2 generates calls to `thiserror::__private*::AsDisplay::as_display` and `AsDynError::as_dyn_error`, which give two or more warnings per `#[derive(Error)]` until the project lists them in `dylint.toml`.
  - *A call whose impl is known* (`order.clone()` on a local `Order`, `Store::put(&db, 1)`) is checked against that impl's own `#[warrant]` if it has one, and otherwise against the trait method's claims. With conformance enforced either is sound; the impl's is at least as precise, and preferring it matches the table lookup, which tries `<type>::<method>` before the trait's key. A call through `dyn`, a generic, or a `for` loop (whose desugared calls record no generic arguments) uses the trait method's claims.
  - *Impls in other crates* are not compiled here and can't be checked. A trait entry that says `pure` vouches for them, including std's effectful ones (`std::io::Lines::next` through `Iterator::next`). The type-qualified lookup catches such a call when the concrete type is visible and has an entry (`std::fs::ReadDir::next` is `fs`), but not through an adapter (`Map<Lines<_>, _>`) or an `impl Iterator`: looking inside an adapter's type arguments would guess at what the adapter calls, so it is not done. In practice the effectful iterator has to be made somewhere by a call (`BufRead::lines`) that is itself checked.
- **Operators.** An operator on a type that overloads it is a method call in rustc's typeck results, though not a call expression: `a + b` calls `Add::add`, `a += b` `AddAssign::add_assign`, `-a` `Neg::neg`, `v[i]` `Index::index` (`IndexMut::index_mut` in a place that is written). These are checked like calls. On numbers, and indexing a slice or array with a `usize`, rustc builds the operator in and records no method, so nothing is checked. The built-in table lists the `std::ops` arithmetic and bit traits as `pure` (overflow and division by zero are out of scope for `may_panic`), so the project's impls of them are held to `pure`. `Index` is listed type by type for std (`std::vec::Vec::index`, `slice::index`, `std::collections::HashMap::index`, …), not as `std::ops::Index::index`: the usual project `Index` impl panics on a missing key, a trait entry would bind it to `pure`, and an index out of range is out of scope for `may_panic` only for std. So indexing a project's own type is unknown until its `index` has a `#[warrant]`, which may say `effects(may_panic)`. Comparisons (`==`, `<`) go through `PartialEq`/`PartialOrd`, already `pure`.
- **Calls through function values** (#3). A call expression whose callee is not a named function is reported as unknown (`warrant_unknown_callee`, with its own message naming the callee's type): a function pointer, `dyn Fn` (also boxed, `(self.hook)(x)`), a generic `F: Fn` or `impl Fn`, a closure returned by another function. It is the same lint because "unknown" is exactly what it is, and the same `allow` silences it. Not reported: a closure written in the same function (its body is checked as part of the function), a local bound to a named function (`let f = save; f(1)` is a call to `save`), and tuple-struct or variant constructors. A function value passed to a declared local function (`apply(save_user, 1)`) is not reported at the caller; `apply`'s own body reports its call through `f`, which is where the claim can't be checked.
- **`async`.** An `async fn` body and an `async` block are closures of the function they are written in, so their calls count against it, like any closure. `x.await` desugars to `IntoFuture::into_future`, `Pin::new_unchecked`, `get_context` and `Future::poll`; these are treated as one check of the awaited future, not as four unknown calls. A future returned by a named function (`async fn`, `-> impl Future`) was made by a call in the same body, already checked against that function's claims, so awaiting it adds nothing; so does awaiting an `async` block written in the same function. Any other future (a generic `F: Future`, a `Pin<Box<dyn Future>>`, a future type from another crate) is looked up as `Future::poll` on its type, which is normally unknown and reported.
- **FFI.** A function in an `extern` block is an ordinary function to the lint: called without a claim, it is reported as unknown. `#[warrant]` can be put on a foreign item (`unsafe extern "C" { #[warrant(pure)] safe fn labs(x: i64) -> i64; }`), and the claim is read like any other. Calling through a raw function pointer is a function-value call.
- **Known limits.** What is still not checked, each a call that runs without a call expression or code that is not compiled here:
  - *Destructors.* `Drop::drop` runs implicitly where a value goes out of scope, and there is no expression to check. `std::ops::Drop::drop` has no table entry, so a project's `Drop` impls are not held to any claim either: a `Drop` that flushes a file or rolls back a transaction is unchecked, and so is `std::mem::drop`, which is `pure` in the table.
  - *`Deref` coercions and auto-deref* (`s.len()` on a smart pointer) call `Deref::deref` with no expression. `Deref::deref` and `DerefMut::deref_mut` are `pure` in the table, so the project's own impls are held to `pure` by conformance, which covers them; std's and other crates' impls are vouched for. Explicit `*x` on an overloaded type is a checked call.
  - *Other crates' impls of table-claimed traits*, as above: the table vouches for them.
  - *Function values* are reported, never proved: the lint does not track which functions a pointer or `dyn Fn` can hold.
  - *Calls inside a callee's body* are never looked at; only the callee's claims are (the check is modular). An unannotated, non-impl function is not checked at all.
  - Claims on things that aren't functions.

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
- **Effects vocabulary for M1:** `pure`, `idempotent`, `clock`, `console`, `db_read`, `db_write`, `env`, `fs`, `may_panic`, `network`, `process`, `random`. A function's effects are the union of its own declared effects and those of everything it calls. Undeclared functions are treated as unknown and reported, not silently assumed pure.
- **Determinism is a requirement.** Same code in, same diagnostics out. No LLM calls inside the tool.
- **Pin the nightly toolchain** in `rust-toolchain.toml` for `warrant-lint`; `warrant-macros` must build on stable.
- **Testing:** run tests locally first; CI only confirms. Don't rerun full CI to debug a single test. Keep CI small and fast.
- **CI runs on GitHub-hosted runners only.** This is a public repo: never attach a self-hosted runner.
- **Keep the README in sync** with this document as decisions change.
