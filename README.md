# Warrant

Contracts for AI-written code.

When agents write most of the code, nobody reads the diffs. What a human can still review is the **contract**: what a function claims about itself, and who depends on that claim. Warrant is a deterministic tool for declaring those claims, checking them, and tracing which consumers break when one changes.

It is very early. The full design, and everything that is still undecided, is in [docs/DESIGN.md](docs/DESIGN.md).

## What works today

Milestone 1 is done: **effects within one crate**. You declare what a function does besides returning, and a lint that runs inside the compiler checks every call against it. From Milestone 2, [`cargo warrant diff`](#contract-diff) compares the claims of two git revisions and says which ones a change voids, and [`cargo warrant check`](#checking-in-ci) checks a workspace in one step for CI. From Milestone 3, [`cargo warrant risk`](#risk-map) lists the claims that rest on less than a proof. From Milestone 4, [`cargo warrant wire`](#versioned-encodings) records a fingerprint of the code behind each versioned encoding, and `check` fails when it changes without a version bump. Round trip and canonical form are [claims backed by tests](#round-trip-and-canonical-form).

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

The macro leaves the function as written and adds the claim to its docs, where the lint reads it, also from other crates. rustdoc shows it as the last paragraph, **Warrant:** `effects(db_write)`. One side effect: a function with no docs of its own counts as documented for `missing_docs`. A crate built with a `warrant-macros` from before this format (a raw `@warrant/1 …` line) has no claims as far as the current lint is concerned; rebuild it.

Claims:

| Claim | Meaning |
|---|---|
| `pure` | none of the effects below |
| `idempotent` | safe to call again with the same arguments |
| `assert(idempotent)` | the same, but *asserted*: its body is not checked for it (see below) |
| `deterministic` | the same arguments give the same result on every run and every machine (see below) |
| `assert(deterministic)` | the same, but *asserted* |
| `effects(...)` | the effects the function may have, from the list below |

| Effect | Meaning |
|---|---|
| `clock` | reads wall-clock or monotonic time, or sleeps |
| `console` | reads or writes stdin, stdout or stderr |
| `db_read`, `db_write` | reads from or writes to a database |
| `env` | reads or writes environment variables, program arguments or the current directory |
| `fs` | touches the filesystem |
| `may_panic` | panics explicitly (see below) |
| `network` | performs network I/O |
| `process` | spawns, signals or exits processes |
| `random` | draws from the OS's random source, or a generator seeded from it |

In-process memory is not an effect: a `pure` function may allocate, use atomics, locks, channels and threads, and mutate through a `Cell` or `RefCell`. So `pure` does not mean "a deterministic function of its arguments" in the strict sense; a `pure` function can read a shared counter. This definition, and the new ambient effects `clock`, `console`, `env`, `process` and `random`, are provisional (#10).

A function may only call functions whose declared effects it also declares. An `idempotent` function may only call functions that are `pure`, `idempotent`, or whose effects are all safe to repeat (`clock`, `console`, `db_read`, `env`, `may_panic`, `random`: reading again, or printing a line again, is harmless); a callee that writes to a database or files, uses the network, or spawns or exits processes must say `idempotent` itself. So `idempotent` has to be asserted where it is first claimed, on something like an upsert, and is checked on everything above it. `pure` and `effects(may_panic)` can't be combined: a function that can abort its caller isn't pure.

A leaf like that usually has a real body that calls something not safe to repeat on its own, such as `std::fs::write`. Write `assert(idempotent)` there instead of `idempotent`:

```rust
#[warrant(assert(idempotent), effects(fs))]
fn save_snapshot(path: &str, text: &str) {
    let _ = std::fs::write(path, text); // writing the whole file again leaves the same file
}
```

Callers see `save_snapshot` as `idempotent`, exactly as if it said so. Its own body is not checked for idempotency, but its effects still are: a call that reaches `network` is still an error. This is the weakest kind of warrant, *asserted*: someone said so and nothing checked it. The assertion is recorded in the claim, so later tooling can list every assertion in a codebase. Only `idempotent` and `deterministic` (below) can be asserted; `assert(idempotent)` together with `idempotent` is an error, and so is `pure` with `assert(idempotent)`, since a `pure` function is already idempotent and checked. When an `idempotent` function calls something not safe to repeat, the error says it can be asserted. Provisional (#11).

`may_panic` means an *explicit* panic: `panic!`, `assert!`, `assert_eq!`, `unreachable!`, `todo!`, `unimplemented!`, or `unwrap`/`expect`, in the function or anything it calls, including standard-library functions documented to panic on their arguments (`Vec::remove`, `slice::split_at`, …). Indexing, arithmetic overflow, division by zero, allocation failure and failures of the environment (`println!` panics if writing to stdout fails, on a closed pipe say, but is only `console`) are out of scope, so a function without `may_panic` can still panic that way. Indexing and integer arithmetic are left out on purpose: `v[i]` (on arrays, slices, `Vec`, `String` and std's maps) and `+ - * / % << >>` panic implicitly, and charging every `+` and `v[i]` would make `pure` unusable. `slice::swap` is charged because it is a library function the table lists as panicking, unless it is called on an array with indices known to be in range (constants below its length, `x % N` or `x & M` with constants that keep them below it); likewise `copy_from_slice` and `clone_from_slice`, unless both sides are arrays of the same known length. A call whose only documented panic an argument's shape rules out is not charged either (#83), as a constant divisor is not (#74): `v.insert(0, x)`, `s.insert_str(0, t)`, `split_off(0)`, `split_at(0)` and `truncate(0)` on a `String`, by an index that is `0` (a literal, a `const` item, or a local assigned once from them), which is never past the end or off a char boundary; and `BTreeMap::range`, `range_mut` and `BTreeSet::range` by a range with one bound or none (`a..`, `..b`, `..=b`, `..`), which has no pair of bounds to be out of order, decided by the range's type, not its values. Where the bounds can also be past the end (`drain`, `splice`, `VecDeque::range`, `String::replace_range`), only `..` is. Both families are listed in [`warrant-lint/std.toml`](warrant-lint/std.toml) (`[warrant_lint.index]` and `[warrant_lint.range]`); `range(a..=b)` is still charged, even after `if a > b { return }`, and the help suggests `range(a..).take_while(..)`. Projects that want indexing or arithmetic checked can follow the recipe below.

**Can't panic** (#57, #70, #74, #76, #82, #86, provisional). For code that must never panic, implicit panics included (a server applying players' actions, say), make the absence of `may_panic` mean "can't panic" by selecting the implicit panics to charge in `dylint.toml`:

```toml
[warrant_lint]
implicit_panics = "charge"   # the default is "ignore"
# or a list of kinds; "charge" is ["calls", "bounds", "division"]:
# implicit_panics = ["calls", "bounds", "division", "overflow"]
```

Or per crate or module (#113, provisional), keyed as `[warrant_lint.default]` is: the longest module path that is a function's module or contains it decides, and `default` is the value everywhere else. A function is charged by its own module's value, and a call to it by its caller's, so a hot path can charge `overflow` while the rest of the crate does not:

```toml
[warrant_lint.implicit_panics]
default = "charge"
"app::sim" = ["calls", "bounds", "division", "overflow"]
"app::sim::debug" = "ignore"
```

Give one form or the other: TOML holds one value for a key, so a `dylint.toml` with both is not valid TOML, and nothing in it is read. A key that names no module or crate charges nothing, and gets the same `warrant_unmatched_default` warning as a [default's](#a-default-claim-for-a-whole-crate-or-module) (#119). A function proven not to panic only under its `requires` (below) charges a caller only where the caller's own module selects the kind of a panic its proof discharges, which its snapshot line lists, so this holds for one in another crate of the workspace too (#120).

The kinds:

- `calls`: the standard library's functions that panic implicitly, which the built-in table otherwise leaves without `may_panic`. They are listed in [`warrant-lint/implicit_panics.toml`](warrant-lint/implicit_panics.toml): integer methods and operator impls that overflow (with overflow checks on), divide by zero or shift too far (`pow`, `abs`, `div_euclid`, `wrapping_div`, `saturating_div`, `strict_*`, `x.shl(n)`, `iter.sum::<u8>()`, ...), `v[i]`, `&s[a..b]` and `map[&k]` on std's containers, `Wrapping`/`Saturating` division, `Duration` and `Instant` arithmetic, and `(start..)` stepping past its type's maximum. A call whose only panic is its divisor (`div_euclid`, `rem_euclid`, `div_ceil`, the `wrapping_`/`overflowing_`/`strict_` divisions, `saturating_div`, `&a / b`, `Wrapping(a) / Wrapping(3)`) is not charged when the divisor is a constant that can't make it panic, as for built-in `/` below (#74): not zero, and not `-1` where `MIN / -1` overflows (`div_euclid`, not `wrapping_div`). A literal, a `const` item or a local assigned once from them counts. `next_multiple_of` is not one of them: it overflows whatever the divisor.
- `bounds`: built-in indexing of an array or slice with an index not known to be in bounds (`s[i]`, `ARRAY[kind as usize]`). A constant index below an array's length, and `i % N` or `i & (N - 1)` into an array of length `N`, are known to be, as is any index whose range (see `overflow`) is below the length (`ARRAY[(h >> 62) as usize]` into four).
- `division`: integer `/` and `%` by a value not known to be non-zero, and signed `MIN / -1`. A constant divisor (other than `-1` for a signed type) and a `NonZero` divisor (`u32 / NonZero<u32>`) can't panic, nor can one whose range (see `overflow`) leaves out zero (`x / ((h & 3) + 1)`).
- `overflow`: integer `+`, `-`, `*`, negation and `<<`/`>>` that overflow. Not in `"charge"`: it panics only where overflow checks are on, and it would charge most arithmetic. An operator is not charged when its operands' ranges, worked out from the expression alone, keep the result in its type (#82): `(h & 0xFFFF) as i64 * 2 / 5 + 1000`, `x as u64 * 160` from a `u32`, `a as i64 * b as i64` from two `i32`s, `(h >> 32) + 1`, `t * t` after `let t = t.clamp(0, 1 << 16)`, and `-(y as i64)` all pass; `n + 1` does not. The ranges come from constants, `x & M` with `M >= 0` (`[0, M]`), `x >> K` and `x << K` by a constant, `x % N` and `x / D` by a constant, integer casts that keep every value and `From`/`Into` between integer types (the source type's range, or the value's own), `clamp`, `min` and `max`, the operators before it in the same expression, and locals assigned once from those, including a local bound by a tuple, struct or array pattern on a value built in the function (`let (p, q) = (x << 16, x * 3)`). A parameter, any other field (of a parameter, of what a call returns, of a local assigned more than once) or what any other call returns can be any value of its type, whatever its callers pass (that would be a precondition, #47), and `u128`/`i128` operands have no range, so `+`, `-` and `*` on them are always charged. Where a narrower range was found for an operand, a note gives it, with why the other operand can be any value ("as far as the expression shows, `(h & 0xFFFF)` is in `[0, 65535]`, but `n` can be any `u64` (a parameter)"); a constant's value is in the source and is not given, so `n + 1` and `n + (1237 << 16)` have no note.

The last three are charged at the checks rustc builds into a body for the operator, in every function with a claim, its closures and the crate's unclaimed helpers it calls (the diagnostic shows the chain), at the operator: "`table` is declared `pure` but indexes `ARRAY` with an index not known to be in bounds, which has effect `may_panic`", with a help naming the rewrite (`get`, `checked_div`, a `NonZero` divisor, `checked_*`/`wrapping_*`/`saturating_*`; for a shift, a mask of the amount first, `n & 63` or, for `usize`, `n & (usize::BITS - 1)`, #127). `const` items, array lengths, const generic arguments, discriminants and `const { }` blocks are evaluated at compile time and never charged. Nor is a `const fn` that no other crate can reach and that your crate only uses in those places, or in another such `const fn` (#76): it never runs at run time. Once anything calls it at run time, names it as a value (a function pointer) or calls it in a closure, or it is reachable from outside the crate, its body is checked as any other, and in a `const fn` the help gives the form that compiles there (`match a.checked_div(b) { Some(r) => r, None => .. }`, since `unwrap_or` is not a stable `const fn`). Overflow is charged only if the build the lint runs in has overflow checks on (the dev profile's default, which `cargo dylint` uses): with `overflow-checks = false` the operators wrap and nothing is charged, so if your release build checks overflow and your dev profile doesn't, set `overflow-checks = true` in the dev profile. Write `checked_*`, `wrapping_*` (other than division), `saturating_*` or `get` instead, or declare `may_panic`; a `calls` charge's help names the rewrite for the function called first (`checked_div_euclid`, `get`, `checked_add` in `try_fold` for a `sum`), before the way to make an exception to a default. Your own `[warrant_lint.claims]` entries still replace the `calls` entries by key. Left out: allocation failure and capacity overflow (a size too large may abort rather than panic), counters that would need more than `usize::MAX` items, and checks that only fire on undefined behaviour in `unsafe` code.

This replaces the Clippy pairing #57 recommended: with `"charge"`, Clippy's `indexing_slicing` is no longer needed for code your claims reach (Warrant also follows helpers and accepts indices known to be in bounds), and the `overflow` kind replaces `arithmetic_side_effects`, though the two don't draw the line in the same place. `overflow` passes operators Clippy flags (as of Rust 1.100), whose operands' ranges keep them in their type (`(h & 0xFFFF) as i64 * 2 / 5 + 1000`, `a as i64 * b as i64`, `(h >> 32) + 1`, `t * t` after a `clamp`), and charges `<<`/`>>` by an amount not known to be below the width (`n << k`), which Clippy passes; both pass a widened value times a small constant (`x as u64 * 160`). The setting changes no line of the [snapshot](#a-snapshot-of-every-claim), only what its claims were checked against, so `cargo warrant diff` reads it from each side's `dylint.toml` and compares the kinds (`"charge"` and its list are the same): dropping a kind is reported as voided, once, under a `dylint.toml` heading, naming the kinds dropped, with the number of lines without `may_panic` in each crate, and exits 1; adding one is strengthened.

The standard library comes with claims: a built-in table ([`warrant-lint/std.toml`](warrant-lint/std.toml)) says `std::fs` touches the filesystem, sockets touch the network, `println!` and the standard streams are `console`, `std::env` is `env`, `Instant::now`, `SystemTime::now` and `thread::sleep` are `clock`, `std::process` is `process`, `unwrap` may panic, and collections, strings, iterators, `Option`/`Result`, formatting to a `String`, threads, channels, atomics, locks and cells are pure (or `may_panic` where std documents a panic, such as `Mutex::lock` or `RefCell::borrow_mut`); recovering a poisoned lock with `PoisonError::into_inner` adds nothing to what `lock` is charged. Standard-library code whose effect the vocabulary can't name (`HashMap::new`'s per-process random seed) is deliberately left out. In-memory streams are listed by type: reading from `&[u8]`, a `Cursor` or a `VecDeque<u8>` and writing to a `Vec<u8>`, `&mut [u8]`, a `Cursor` or a `VecDeque<u8>` are `pure, deterministic` (`write!` into them too).

A function of your own crate with no claim is not taken on trust either way: a function with a claim that calls it (directly, or by naming it as a value, as in `.map(helper)`) has the helper's body checked against its own claims, and the helper's calls to other functions of yours with no claims, and so on (#66). If the helper keeps to them, nothing is said, so a `pure` function can factor out a line of arithmetic without declaring it. If it does more, the error is at the call, with the chain to where it happens:

```text
error: `render` is declared `pure` but calls `persist`, which calls `write_log`, which calls `std::fs::write`, which has effect `fs`
  |
  |     persist(text);
  |     ^^^^^^^^^^^^^
  |
note: here `write_log` calls `std::fs::write`, which has effect `fs`
  |
  |     let _ = std::fs::write("log", text);
  |             ^^^^^^^^^^^^^^^^^^^^^^^^^^^
  = note: `persist` is a function of this crate with no claims of its own, so its body, and those of the functions with none it calls, are checked against the claims of `render`, which calls it
```

A generic helper is checked with the types it is given: a `TcpStream` passed to `fn write_frame(w: &mut impl Write, ..)` charges `network` at the call. Recursion and helpers that call each other are walked once, and each cause is reported once per call, to every function with a claim that calls the helper.

A lazy static is checked the same way (#85). Reading a `static` or `const` of your crate made with `LazyLock::new` or `LazyCell::new` from a closure or a function (`*CONFIG`, `CONFIG.len()`, `&CONFIG` passed as a `&str`, `LazyLock::force(&CONFIG)`) runs its initialiser the first time, so the initialiser is checked against the claims of the function that reads it, and what it does beyond them is reported there: `` `mode` is declared `pure` but implicitly forces `CONFIG`, whose initialiser calls `std::fs::read_to_string`, which has effect `fs` ``. An initialiser that may panic is charged `may_panic` at every read, since a panic poisons the value and every later read panics too; one that keeps to the claims, `deterministic` included, adds nothing (a `LazyLock` runs it once, and a thread that reads it meanwhile waits for the same result). Any other force of a `LazyLock` or `LazyCell` (one passed by reference, a field, a local, a `thread_local!`, another crate's static) is unknown: the help says why and suggests computing the value in a function with a claim of its own and passing it in.

Beyond that, Warrant never assumes undeclared code is pure. A call to a function it can't see into, one of another crate with no claim or table entry, an `extern` function, a function another crate's macro generated, a call through a function value, `dyn` or a type parameter it can't name, or a lazy value forced where its initialiser is out of sight, leaves the caller's claim unverified, and every such call is reported, at its own span:

- In a function declared `pure`, or `idempotent` or `deterministic` (not asserted), it is an **error**, `warrant_unverified`. Those claims are about everything the function does, and can't be shown while one call is unknown. A call that leaves two of them unverified (`pure, deterministic`) is still one diagnostic, naming both.
- Elsewhere (only `effects(...)`, or an asserted `idempotent` or `deterministic`) it is a **warning**, `warrant_unknown_callee`, naming the claim left not fully checked.

```text
error: `builds_a_hash_map` is declared `pure` but calls `std::collections::HashMap::new`, which has no `#[warrant]` claim or table entry
  |
  |     std::collections::HashMap::new()
  |     ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  |
  = note: `pure` is checked against every call in the body, so a call with unknown effects leaves it unverified
  = help: the built-in table leaves `std::collections::HashMap::new` out on purpose, so its claims stay unknown: it seeds the map's hasher from per-process randomness, so its iteration order differs between runs: no claim fits (no random value reaches the caller, so it is not `random`, but it is not `pure` either); use a `BTreeMap`, or `HashMap::with_hasher` with a hasher that has fixed keys
  = help: otherwise, if `builds_a_hash_map` can't keep the claim, weaken it: declare the `effects(...)` it has instead of `pure`
```

```text
warning: `reader` calls `ext::undeclared`, which has no `#[warrant]` claim, so the claim `effects(db_read)` on `reader` is not fully checked
```

The advice comes in order: first give the callee a claim (an attribute, or a `dylint.toml` entry with the exact key, which the help writes out), and only if the caller really can't keep its claim, weaken it, with one way out per unverified claim in one sentence. Where the built-in table decided on purpose, as for `HashMap::new` above or a `HashMap`'s iteration order under `deterministic` (`HashMap::values`), the help gives the table's reason and the alternative (a `BTreeMap`, sorting the keys, `get`) instead of the `dylint.toml` line, which would override the decision rather than fill a gap (#71); the reasons are in `[warrant_lint.withheld]` at the end of [`std.toml`](warrant-lint/std.toml). When a function calls the same unknown callee more than once, each call is reported, but only the first explains; the others point back to it. When several unknown callees in one function share a parent path (`ext::Hasher::new`, `ext::Hasher::update`), the first report also shows the prefix entry that covers them all (`"ext::Hasher::*" = "..."`).

Calls in one macro call that break a claim the same way are reported once, at the macro call, with a note naming the other callees: `writeln!(std::io::stderr(), ..)` in a `pure` function calls both `stderr` and `Stderr::write_fmt`, and is one `console` error, not two. Unknown callees are not merged this way, since each needs its own claim. Under `deterministic`, a call that reaches a type's impl through generic code (`name.hash(&mut hasher)`, which may call `DefaultHasher::finish`) is not reported when the function also calls that impl directly (`hasher.finish()`): that diagnostic names the cause, and one change fixes both (#73). Effects are still reported at each call that reaches them.

To accept one such function deliberately, allow or expect `warrant_unverified` on it (as below for `warrant_effects`). This split is provisional (#12).

### `deterministic`

`pure` is about effects, and in-process memory isn't one, so a `pure` function can still return something different on another run: it can read an atomic another thread changed, or iterate a `HashMap`, whose order is seeded per process. For code whose result must be bit-identical on every machine (a simulation that other machines replay to verify it, say), claim `deterministic`:

```rust
#[warrant(pure, deterministic)]
fn step(position: i64, velocity: i64) -> i64 {
    position.wrapping_add(velocity)
}
```

- A `deterministic` function allows no effect except `may_panic` (a panic on the same input happens every time), so `deterministic, effects(fs)` is rejected. It is not "`pure` plus more": `pure` does not imply `deterministic`, and `deterministic` does not imply `pure`. `pure, deterministic` is the strongest claim.
- It may only call functions that are `deterministic` too: declared so with `#[warrant]`, or given `deterministic` by a claims-table entry. A `pure` callee, or a `pure` table entry, is not enough. A violation is an error, `warrant_deterministic`; an unknown callee is a `warrant_unverified` error, as under `pure`.
- Where determinism is first claimed over code that isn't (a function that collects from a `HashMap` and then sorts), write `assert(deterministic)`. Its body is not checked for determinism; its effects still are. `pure, assert(deterministic)` checks `pure` and asserts the rest. `deterministic` already implies `idempotent`, so `assert(idempotent)` alongside it is rejected; an `idempotent` function may call a `deterministic` one.
- Impls of a `deterministic` trait method must be `deterministic` (checked or asserted), and unannotated impls are checked against it. The built-in table says `deterministic` for `Clone`, `PartialEq`, `PartialOrd`, `Ord`, `Default`, `From`/`Into`/`TryFrom`/`TryInto`, `FromStr`, `FromIterator`, `Extend`, `Sum`, `Product`, `Iterator::next`, `IntoIterator::into_iter`, the `std::ops` operators, `Deref`, `AsRef`, `Borrow` and `ToOwned`, and (#22 follow-up) `Display`, `Debug` and the other formatting traits, `Hash` and `Hasher`: std's own `deterministic` functions call them (`?` calls `From::from`, `str::parse` calls `FromStr::from_str`, `collect` calls `FromIterator::from_iter`), or `deterministic` code can't do without them (`a + b` on a fixed-point type). A table entry does not bind your own impls (#16): one with `#[warrant(pure)]` may leave out `deterministic`, and an unannotated one that calls something not `deterministic` gets one warning (none if it is derived, like a `Clone` of a struct holding a `OnceLock`); only `deterministic` code that reaches such an impl is an error. Formatting (`format!`, `write!`, `to_string`) is `deterministic` apart from what the values print, which is charged where their type is known: integers, floats, strings, collections of them and your own derived or hand-written `Display`/`Debug` are `deterministic`; `{:p}`, pointers, hash maps and sets, locks, thread ids, clock readings, paths, OS errors and exit statuses are not. A type from another crate is vouched for by the trait's entry (a third-party map whose `Debug` prints in hash order is missed); say `"other::Type::fmt" = "pure"` in `dylint.toml`.
- What std's table says `deterministic` (#15): integers, `Wrapping`/`Saturating`, `Option`/`Result`, `unwrap`/`expect` and the `panic!` family, iterators, `Vec`, `VecDeque`, `BinaryHeap`, slices, `String`, `str`, `char`, `BTreeMap`/`BTreeSet`, `HashMap`/`HashSet` lookups and inserts (their contents don't depend on the seed), `Cell`/`RefCell`/`OnceCell`, `Rc`, `Arc` except its counts, `Duration`, network addresses, the float methods std specifies exactly, and hashing (`Hash::hash` and the `Hasher` methods, apart from the hasher and the value, which are charged where known: your hasher or `Hash` impl, through generic code and `HashMap`'s bounds too). Not: anything that shows a hash map's order (`iter`, `keys`, `values`, `drain`, `retain`, `for x in &map`), atomics, locks, channels, threads, thread-locals, `Arc` counts, `as_ptr`, formatting an address, a hash map, a lock, a path or an OS message, `DefaultHasher::finish` (the type can't tell `DefaultHasher::new`'s fixed keys from the random ones `RandomState` gives it; `RandomState::new` is unlisted and its `build_hasher`/`hash_one` are not `deterministic`), hashing pointers, `fn` pointers, `TypeId`, `ThreadId`, `Instant`/`SystemTime` and paths, paths (their syntax is the OS's), capacities, `size_of`. `HashMap::new` stays unlisted: in `deterministic` code, use a `BTreeMap` for a map you iterate, or sort what you collect from a `HashMap` and `assert(deterministic)` that leaf.
- "Every machine" means machines running the same build: the same source and toolchain, on 64-bit little-endian targets, on any CPU or OS. So results std leaves unspecified but computes the same way every time (`sort_unstable` among equal elements, which match `binary_search` finds) and results that depend on std's Unicode tables (`trim`, `to_lowercase`) count as `deterministic`. It also assumes the same build profile: with overflow checks on (debug builds) integer `+` panics on overflow, with them off (release builds) it wraps, so a debug and a release build can differ, and `debug_assert!` only checks in debug builds (the lint charges it `may_panic` in every profile). For the same behaviour in every profile, set `overflow-checks = true` in `[profile.release]`, or use `wrapping_*`, `checked_*` or `saturating_*`.
- **Pointer widths** (#72, provisional). "Every machine" is of the width of the target being checked, unless `dylint.toml` lists the pointer widths your replaying machines may have (a wasm32 client and a 64-bit server, say):

  ```toml
  [warrant_lint]
  pointer_widths = [32, 64]   # each 16, 32 or 64, listed once
  ```

  With more than one width listed, an `as` cast that gives a value existing at every width listed a different result at two of them is not `deterministic`, and is reported at the cast under `warrant_deterministic`: to `usize` or `isize` from a type that doesn't fit it at the narrowest width (`hash as usize` from a `u64`, `n as usize` from an `i32`, `x as isize` from a `u32` with 32 listed, a float), and between `usize` and `isize` (`3_000_000_000usize as isize` is negative on 32-bit and positive on 64-bit), a pointer's address counting as a `usize`. Not reported (#80): casts from `usize`, `isize` or a pointer to a fixed-width integer (`len as u32`, `k as u8`): Rust defines `as` between integers on the value, so the same `len` gives the same `u32` at every width, and machines can only disagree if `len` already did, which a cast into `usize` upstream is reported for. Nor are casts that keep every value at every width listed (`len as u64`, `n as usize` from a `u16`), casts of a constant that fits everywhere (`300u64 as usize`, `LIMIT as u32`), of a value reduced to fit before the cast (`(hash % len as u64) as usize`, `(hash & 0xffff) as usize`, and, with no run-time check for `implicit_panics` to charge (#79), `hash.checked_rem(len as u64).unwrap_or(0) as usize` or `hash % buckets` by a `NonZero` constant), and conversions that are not `as` casts (`usize::from(small)`, `usize::try_from(hash)`). It applies wherever `deterministic` is checked, in closures and in the local helpers a function follows (#66), but not in code the compiler evaluates. Where `implicit_panics` charges `division`, the help leads with the `checked_rem` form instead of `%`, so that it passes both settings; a `NonZero<u64>` parameter can hold any `u64` but 0, so a remainder by it is still reported. A cast too long to quote in the headline, or over several lines, is named by its types (``casts a `u64` to `usize` with `as`, which ...``). One width listed, or none, checks no cast. Other values that depend on the width are not checked: `usize::MAX`, `size_of`, parsing a `usize`, and arithmetic on `usize` that overflows on one width and not on another.

  ```text
  error: `slot` is declared `deterministic` but casts `hash as usize`, which keeps the low 32 bits of a `u64` on a 32-bit target and all 64 on a 64-bit one
    |
    |     hash as usize % len
    |     ^^^^^^^^^^^^^
    |
    = note: `pointer_widths = [32, 64]` in `dylint.toml` says `deterministic` code gives the same results on 32- and 64-bit targets, and `usize` and `isize` are as wide as a pointer, so a cast to them can depend on the target
    = help: reduce the value before the cast, so that every width listed holds it, as in `(hash % len as u64) as usize`; or convert it with `usize::try_from(hash)`, which returns an error where it does not fit instead of a value that depends on the width; or keep it in a fixed-width type
    = help: if `slot` really is deterministic, write `assert(deterministic)` instead of `deterministic`; nothing will check it
  ```
- **Floats are allowed.** Built-in float arithmetic, comparisons and `as` casts are not calls and are never checked: IEEE 754 fixes their results (a float cast to `usize` or `isize` aside, with `pointer_widths` listing more than one width). Float *methods* follow std's docs. Exactly specified ones are `deterministic`: `sqrt`, `mul_add`, `floor`, `ceil`, `round`, `trunc`, `fract`, `rem_euclid`, `abs`, `signum`, `copysign`, `to_bits`/`from_bits`, `total_cmp`, `is_nan` and the rest of the predicates, parsing and `to_string`. Not `deterministic`, because std says their "precision ... is non-deterministic. This means it varies by platform, Rust version, and can even differ within the same execution": `sin`, `cos`, `tan` and the inverse and hyperbolic functions, `exp`, `ln`, `log*`, `powi`, `powf`, `cbrt`, `hypot`, `to_degrees`, `to_radians` and others; nor are `max`, `min` and `clamp`, which may return either of `0.0` and `-0.0` (compare with `<` instead), except `clamp` with constant non-zero bounds, such as `x.clamp(0.25, 4.0)`. `clamp` with constant bounds in order (on floats or integers) can't panic, so it is not charged `may_panic` (provisional; the only such case). For maths that must be reproducible, use a software implementation such as the `libm` crate and say so in your `dylint.toml`, having checked the features you build it with don't switch to hardware instructions:

  ```toml
  [warrant_lint.claims]
  "libm::*" = "pure, deterministic"
  ```

```text
error: `step` is declared `deterministic` but calls `halve`, which is not
  |
  |     halve(x) + 1
  |     ^^^^^^^^
  |
  = note: `halve` is not declared `deterministic`, so it may give different results on different runs or machines
  = note: `pure` does not imply `deterministic`: a `pure` function may read memory another thread changes, such as an atomic, or depend on the order a `HashMap` iterates in, which differs between runs
  = help: if `halve` always gives the same result for the same arguments, declare it `deterministic` (or `assert(deterministic)` if what it calls can't show it)
  = help: if `step` really is deterministic, write `assert(deterministic)` instead of `deterministic`; nothing will check it
```

What it does **not** catch yet, so a test that runs the same input on two machines and compares hashes is still needed (the lint narrows where that test can fail; it doesn't replace it):

- built-in arithmetic on floats (`a * b` is not a call, so nothing sees it), and NaN: std doesn't fix the sign or payload of a NaN an operation returns, so code that reads a NaN's bits (`to_bits`, `is_sign_negative`) can differ between runs. A crate that keeps to integers can close this with Clippy (#58): `disallowed-types = ["f32", "f64"]` in its `clippy.toml`, and `float_arithmetic = "deny"` and `disallowed_types = "deny"` under `[lints.clippy]` in its `Cargo.toml`, make every float type, cast to a float and float operation an error. Clippy reads the first `clippy.toml` it finds from the package's directory upwards, so put it in that crate's directory to apply it to that crate alone;
- 32-bit x86 without SSE2, which computes floats with extra precision, and `usize`/`isize`, which have different widths on 32- and 64-bit targets: unless `pointer_widths` lists the widths (above), no cast is checked for it, and with it, `usize::MAX`, `size_of` and overflow that depends on the width still are not;
- `unsafe` code (reading a pointer's address, say), and the address a pointer cast to an integer gives (with `pointer_widths`, the cast is checked as a cast of a `usize`, for its width only);
- calls through `dyn` or a generic, which are checked against the trait method's claim plus what the impls the lint can see at the call bring, and std's or other crates' impls of a trait whose table entry says `deterministic`, which the entry vouches for (comparing paths through `PartialEq`, say, which follows the OS's path syntax);
- a `HashMap` iterated inside std with no call to see (one passed itself or by reference to a function that takes `impl IntoIterator`, such as `vec.extend(&map)` or `zip(&map)`, is caught);
- `?` converts errors through `From::from`, which is checked through `From`'s table entry and your own `From` impls reached through it;
- a table entry is an assertion: nothing checks the code it names.

Provisional (#14, #15).

### Traits, closures and other indirect calls

- **Traits.** A call through a trait (`store.put(id)` on a `&dyn Store`, an `impl Store` or a `T: Store`, or `x.clone()`) is checked against the claim on the trait method. Where that claim comes from matters (provisional, #16):
  - *A `#[warrant]` on the trait method* is a contract, and every impl of it in your crate is held to it. An impl method with its own `#[warrant]` must claim no more (no extra effects; no effects at all under `pure`; safe to retry under `idempotent`, which `assert(idempotent)` also is; `deterministic`, checked or asserted, under `deterministic`). An impl method without one is checked as if it carried the trait method's claim. A trait method's `assert(idempotent)` or `assert(deterministic)` covers its own default body only.
  - *A table entry*, for a trait from another crate (`std::iter::Iterator::next` is `pure, deterministic`), is only an assumption about impls the lint can't see. Your impl may say what it really does (`#[warrant(effects(fs))] fn next`), and code that uses it is charged with that: a `for` loop over it, `lines.count()`, `.map(..).collect()`, `to_string()` and `format!` on a `Display`, a generic function of yours given it, converting it to `dyn Iterator`, and the same for an impl from another crate of your workspace. Generic code reaches the impl through its bounds however they are written, a higher-ranked bound included: `serde_json::from_value::<T>` (`T: DeserializeOwned`, a blanket impl over `T: for<'de> Deserialize<'de>`) reaches `T`'s `Deserialize` as `from_str` does (#88). An impl without a `#[warrant]` is checked quietly against the entry, following its calls into your crate's own functions that have no claims either (so a `Default` that calls a `new` which only builds a struct keeps to it, and a `Drop` that calls a `halt` helper that shuts a socket is told "here it calls `halt`, which calls `std::net::TcpStream::shutdown`, which has effect `network`"; #54): if it keeps to it, nothing is said; if it has an effect the entry does not allow or makes an unknown call, it gets one `warrant_impl_exceeds_default` warning, and code with a claim in the same crate that reaches it is told the call is unknown (an error under `pure`). When all it does beyond the entry is calls whose claims are unknown (a function value, a function of another crate with no claims), the warning says it *may* do more. Functions with claims follow such calls the same way (#66, above). Crates that depend on yours never check the impl's body and assume the entry, so in `cargo dylint` the warning is the only place this shows, and it comes even in a crate with no claims; [`cargo warrant check`](#checking-in-ci) joins what each crate of your workspace found and reports the functions with claims in other crates that rely on such an impl (#50). There, if no crate with claims uses the type, `#![allow(unknown_lints, warrant_impl_exceeds_default)]` at the crate root silences it, with no dependency on Warrant (#34). An impl, derived or written by hand, that only falls short of a property (a `Display` that prints a path is not `deterministic`) gets no warning and stays usable in `pure` code: the error is where the property is claimed, with a note saying why (provisional, #22).
  - When the impl a call reaches is known (`order.clone()` on your own `Order`), the impl's own `#[warrant]`, if it has one, is used instead of the trait method's.
- **Operators.** `a + b`, `a += b`, `-a`, `!a`, `a == b`, `a < b` and `v[i]` (read, or written through `IndexMut`) on a type that overloads them are calls to `Add::add` and the rest, and are checked like any call. So are the `Deref::deref` and `DerefMut::deref_mut` calls rustc inserts with no `*` for auto-deref (`wrapper.len()`, `wrapper.field`) and deref coercion (`&wrapper` passed as a `&Target`): a `deref` that claims `effects(fs)` is charged at each (provisional, #22). The `std::ops` arithmetic traits are `pure, deterministic` in the built-in table, and your impls of them are treated like any impl of a table entry. `Index` is listed only for std's types: indexing your own type is unknown until its `index` has a `#[warrant]`, so an `Index` impl that panics on a missing key can say `effects(may_panic)`.
- **I/O streams** (provisional, #22 follow-up). `Read`, `Write`, `BufRead` and `Seek` methods are listed apart from the stream they are called on (no effects, `deterministic`), and the stream is answered for like a callback. On a known type the call gets the type's effects (`file.read_to_string(..)` is `fs`, a `TcpStream` `network`, `stdout().lock()` `console`). A wrapper (`BufReader<R>`, `BufWriter<W>`, `Take`, `Chain`, `Box<R>`, `&mut R`) is charged with its inner stream's effects, so `for line in BufReader::new(file).lines()` is `fs`, reported once, at the loop. A function that takes a generic, `impl Read` or `&mut dyn Write` stream claims what it does apart from it (the [snapshot](#a-snapshot-of-every-claim) says ``apart from `r` ``); its caller is charged where it passes a `File` (or converts one to `dyn`). The same goes for a struct generic over its stream (`Writer<W>`), and a `Box<dyn Write>` field is charged where a stream is converted into it. Your own `impl Write for Logger` can say `#[warrant(effects(fs))]`, and its users are charged. A stream type from another crate that reads or writes by itself and has no table entry is unknown, with the `dylint.toml` keys to add. Pipes (`std::io::pipe`, `PipeReader`, `PipeWriter`) are unknown on purpose (#78): the other end may be a child process (`process`) or this one (`pure`), and the type doesn't say which. If all of yours lead to child processes, say so: `"std::io::pipe" = "effects(process)"`, `"std::io::PipeWriter::*" = "effects(process)"`, and `"std::io::PipeWriter::drop" = "effects(process)"` for closing it (the `::*` key doesn't cover the destructor).
- **Closures.** A closure written in a function, whether called there or passed on (`ids.iter().for_each(|id| save(*id))`), counts as part of that function.
- **Callbacks** (provisional, #22). A function with a claim may call a function value it was handed as one of its own parameters (`fn with_db<F: FnOnce(&Db) -> T>(f: F)`, `impl Fn`, `&dyn Fn`, `Box<dyn Fn>`, a `fn` pointer), directly, through a borrow, after `let g = f;`, or from a closure it writes: its claim means what it does *apart from* the callbacks it is given (the [snapshot](#a-snapshot-of-every-claim) says ``apart from `f` ``) (`deterministic`: given callbacks that are; `idempotent`: given callbacks safe to retry). Whoever passes a callback to a function with a claim (yours, another crate's, or std's) answers for it where it is passed: a closure is checked where it is written, a named function as if it were called at the argument (so a `deterministic` caller passing a non-`deterministic` function gets an error there), and a parameter handed on is the caller's caller's. A caller with no claim is not checked, so it may hand an effectful callback to a `pure` helper; it has promised nothing.
- **A choice of named functions** (provisional, #22). `(if c { canonicalize } else { resolve_path })(path)`, or a call through a local bound once to such a choice or to one function, is checked as a call to each candidate; candidates with the same problem are one diagnostic naming them all.
- **Function values.** Any other call whose target can't be named (a function pointer, `dyn Fn` or closure read from a struct field, `(self.hook)(x)`, returned by another function, or bound by a pattern such as a closure's parameter) is reported as unknown: an error under `pure`, `idempotent` or `deterministic`, a warning otherwise. So is such a value passed to a function with a claim.
- **`async`.** Calls in an `async fn` or `async` block count against the function they are written in. Awaiting a future returned by an `async fn` or a function returning `impl Future` is checked at the call that made it; awaiting any other future (a generic `F: Future`, a `Pin<Box<dyn Future>>`, a named future type such as `std::future::Ready`) is reported as unknown unless its type's `poll` has claims. The diagnostic says which call made the future, and for a future type from another crate gives the table key to add, `"std::future::Ready::poll"`, with a line for the type's module where one is safe (#65).
- **FFI.** A call to a function in an `extern` block is unknown unless it carries a `#[warrant]`, which it can.
- **Destructors** (provisional). Where a value is dropped (end of scope, overwritten, handed by value to code that neither returns nor stores it, or boxed as `dyn`), the function that drops it is charged with what its destructors do: your `Drop` impl's `#[warrant]`, or `fs` for a `File`, a `ReadDir` or a `DirEntry`, `network` for a socket, `process` for a child or its pipes, and a `BufWriter`'s or `LineWriter`'s flush through its inner stream. A handle that doesn't say what it is (`OwnedFd`, Windows's `OwnedHandle`, a `std::io::pipe` end) is unknown where dropped, never `pure`; convert it into the type it is (`File::from(fd)`) first. A handle moved into a `Stdio` is charged where the `Stdio` is made (#78): `Stdio::from(file)`, `file.into()` and `cmd.stdout(file)` are `fs`, a child's pipe `process`, an `io::Stdout` `pure` (it closes nothing), and a bare handle or a pipe's end unknown; `Stdio::piped()`, `null()` and `inherit()` are `pure`. An unannotated `Drop` impl that does more than `pure, deterministic` gets a warning and is unknown where dropped.
- **Not checked** (each with why; [`docs/DESIGN.md`](docs/DESIGN.md) has the full list):
  - the bodies of the functions you call, only their claims, because the check is modular and claims cross crates as markers;
  - function values (pointers, `dyn Fn`, closures in fields), which are reported as unknown, because the lint does not track what a value can hold; one read from a `const` or `static` table (`CURVES[kind](x)`) says so, and the help is to call each function by name in a `match` (#73);
  - other crates' unannotated impls of a trait with a table entry, which the entry vouches for, because a dependency's bodies are not re-checked (its own build warns, and for crates of your workspace [`cargo warrant check`](#checking-in-ci) reports the callers that rely on it; dependencies outside it stay vouched for);
  - destructors run through a `dyn` made in unclaimed code, inside std through a `&mut` (`vec.clear()`), or in generic code, because the lint can't see the type being dropped there, and a handle moved into a `Stdio` is charged where the `Stdio` is made, not where it is closed, when the `Stdio` or its `Command` is dropped, because `Stdio::piped()` would be charged the same (#64, #78);
  - preconditions: a callee's `may_panic` stays even when your arguments rule the panic out, because the table states the worst case; `clamp` with bounds that are constant expressions in order (`clamp(0, ONE / 2)`, `clamp(i32::MIN as i64, i32::MAX as i64)`, `clamp(i128::from(i64::MIN), i128::from(i64::MAX))`: `From`/`Into` between integers are the only calls followed), `swap` on an array with indices in range (constants, `x % LEN`, `x & (LEN - 1)`) and `copy_from_slice`/`clone_from_slice` between arrays of the same known length are the only exceptions, besides the families decided by folding or by an argument's type (a constant divisor, #74; an index of `0` or a range with one bound, #83), and the list is closed (#47): whether a call can panic is a property of values, for a verifier to prove (Flux, chosen in #47: warrant-lint reads its [proofs](#proofs-from-flux) since M3c-2), so `pure` code rewrites such a call (`*dst = *src`, `get`, `wrapping_*`) or declares `effects(may_panic)`;
  - a `[warrant_lint.default]` module compiled out by `cfg`, which is reported as a typo, because the lint sees only the build it runs in.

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

Platforms: Linux works, and so does WSL on Windows. `rustup` resolves the pinned nightly for the host's default target triple (`nightly-2026-10-01-x86_64-pc-windows-msvc` on a default Windows install), and Dylint links the lint with `dylint-link`, which on Windows supports only the MSVC toolchain (it stops with "Only the MSVC toolchain is supported on Windows") and has to find MSVC's `link.exe`. So natively on Windows you need a working MSVC linker: Visual Studio Build Tools with the Windows SDK. With the MSVC tools but no Windows SDK, linking fails with "Could not find the MSVC Linker"; a GNU (`windows-gnu`) toolchain is not an alternative. Dylint builds the lint under `dylint/` in the target directory that `cargo metadata` reports, so `CARGO_TARGET_DIR` moves that build too.

`warrant_effects`, `warrant_idempotent`, `warrant_deterministic` and `warrant_unverified` are deny by default, so a violation in a library crate stops `cargo` before it checks the crates that depend on it. Fix the dependency first, as you would a type error.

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

### A default claim for a whole crate or module

For a crate that must be `deterministic` throughout (a game's simulation, say), annotating every function is noise, and a function written without the attribute escapes: nothing checks it unless something with a claim calls it. Give the crate, or a module, a default in `dylint.toml` instead (provisional, #23):

```toml
[warrant_lint.default]
"sim" = "pure, deterministic"   # the crate `sim` and every module in it
"sim::render" = "pure"          # a more specific default wins
```

- Every function, method and trait impl method in a covered module that has no `#[warrant]` of its own is checked exactly as if it carried the default, and calls to it see that claim. A key is a crate's name, as rustc spells it (`my_game`, with an underscore), or a path to a module in it, never with `::*`. The value is a claim in the attribute's grammar; `assert(...)` is rejected, since a default is always checked.
- **Exceptions are explicit**: a function's own `#[warrant(...)]` always wins, weaker (`#[warrant(effects(console))] fn debug_dump`) or stronger. An error from the default says where it came from and how to make one:

  ```text
  error: `world::wobble` is held to `deterministic` by default but calls `f64::sin`, which is not
    = note: `world::wobble` has no `#[warrant]`, so it is checked against the default for `sim` in `dylint.toml`: `pure, deterministic`
    = help: to make an exception, give `world::wobble` its own `#[warrant(...)]`
  ```
- **Across crates**: every crate in the workspace reads the same `dylint.toml`, so code in `app` that calls `sim::step` sees the default, which `sim::step`'s body was checked against when `sim` was linted. `[warrant_lint.claims]` entries don't apply to functions a default covers, in any crate (they are for code you can't annotate).
- **Traits**: a hand-written impl in a covered module is held to the default, with errors (an `impl Display` that formats is not `deterministic`). If the trait method has its own `#[warrant]`, impls are held to that instead, as before. A trait in a covered module with no `#[warrant]` has the default as its contract, for its impls in every crate.
- **Derives are exempt**: `#[derive(...)]` output (std's or another crate's) can't carry a `#[warrant]`, and a derived `Debug` is never `deterministic`, so derived impls keep the rules for unannotated impls above. Code that calls them is still checked: `format!("{p:?}")` in a covered function is an error there.
- Not covered: functions in `extern` blocks, `const`/`static` items, and build scripts. `main` and `const fn` are functions like any other, except that the body of a `const fn` that only ever runs at compile time is not read (#76, under *Can't panic*). A `--tests` build checks nothing against a default (the normal build checks every covered function), so tests and `#[cfg(test)]` code are not held to it.
- **Typos are reported** (provisional): a key that names no module of its crate (`"sim::wrold"`), or a crate that is neither in the workspace nor a dependency (`"smi"`), gets a `warrant_unmatched_default` warning, since it covers nothing. `cargo warrant check` decides this from the workspace as it is now; a plain `cargo dylint` run may repeat a warning cargo had cached, or miss one, after a crate or a binary was added or removed (#126). When a key starts with a package's name and its library has another (`[lib] name`), the help names the library. The lint asks cargo for the workspace's targets (`cargo metadata --offline`), so a key for a module of a package's binary is not mistaken for a typo in its library's build. A module compiled out by `cfg` is not seen; allow the lint in that crate's root if that is why.
- The [snapshot](#a-snapshot-of-every-claim) lists each default that covers the crate in its header, and every function the default covers as a line of its own, marked ``# default `sim` `` (#26). So a function that joins or leaves the checked surface, by being added, renamed, removed or moved out of a covered module, shows up in the snapshot's diff, and an exception shows up as a line losing its default mark. An exception made with `allow` or `expect` instead shows up too, as a mark on the line (#41).

## Declaring effects for code you don't own

Functions in other crates can't carry your `#[warrant]` attributes. Declare their claims in a `dylint.toml` at your workspace root, in the same syntax as the attribute:

```toml
[warrant_lint.claims]
"store::legacy::*" = "effects(db_read)"
"std::collections::HashMap::new" = "pure"
"std::fs::read_to_string" = "idempotent, effects(fs)"
```

- A key is a path, or a path ending in `::*` for everything below it. The most specific key wins: an exact path beats a prefix, and a longer prefix beats a shorter one.
- A trait method called on a type from another crate has two keys, the type's (`i64::clamp`) and the trait's (`std::cmp::Ord::clamp`). An exact entry for the type's key decides alone. Otherwise the call keeps to every entry that matches: it has the effects of each and only the properties all of them give. So `"i64::*" = "pure, deterministic"` does not hide `Ord::clamp`'s `may_panic`, and a trait's entry does not hide a type's `effects(env)`. To give one method on one type its own claims, write its exact type-qualified key.
- A method of one impl of a generic trait has a key of its own (#78, provisional), for where the impls differ: `"<std::process::Stdio as std::convert::From<std::io::PipeWriter>>::from" = "effects(process)"`. The trait's arguments are written in full, as the diagnostic prints them (`std::vec::Vec<u8>`, `&str`, `(u8, u8)`); the key is exact and decides alone. `file.into()` is keyed as the `From` impl it calls.
- Your entries are layered over the built-in table. An entry with the same key replaces the built-in one; above, `HashMap::new` fills a gap the built-in table leaves on purpose, and `std::fs::read_to_string` replaces the claim it would get from the built-in `"std::fs::*" = "effects(fs)"`. [`cargo warrant diff`](#contract-diff) reports every entry added or changed (#71): one that claims more than the built-in entry for its key, as `read_to_string`'s `idempotent` does, overrides what Warrant knows and is voided; one that fills a gap, as `HashMap::new`'s does, is a weakened warrant.
- Write paths the way the unknown-callee diagnostic prints them: public paths without generic arguments (`std::vec::Vec::new`, not `alloc::vec::Vec::<T>::new`), trait methods under the trait (`std::clone::Clone::clone`), methods on primitives under the primitive (`str::trim`).
- A crate that re-exports another's items, as `serde` re-exports the traits `serde_core` defines, can be named in your keys (#87, provisional): `"serde::*"` covers `serde_core::de::Deserialize` even in a crate that depends only on `serde_json`, where rustc names the trait by `serde_core`, as long as the build has `serde` (a derive pulls it in). An item outside the standard library is keyed by the path rustc prints unless no entry mentions that path and one mentions another public path to it, in its defining crate or in a crate one of your entries names; then by that path.
- `#[warrant]` on the function itself always wins, and the table does not apply to functions you wrote in the crate being checked: annotate them instead (an entry that matches one is ignored, and the unknown-callee error says so). The one exception (provisional, #22): a function a macro from *another* crate generated in yours (a derive's or attribute macro's accessor methods), which can't carry a `#[warrant]`, may be given claims by an entry keyed with your crate's name, `"app::receipt::Heading::label" = "pure"`, as the diagnostic prints it. Such an entry is an unchecked assertion about generated code. Your other crates in the same workspace count as "other crates". A function of your workspace that an entry covers, generated in the crate or called from another, gets a line in the [snapshot](#a-snapshot-of-every-claim), marked `table` (#52).
- A malformed entry is a compile error that names it.
- An entry is never checked against the code it describes, so every entry is asserted already: write `idempotent`, not `assert(idempotent)`, which is rejected (likewise `deterministic`).
- A `pure` entry does not make a function `deterministic`; say both: `"fixed::*" = "pure, deterministic"`.

`cargo dylint` picks up `dylint.toml` by itself; there is nothing to pass on the command line. When a claim from a table breaks a caller's claim, the error names the entry:

```text
error: `receipt::receipt_sku` is declared `pure` but calls `store::legacy::sku`, which has effect `db_read`
  |
  = note: the claims on `store::legacy::sku` come from `dylint.toml`: `"store::legacy::*" = "effects(db_read)"`
```

### Describing an async runtime

An async runtime is a crate you don't own, so its calls are unknown callees until the table describes them: each call is reported twice, once where it is made and once where the future it returns is awaited. This is the recipe for tokio (#60); another runtime is described the same way.

1. Say where the I/O lives: a default on the crate that does it, `"net" = "effects(network)"` under `[warrant_lint.default]`, or `#[warrant(effects(network))]` on each of its functions. The snapshot then shows where I/O is allowed, and the crate's trait impls take the claim too.
2. Describe the runtime the way the built-in table describes std's I/O traits: the stream types carry the effect, and the I/O traits and their helpers are `pure, deterministic`, so the real stream is charged where it is passed (a `TcpStream` given to a function generic over `AsyncWrite` is `network` there).

   ```toml
   [warrant_lint.claims]
   "tokio::net::*" = "effects(network)"
   "tokio::io::AsyncRead::*" = "pure, deterministic"      # likewise AsyncWrite, AsyncBufRead
   "tokio::io::AsyncReadExt::*" = "pure, deterministic"   # likewise AsyncWriteExt, AsyncBufReadExt
   "tokio::io::util::*" = "pure, deterministic"           # the futures those return
   "tokio::io::BufReader::*" = "pure, deterministic"
   "tokio::time::*" = "effects(clock)"
   "tokio::spawn" = "effects(may_panic)"
   ```

On a workspace using tokio 1.54 this accepted every honest call and still caught every function that claimed `pure` falsely: writes, generic writers, `BufReader`, `sleep`, and an unannotated `AsyncRead` impl. What it does not list stays unknown, so the lint tells you what is missing: `tokio::io::stdout`, for one, wants `"tokio::io::stdout" = "effects(console)"`, as std's has. **Untested**: entries for the runtime itself, `tokio::runtime::*` and what `#[tokio::main]` expands to; read what the lint reports for them before writing any.

Don't write `"tokio::*" = "effects(network)"`. It silences everything, but it says `network` where tokio reads the clock, prints, touches files or starts processes, so `clock`, `console`, `fs` and `process` go unseen.

## A snapshot of every claim

A claim that gets wider (`pure` becoming `effects(fs, network)`, `idempotent` becoming `assert(idempotent)`) still builds green, and the change is one token in a code diff. To make every claim change show up in one reviewable place, turn on the snapshot in the same `dylint.toml`:

```toml
[warrant_lint]
snapshot = "warrant"   # a directory, relative to the workspace root
```

Each run of `cargo dylint` then writes one file per crate, `warrant/<crate>.lib.claims` or `warrant/<crate>.bin.claims`, listing every function in that crate with a `#[warrant]`, a default claim or a claims-table entry (private ones, trait methods and impl methods included), one line each, sorted, in the attribute's own syntax. Commit the files like `Cargo.lock`:

```text
# warrant claims v10: crate `store` (lib). Written by warrant-lint; do not edit.
<cart::Cart as std::default::Default>::default = pure
<units::Cents as std::convert::From<u32>>::from = deterministic, pure
<units::Prices as std::iter::Iterator>::next = deterministic, pure
cart::Cart::add = pure
db::export_prices = assert(idempotent), effects(fs)
db::set_price = idempotent, effects(db_write)
legacy::sku = effects(db_read)  # table
orders::Notifier::notify = effects(network)  # trait
units::Prices::over = deterministic, pure
units::Qty::<u8>::small = deterministic, pure
```

Paths name the function without the details that can change while it stays the same function (#21). Lifetimes are never printed, and a type's or trait's generic arguments only when one of them is more than a parameter of the impl, with those parameters written `_`: `impl<'a> Prices<'a>` and `impl Prices<'_>` both give `units::Prices::over`, while `impl From<u32> for Cents` and `impl From<u64> for Cents`, or `impl Qty<u8>` and `impl Qty<u16>`, print apart. So adding a lifetime parameter or renaming one changes no line. Diagnostics name your functions the same way (#29), so a name copied from an error can be searched for in the snapshot; one from another crate of yours starts with that crate's name (`store::units::Prices::over`). There are no line numbers, file names or timestamps, so moving code around changes nothing, and changing one claim changes one line. The file is written even when the crate fails the lint (but not when it fails to compile, since the lint does not run then), and only when its text changes. It records what is claimed, not whether it holds: a crate that fails the lint fails the build and CI, so a committed snapshot comes from a passing run (#35). A crate with no claims has no file. Off by default. Provisional (#13).

In CI, check that the committed snapshot is current with [`cargo warrant check`](#checking-in-ci). A reviewer reads the snapshot's diff instead of hunting for `#[warrant]` changes in the code diff.

A crate covered by a [default](#a-default-claim-for-a-whole-crate-or-module) lists it after the first line, and every function the default covers has a line like any other, sorted with the rest, ending in ``  # default `module` `` to name the default its claims come from (#26). A function with its own `#[warrant]` (an exception) has a line without the default mark. Functions a default does not cover (derived trait impls, impl methods held to their trait method's `#[warrant]`) have no line, as before (but see silenced findings, below):

```text
# warrant claims v10: crate `sim` (lib). Written by warrant-lint; do not edit.
# default `sim` = deterministic, pure
# default `sim::render` = pure
Rule::apply = deterministic, pure  # trait, default `sim`
advance = deterministic, pure  # default `sim`
apply_with = deterministic, pure  # default `sim`, apart from `rule`, `settle`
read_byte = deterministic, pure  # default `sim`, apart from `r`
render::sway = pure  # default `sim::render`
step = deterministic, pure  # default `sim`
sway_all = deterministic, pure  # default `sim`, expect(warrant_deterministic)
tick = deterministic, pure  # default `sim`, allow(warrant_effects)
trace = effects(console)
```

So moving a function out of a covered module, which silently stops it being checked, removes its line.

A finding against a function's claims that an `allow` or `expect` silences (on the function, on a statement in it, its module, its crate or the command line) passes the build, so the snapshot says so on the function's line, whether its claims are its own `#[warrant]` or a default (#41): ``tick = deterministic, pure  # default `sim`, allow(warrant_effects)``, ``taxed_note = pure  # expect(warrant_effects, warrant_unverified)``. The lints counted are the ones whose findings mean the claims may not hold: `warrant_effects`, `warrant_unverified`, `warrant_unknown_callee`, `warrant_idempotent` and `warrant_deterministic`, including a trait impl method's claim beyond its trait method's, which marks the impl's line. A trait impl method with no `#[warrant]` of its own, held to its trait method's, has no line, unless such a finding in it was silenced: then it gets one, with the claims it is held to (#45), ``<mailer::Beeper as store::orders::Notifier>::notify = effects(network)  # allow(warrant_effects)``.

A finding of the same lints reported as a **warning** passes the build too, so it is marked the same way, in a third list, `warn(...)` (#61): ``quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee)``. That is the default for `warrant_unknown_callee`, the report of a call whose claims are unknown under `effects(...)` alone (`fixtures/shop`'s `quote_with_tax` calls `store::pricing::sales_tax`, which has no claims), and it happens to any of these lints a project lowers to warn (`#[warn(warrant_effects)]`, `-W`): ``<mailer::Buzzer as store::orders::Notifier>::notify = effects(network)  # warn(warrant_effects)``. A finding at deny level (`-D warnings` included) fails the build and needs no mark.

A function that calls through a stream or a callback it is handed (above, *I/O streams* and *Callbacks*) claims what it does apart from it, which its callers answer for; read cold, `read_byte = deterministic, pure` would say that a function reading a socket is `pure`. So its line names those parameters, in declaration order (#36): ``read_byte = deterministic, pure  # default `sim`, apart from `r` ``, ``pricing::each_line_price = deterministic, pure  # apart from `f` ``. Only parameters the body calls through, or hands to a function with a claim, count, and only callbacks (`fn` pointers, `Fn*` bounds) and streams with an unknown type (`Read`, `Write`, `BufRead`, `Seek` bounds or `dyn`); a `fmt::Formatter` or a `Hasher`, which every `Display` or `Hash` impl is handed, does not.

A trait method's declaration is marked `trait` (#48), ``orders::Notifier::notify = effects(network)  # trait``: its claims are both what callers through the trait may rely on and what every impl must keep to, so a [contract diff](#contract-diff) reads a change to them in both directions. An impl's own line (`<mailer::Pager as store::orders::Notifier>::notify`) is not marked.

A function with no `#[warrant]` and no default whose claims come from a [claims-table entry](#declaring-effects-for-code-you-dont-own) that names it has a line marked `table` (#52): ``legacy::sku = effects(db_read)  # table``, ``receipt::Heading::label = pure  # table``. Callers are checked against the entry, but nothing checks the function's body against it, and the mark says so; without the line, a change to the entry in `dylint.toml` would show nowhere in the snapshot. That is a function a macro from another crate generated in yours, or a function of a library crate that your other crates can call (`legacy::sku` is public; `fixtures/shop`'s private `legacy::width`, which the same `"store::legacy::*"` entry matches, gets no line, since nothing outside `store` can call it, and inside `store` the table does not apply). Trait impl methods get no `table` line, since their calls are keyed by the trait method, and neither do functions of std or your dependencies: their entries are reviewed in `dylint.toml` itself.

A line's marks follow two spaces and `#`, separated by `, `, in a fixed order: `trait`, then where the claims come from, `table` or ``default `module` `` (never both), then ``apart from `name`, ... ``, then ``by(flux[kinds])`` or ``by(flux[kinds], requires)``, as in `by(flux[may_panic, overflow])` ([proofs](#proofs-from-flux)), then `allow(...)`, then `expect(...)`, then `warn(...)`, each list of lints sorted. To read a line back, split it at the first `  # `, then split what precedes that at its last ` = `. The format went from `v2` to `v3` when default lines were added (#23), from `v3` to `v4` when covered functions got lines (#26), to `v5` when lines got marks besides the default (#36, #41), to `v6` with the `trait` mark (#48), to `v7` with the `table` lines (#52), to `v8` with the `warn` mark (#61), to `v9` with the `by(..)` mark (M3c), and to `v10` with the kinds in it (#120); each time every file's first line changed once, and the lint rewrites an old file the next time it checks the crate.

Known limits: cargo does not recheck a crate that has not changed, so `cargo dylint` rewrites a deleted or hand-edited snapshot file only the next time that crate is checked (`touch` a source file, or start clean), and a crate removed from the workspace leaves its file behind (`cargo warrant check` reports all three); the snapshot reflects the features and targets `cargo dylint` checked (`--tests` builds are skipped, so claims in `#[cfg(test)]` code are not listed); two binaries with the same name in different packages would share one file. If two functions in one crate print the same path (two `fn inner` in different blocks of one function, or two impls that differ only in lifetimes, such as `impl Tr for fn(&u8)` beside `impl<'a> Tr for fn(&'a u8)`), both lines are written and the lint warns that they can't be told apart.

[`fixtures/shop/`](fixtures/shop/) is a small two-crate workspace wired up this way (with path dependencies instead of git), including a claim checked across the crate boundary, a `deterministic` function called from a `deterministic` one in another crate, an asserted `idempotent` called from another crate, an iterator whose `next` claims `effects(fs)` iterated from another crate, types whose snapshot lines show how paths are printed (a lifetime parameter, generic impls), a `dylint.toml` entry, an entry for a method a proc-macro derive generates in `app` (the `labels` crate), a function passed to another crate's higher-order function, `allow`, `expect` and warnings that the snapshot marks, an unknown callee from another crate, which is an error in a `pure` function and a warning in one with only `effects(...)`, a crate (`sim`) checked against a default claim and called from `app`, and its committed claims snapshot in [`fixtures/shop/warrant/`](fixtures/shop/warrant/).

## Contract diff

The snapshot shows every claim change as a changed line, but a reviewer still has to work out what each one means for the code that relies on it. `cargo warrant diff` does that (#48, provisional): it compares the committed snapshot files of two git revisions and sorts each changed line by what it means for callers.

```sh
cargo install --path cargo-warrant      # from a checkout of this repository
cargo warrant --version                 # the commit it was built from
cargo warrant diff main                 # main against the working tree
cargo warrant diff main HEAD            # or two revisions
```

```text
sim (lib)
  voided:
    default `sim` = deterministic, pure -> pure  (11 functions; 1 is a trait method)
      property removed: deterministic
store (lib)
  voided:
    orders::Notifier::notify = effects(network) -> effects(console, network)  # trait
      effect added: console (callers through the trait)
    pricing::quote = effects(db_read) -> effects(db_read, network)
      effect added: network
  warrant weakened:
    db::set_price = idempotent, effects(db_write) -> assert(idempotent), effects(db_write)
      idempotent: checked -> asserted
  coverage:
    added: cart::Cart::clear = pure
```

- **voided**: callers that rely on the claim break. An effect added, a property removed (`pure` and `deterministic` each imply `idempotent`, so `idempotent, effects(fs)` becoming `pure` removes nothing), a lint newly silenced with `allow` or `expect` or left at warn level (`warn(...)`, so an `effects(...)` function that gains a call whose claims are unknown is voided), a parameter added to `apart from`, a default removed, lines that can't be told apart, or a `dylint.toml` entry that claims more than the built-in table does for its key (below). A trait method's declaration (marked `trait`) is voided both ways: widening it breaks callers through the trait, narrowing it breaks implementors.
- **warrant weakened**: a property went from checked to asserted, a line's claims now come from a claims-table entry (marked `table`) rather than its own `#[warrant]` or a default, which were checked against the body (M3a, #61), or a `dylint.toml` entry was added or claims more (below). Callers see the same claim, but nothing proves it any more.
- **strengthened**: the reverse of a voiding or weakening change: a property going from asserted to checked, a line's claims no longer from a claims-table entry.
- **coverage**: a line, a default or a crate's file added or removed (a `table` line included), or a covered function turned exception or the reverse.

A line marked `table` is compared like any other, so widening an entry in `dylint.toml` (`"store::legacy::*" = "effects(db_read, network)"`) voids the lines it gives claims to.

Changes to `dylint.toml` itself come first, under a `dylint.toml` heading (#71): `[warrant_lint] implicit_panics` (above; with the table, each entry on its own, #113: an entry narrowed, or one added that charges its modules less than they were, voids the lines it is the longest key for, counted by crate file, and one widened strengthens them; a snapshot line's module is read from its path, an impl's method's from its type's), `[warrant_lint] pointer_widths` (#72: a width dropped, or the key removed after listing more than one, voids the lines that check `deterministic`, counted by crate file; a width added strengthens them), and the `[warrant_lint.claims]` and `[warrant_lint.default]` entries that no line shows (entries for std and other crates' functions, defaults for crates with no snapshot file; an entry that gives a `table` line, or a default for a crate of the workspace, shows through its lines). Nothing checks an entry, so one added, or changed to claim more, is **warrant weakened**, and one removed, or claiming less, **strengthened**. An entry that claims more than the built-in table's entry for its key (the most specific built-in entry that matches it, with the implicit panics layered on when `implicit_panics = "charge"`) is **voided**: it overrides something Warrant decided, which is silencing, not asserting.

```text
dylint.toml
  voided:
    added: [warrant_lint.claims] "std::collections::HashMap::values" = "deterministic, pure"
      overrides the built-in table's "std::collections::HashMap::values" = "pure"
      beyond the built-in entry: property added: deterministic
  warrant weakened:
    added: [warrant_lint.claims] "std::collections::HashMap::new" = "deterministic, pure"
```

Each changed line is listed once, under the most severe class among its changes, with one indented line per change. A changed default is listed once, with how many functions carry it; its covered lines are not listed again unless they changed otherwise. The same path at both revisions is the same function, and a rename is a removed line and an added one. The output depends only on the files compared.

Run it anywhere in the workspace. It reads each revision's files with `git`, from the directory that revision's own `dylint.toml` names (`--dir` overrides it), and builds nothing, so it needs neither the nightly nor `cargo dylint`; the working tree's files are as fresh as your last `cargo dylint` run. It reads the current snapshot format, v10, and those from v5 on: v5, from before the `trait` mark, so a diff across that bump reports nothing; v6, from before the `table` lines, which a diff against v7 or later lists as added, with a note saying why; and v7, from before the `warn` mark, whose lines take their `warn` marks from the other side's, so that bump reports nothing either, with a note that a warning first left in the same change is not seen; v8, from before the `by(..)` mark; and v9, whose `by(..)` marks do not say which kinds of panic the proofs discharged and take them from the other side's, less those not charged on their own side, so that bump reports nothing either, with a note of what is not seen. The exit status is 0 when nothing is voided, 1 when something is, and 2 when the diff could not be made (a bad revision, a file it can't read, an entry in `dylint.toml` the lint would reject), so it can gate a merge; a deliberate widening is accepted by the reviewer who lets it through. For this and every other subcommand, it is the same when the output is cut short (`| head -1` or `2>&1 | head -1`, under `pipefail`).

`--fail-on weakened` (#71) exits 1 when a warrant is weakened, too: a property asserted where it was checked, a line's claims moved to a claims-table entry, a `dylint.toml` entry added or claiming more. **Use it wherever agents write the code.** An agent that asserts a claim instead of proving it, or adds the table entry a diagnostic suggests, makes the build pass without making the code right, and that is exactly the change a reviewer needs to see. `--fail-on voided` is the default. `cargo warrant check` has no such option: it compares no revisions, so nothing in it is weakened.

```sh
cargo warrant diff --fail-on weakened origin/main   # a gate for agent-written changes
```

### As Markdown, for a pull request

`--format markdown` (#77, provisional) prints the same report as Markdown, for a CI step to post on the pull request (see [the diff on a pull request](#the-diff-on-a-pull-request)), so a reviewer sees what a change does to its claims without running anything. `--format text` is the default, the output above. The classes are the same; only the rendering differs:

- **A summary line first**, with the verdict: ``❌ **Warrant: 2 claims voided.**``, ``⚠️ **Warrant: no claims voided.** 1 warrant weakened, …``, ``✅ **Warrant: no claims changed.**``, then how many entries each class has and how many functions kept their claims. It follows `--fail-on` as the exit status does: with `--fail-on weakened`, a weakened warrant reads ``❌ **Warrant: no claims voided, but 1 warrant weakened, which fails `--fail-on weakened`.**``.
- **Then a section per class**, in the text's order (voided, warrant weakened, strengthened, coverage), each grouped as the text is: `dylint.toml`'s entries first, then each crate file. A `dylint.toml` entry is under its class, so one that overrides the built-in table is under voided. Each changed line shows its path and its old → new claims and marks; under `--consumers`, a voided line lists its consumers grouped by kind (breaks, silenced, asserted, unclaimed, inherits, propagated, absorbed). The unchanged lines are counted, by crate, never listed.
- **Paths, claims and marks are code spans**, and the rest of the text is escaped, so `<Vec<T> as Sink<'_>>::put_all` shows as written.
- **A long report fits a comment.** A section of more than 10 entries is in a `<details>` block (open for voided). A GitHub comment holds 65,536 characters; the report stops at 60,000, leaving room for what a workflow adds: entries are added in order while they fit, and a last note counts the rest by class (`**Truncated** to fit a comment: 11 more entries not shown (9 voided, 2 coverage). …`).
- The output depends only on the files compared: no timestamps, no host names. The exit status and `--fail-on` are unchanged, and errors are still text, on stderr.

```markdown
❌ **Warrant: 4 claims voided.** 1 warrant weakened, 1 function newly claimed, 3 functions kept their claims.

### Voided (4)

**`dylint.toml`**

- added: `[warrant_lint.claims] "std::collections::HashMap::values" = "deterministic, pure"`
  - overrides the built-in table's "std:\:collections:\:HashMap:\:values" = "pure"
  - beyond the built-in entry: property added: deterministic

**`store (lib)`**

- `<Vec<T> as store::Sink<'_>>::put_all` = `effects(db_write)` → `effects(db_write, fs)`
  - effect added: fs
- `orders::Notifier::notify` = `effects(network)` → `effects(console, network)`, marked `trait`
  - effect added: console (callers through the trait)
- `pricing::quote` = `effects(db_read)` → `effects(db_read, network)`
  - effect added: network

### Warrant weakened (1)

**`store (lib)`**

- `db::set_price` = `idempotent, effects(db_write)` → `assert(idempotent), effects(db_write)`
  - idempotent: checked -> asserted

### Coverage (1)

**`store (lib)`**

- added: `cart::Cart::clear` = `pure`

### Kept (3)

Functions whose claims did not change, by crate: `sim (lib)` 2, `store (lib)` 1.
```

### Who a voided claim affects

`--consumers` (#49, provisional) also lists, under each voided line, the functions that call it at head and what each of them now relies on. On a copy of `fixtures/shop` with a few more callers of `pricing::quote`, after `quote` starts writing:

```sh
cargo warrant diff --consumers main                         # runs `cargo dylint --all`
cargo warrant diff --consumers main -- --path ../warrant-lint # or with these `cargo dylint` arguments
```

```text
store (lib)
  voided:
    pricing::quote = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          breaks: quote_and_log = effects(db_read, fs)
          propagated: quote_with_tax = effects(db_read, db_write)  # warn(warrant_unknown_callee)
          absorbed: quotes::quote_and_save = effects(db_read, db_write)
          silenced: quotes::quote_quietly = effects(db_read)  # allow(warrant_effects)
          unclaimed: quotes::quote_twice
          asserted: quotes::requote = assert(idempotent), effects(db_read, db_write)
          absorbed: quotes::twice_and_save = effects(db_read, db_write)  (through quotes::quote_twice)
```

- **propagated**: the caller's own claim is voided in the same diff; its consumers are listed under its own line.
- **absorbed**: its claims already cover the callee's new ones, so its own callers are unaffected.
- **asserted**: it asserts a property the callee no longer has (`assert(idempotent)` over a callee that now writes), so the lint passes it and the assertion is now in doubt. Only the diff shows these. A caller whose claims come from a claims-table entry (`# table`) and no longer cover the callee's is listed here too: nothing checks its body.
- **silenced**: an `allow`, `expect` or `warn` mark on its line covers the new finding: the lint finds it, and the build passes.
- **breaks**: its claims don't cover the callee's; the lint reports it.
- **unclaimed**: it claims nothing, so nothing checks what it relies on. Its callers are followed in turn, and shown with the chain that reaches them (`through ...`); the callers of a function with claims are not, since the lint checks them against that function's claims.

A trait method's declaration whose claims narrowed lists its implementors instead (`absorbed`, `breaks`, `silenced`, or `inherits` for an impl with no claims of its own). A removed line whose function still exists lost its claim or its coverage, so it is voided and lists its callers; a caller in the same crate had the function's body checked against its own claims (#66), so it is classified by what that found (`absorbed` if nothing).

The callers come from building the working tree, so the head must be the working tree. `cargo warrant` runs `cargo dylint` on the whole workspace, or on the packages selected with `-p` or `--exclude` as for `check` (below), prints its diagnostics, and reads what warrant-lint found out about each crate (who calls whom) from files it writes beside cargo's output in `target/`; nothing is committed. A crate last checked by another version of the lint is checked again. A crate cargo never got to (because one it depends on failed) is named in a warning, since its callers are missing. `cargo warrant facts` prints that call graph by path, for debugging, with each item's digest and each function's fingerprint (`item fn decode_frame af40918cf31e33ec, fp 3b355221d52899e3`): the digest of its own tokens and of everything it reaches in its crate, which a [proof from Flux](#proofs-from-flux) is honoured by while it is unchanged ([design](docs/DESIGN.md#fingerprints-design); M3c, provisional). Calls in tests and examples, and callers outside the workspace, are not seen. What can fail without building fails first: a bad revision, a base whose snapshot files can't be read, a working tree with no snapshot directory, or packages that match nothing are reported in seconds, before `cargo dylint` runs.

## Risk map

`cargo warrant diff` says what a change did to the claims; `cargo warrant risk` (M3a, #61, provisional) says what the claims rest on today. For each claim item in a revision's committed snapshot, it gives the warrant: what backs it, and lists every one that is not a proof.

```sh
cargo warrant risk          # the working tree
cargo warrant risk main     # a revision
```

A warrant belongs to each **claim item**, not to a line: the effects bound (`pure`, `effects(db_read, fs)`, or `no effects` for `deterministic` or `idempotent` alone), and each property besides `pure` (`deterministic`; `idempotent`, unless `pure` or `deterministic` on the same line implies it). So `db::set_price = assert(idempotent), effects(db_write)` has two items: its bound, which the lint checked, and `idempotent`, which nothing did. Each item gets one level, the weakest that applies:

- **silenced**: the lint found something against the item and the build passed anyway: a lint in the line's `allow(...)`, `expect(...)` or `warn(...)` reaches it (`warrant_effects` reaches the bound and `deterministic`; `warrant_unverified` the bound and every property the line checks; `warrant_unknown_callee` the bound; `warrant_idempotent` and `warrant_deterministic` their property; any other lint every item).
- **asserted**, with the reason: `assert(...)`, a property nothing checks; `table`, a line whose claims are a `dylint.toml` entry's, which nothing checks against the body; or configuration, below.
- **conditional**: a line marked `apart from`, proven but for what its callers pass (a caller with claims is checked where it passes a callback or a stream; one without is not), or a bound marked `by(flux[..], requires)`, proven by Flux for the arguments its `requires` allows ([proofs](#proofs-from-flux)).
- **proven**: the lint checked the body against it, by the function's own `#[warrant]` or a default. Proof is modular, as the check is: an item is proven against what its callees *claim*, so `reprice` is proven though the `set_price` it calls only asserts `idempotent`; the assertion is listed once, where it is made. A bound marked `by(flux[..])` is proven too, by the lint and by Flux, and counted apart (`86 proven (3 of them by flux), 25 not`).

Entries of the project's `dylint.toml` that no line carries (entries for dependencies or std paths, a key that gives no `table` line, a default for a crate with no snapshot file) are listed too, by the crate their key names: **asserted by configuration**, or **silenced by configuration** for a `[warrant_lint.claims]` entry that claims more than warrant-lint's built-in table has for its key (`deterministic` on `HashMap::values`, `may_panic` taken off an implicit panic), which overrules something Warrant decided, as `diff` voids it. The lint itself, and its built-in table for the standard library, are the trusted base: stated once in the header, not listed. The header also says which implicit panics `implicit_panics` charges, since that is what `pure`, or a bound without `may_panic`, rules out, and, when a line carries a `by(flux)` mark, which Flux the proofs rest on (``trusted for `by(flux)` marks: flux at 0123..., with settings `check-overflow=strict`, for 32- and 64-bit targets: fx (lib)``), naming only the crates with a mark. A crate whose proofs file discharges nothing, since no line of its snapshot has a mark (before `cargo warrant check` writes them, say), is named on a line of its own instead (``proofs files discharging no charge (...): fx (lib), 17 entries``, #112). Functions a proofs file lists as `trusted` (Flux's `#[trusted]`, taken on trust) are listed as **asserted by flux**. On `fixtures/shop` (abridged):

```text
trusted, not listed: warrant-lint, and its built-in claims table for the standard library
assumed: the snapshot files are what warrant-lint computes, from a run that passed (`cargo warrant check`)
implicit panics: none charged (`implicit_panics` unset): `pure`, or an effects bound without `may_panic`, rules out explicit panics only
pointer widths: `deterministic` covers machines of the checked target's width (`pointer_widths` unset): an `as` cast whose result depends on the width is not checked

111 claim items on 75 lines in 3 files: 86 proven, 25 not
  silenced: 11
  silenced by configuration: 0 entries
  asserted, `assert(...)`: 2
  asserted, `table`: 2
  asserted by configuration: 1 entry
  asserted by flux: 0 functions
  conditional: 10
by file:
  app (bin): 42 claim items on 33 lines: 33 proven, 9 not
  sim (lib): 24 claim items on 13 lines: 13 proven, 11 not
  store (lib): 45 claim items on 29 lines: 40 proven, 5 not

silenced: the lint found something against the item, and the build passed
  app (bin)
    quote_with_tax = effects(db_read)  # warn(warrant_unknown_callee)
      effects(db_read): warn(warrant_unknown_callee)
    taxed_note = pure  # expect(warrant_effects, warrant_unverified)
      pure: expect(warrant_effects, warrant_unverified)
  sim (lib)
    sway_all = deterministic, pure  # default `sim`, expect(warrant_deterministic)
      deterministic: expect(warrant_deterministic)

asserted, `assert(...)`: nothing checks the body for the property
  store (lib)
    db::set_price = assert(idempotent), effects(db_write)
      idempotent: assert(idempotent)

asserted, `table`: the claims are a dylint.toml entry's, and nothing checks the body against them
  store (lib)
    legacy::sku = effects(db_read)  # table
      effects(db_read): "store::legacy::*" = "effects(db_read)"

asserted by configuration: dylint.toml entries no line carries, which nothing checks
  smi
    [warrant_lint.default] "smi" = "deterministic, pure": no snapshot file for `smi`

conditional: proven apart from what callers pass, or, under `by(flux, requires)`, for the arguments the proof's `requires` allows; callers with claims are checked at the call, callers without are not
  store (lib)
    pricing::each_line_price = deterministic, pure  # apart from `f`
      deterministic: apart from `f`
      pure: apart from `f`
```

With `[warrant_lint.implicit_panics]` (#113), the header's line on implicit panics is the `default`'s ("implicit panics where no entry below decides charged as `may_panic`: ..."), followed by one line for each entry, by module path ("implicit panics in `app::sim` charged as `may_panic`: ..."). An entry whose crate has no claims snapshot is said to match nothing instead, there and in `diff` (#119).

The full report is `cargo-warrant/tests/shop_risk.txt`. Sections go from the weakest reason to the strongest, a section with nothing in it is left out (its count stays in the header), and within one, crate files by name and lines as the file has them, each with its items that are not proven and their causes. A line whose items have different levels is listed in each section, with the items of that one.

Like `diff`, it reads the snapshot directory that revision's `dylint.toml` names (`--dir` overrides it) and builds nothing, so it runs in a stable-only job in the time `git` takes. It assumes the files are what the lint computes from a passing run, which is `cargo warrant check`'s job: on the shop, whose `app` fails the lint on purpose, `receipt::receipt_total = pure` counts as proven though the lint reports it. A file older than v8 has no `warn` marks and one older than v7 no `table` lines, and a note says what the map can't see. It reports and does not gate: the exit status is 0 whenever the map is made, and 2 when it can't be (a bad revision, a file it can't read, an entry the lint would reject). Gating on a warrant that got weaker is `cargo warrant diff --fail-on weakened`'s job. `--format markdown` prints the same map as Markdown, for a job summary: a summary line, the counts as tables, then the sections, with paths, claims and entries as code spans.

## Proofs from Flux

Some functions are charged `may_panic` only because their callers bound their arguments: a fixed-point `(a * b) >> 24`, a `square(t)` whose callers clamp `t`. Whether such a call can panic is a property of values, which the lint does not reason about (#47); [Flux](https://github.com/flux-rs/flux), a refinement-type checker for Rust, can prove it. Warrant reads Flux's verdicts from a committed **proofs file** beside the snapshot, so builds and `cargo warrant check` never run Flux; [`cargo warrant prove`](#running-flux-cargo-warrant-prove) runs it and writes the files (M3c, provisional; [design](docs/DESIGN.md#milestone-3-warrant-metadata-design)).

```toml
[warrant_lint]
snapshot = "warrant"
# read warrant/<crate>.<lib|bin>.proofs; `prove` runs only the Flux built from `commit`
verifier = { name = "flux", commit = "94a22733fc198adc88b5f84855c2846dea4874d6" }
```

`verifier = "flux"` is enough for the lint and `check`, which only read the files; `prove` needs the commit. On `fixtures/fx/`, a crate of fixed-point kernels:

```text
# warrant proofs v2: crate `fx` (lib). Written by cargo warrant prove; do not edit.
# verifier: flux 94a22733fc198adc88b5f84855c2846dea4874d6
# settings: allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, rules=2, std-extern-specs
# pointer widths: 32, 64
<Fx as std::clone::Clone>::clone = verified  # fp 0f4ef10b2e4de0ae
...
isqrt = trusted  # fp fbddf1660aa44bb7
loose::halve = verified  # fp 4463c1a326e9c95c
mul24 = verified, requires  # fp c21c614a9d1d3f2d
mul24_clamped = verified  # fp acc64919a0571d05
positive = verified, requires  # fp 2ac9897c62b2ce0e
table::get = verified  # fp 3fb3fefb352e3023
```

The header pins the Flux commit, its settings and the pointer widths every entry holds at. The lint honours the file only if the header is what `prove` would write now: the commit `dylint.toml` pins, `prove`'s settings, and every width `pointer_widths` lists (the target's when it lists none); otherwise the whole file is stale, a warning, and `cargo warrant check` fails with ``stale proofs: `warrant/fx.lib.proofs` is not what `cargo warrant prove` writes now``, saying why (#102). Each entry is a function, by its snapshot path, with its [fingerprint](docs/DESIGN.md#fingerprints-design): the digest of its tokens and of everything it reaches in its crate (`cargo warrant facts` prints it). The lint honours an entry only while the fingerprint is the function's:

- A **fresh** `verified` entry discharges every `may_panic` the lint charges in that function's body (asserts, calls to `may_panic` functions, implicit panics under `implicit_panics`, what a followed helper does), and the function's snapshot line is marked `by(flux[..])`, with the kinds of panic discharged: those of `implicit_panics` that charge them, `calls`, `bounds`, `division` and `overflow`, and `may_panic` for one charged whatever `implicit_panics` selects, an explicit panic (`panic!`, `unwrap`) or a call to a function that claims `may_panic`. `v[i]` on a `Vec` is charged under `calls` and under `bounds`, so it is of both. Other effects are still checked.
- `verified, requires`: Flux proved it only for the arguments its signature allows, so the line is marked `by(flux[..], requires)`, and a call to it is charged `may_panic` in a caller that has no fresh proof of its own, in any crate of the workspace, if the caller's module selects one of the kinds listed or `may_panic` is among them. A caller with one is discharged, its proof being what keeps to the `requires`.
- `trusted`: Flux took the function on trust. Nothing is discharged, and the risk map lists it.
- A **stale** entry (the code changed since the proof) discharges nothing: the panics come back, each with a note naming the entry and both fingerprints, and `cargo warrant check` fails with ``stale proofs: 1 entry in `warrant/store.lib.proofs` no longer matches the code of `store (lib)` ``. So does an entry for a function the crate no longer has.

`cargo warrant diff` reads proofs files with the snapshots: a `by(flux[..])` mark appearing is *warrant weakened* (`may_panic: checked -> proven by flux`), or *voided* for callers if it has `requires`, when any of its kinds was charged for the function's module at the base, and *coverage* if none was, since the line then never ruled those panics out (so turning `overflow` on for a module and proving its functions in one change weakens nothing, #120), and a kind added to a mark reads the same way; a mark gone is *strengthened*, and a proofs file whose header got weaker (a setting dropped, `check-overflow` lowered, a pointer width dropped) voids every line it marks.

### Running Flux: `cargo warrant prove`

`cargo warrant prove` (M3c-3, provisional) runs Flux on the workspace members that enable it (`[package.metadata.flux] enabled = true` in their `Cargo.toml`), or on those named with `-p`, and writes each unit's proofs file. `--lib` and `--bin <name>` (#110) prove only those targets, as cargo's flags choose them. When a package stops enabling Flux, `prove` removes the proofs files of its units among those selected, and until then `check` and `prove --check` report them (#125). It needs `cargo-dylint`, as `check` does, and Flux, built from the commit `dylint.toml` pins.

Install Flux at the pinned commit from source (Flux's daily releases are deleted after 30 days, so a release is no pin; the build needs `rustup`, which installs the nightly Flux's own `rust-toolchain` file names, and takes a few minutes):

```sh
git clone https://github.com/flux-rs/flux && cd flux
git checkout 94a22733fc198adc88b5f84855c2846dea4874d6   # the commit dylint.toml pins
cargo xtask install --bundle-solvers                    # cargo-flux, its sysroot and Z3
cargo flux -Vv                                          # cargo-flux 94a22733fc19... (2026-12-17)
```

While the pinned commit is that day's release, Flux's `install.sh` (or the release tarball's `cargo-flux flux self install`) installs the same binaries. `prove` asks `cargo flux -Vv` for the commit and refuses any other, or a Flux built from a tree with changes (`<commit>*`). To move the pin, install the new Flux, set `commit`, and run `prove`: the header of every proofs file changes, which `diff` notes.

Flux reads its own attributes, behind `cfg(flux)`, which only Flux's driver sets, so plain builds and the lint need no Flux dependency:

```rust
#[warrant(pure)]
#[cfg_attr(flux, flux::spec(fn(a: i64{0 <= a && a <= 16777216}, b: i64{0 <= b && b <= 16777216}) -> i64))]
pub fn mul24(a: i64, b: i64) -> i64 {
    (a * b) >> 24
}
```

(declare it with `unexpected_cfgs = { level = "warn", check-cfg = ["cfg(flux)"] }` under `[lints.rust]`). `prove` runs `cargo warrant check`'s `cargo dylint` first, for each function's fingerprint, where it is, and the Flux attributes on it and around it, then cleans Flux's build of those members, so it checks every function again, and runs `cargo flux check` with `no-panic`, strict overflow checks, std's specs, no Lean and no raw dereferences, whatever `[package.metadata.flux]`, `FLUXFLAGS` or `build.fluxflags` say, once for each width `pointer_widths` lists (the host's when it lists none):

```text
$ cargo warrant prove
Flux 94a22733fc198adc88b5f84855c2846dea4874d6 (2026-12-17), with allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, rules=2, std-extern-specs, for 32- and 64-bit targets
fx (lib): 11 verified (2 under their `requires`), 1 trusted, 5 failed, 10 not recorded, 1 ignored; wrote `warrant/fx.lib.proofs`
  verified: <Fx as std::clone::Clone>::clone, <Fx as std::ops::Add>::add, Fx::half, Pair::first, clamp24, loose::halve, mul24_clamped, shift_low, table::get
  verified, requires: mul24, positive
  trusted: isqrt
  failed: calls_ignored
    use of ignored function `triple_ignored`: help: try ignoring or trusting this code (src/lib.rs:175:5)
  failed: div_or_zero
    assertion might fail: possible division with overflow (src/lib.rs:43:17)
  failed: mul24_unclamped
    refinement type error: a precondition cannot be proved (src/lib.rs:37:5)
  failed for 32-bit targets: next_index
    arithmetic operation may overflow (src/lib.rs:151:5)
  failed: nth
    call to alloc[2c3a]::vec::{impl#16}::index may panic: MightPanic(Transitive) (src/lib.rs:101:23)
  not recorded: <Dial as std::ops::Drop>::drop
    the shift `self.0 = 1 << self.0` (src/lib.rs:220:9) panics if its amount is not in 0..=31, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 31` does
  not recorded: add_twice
    it calls `add_unchecked`, whose proof is not recorded, and its proof rests on that one's
  not recorded: add_unchecked
    `check_overflow = "none"` in `#[flux::opts]` on the function overrides the `check_overflow = "strict"` the proofs file's settings state
  not recorded: drops_dial
    it may drop a value whose destructor is `<Dial as std::ops::Drop>::drop`, whose proof is not recorded, and its proof rests on that one's
  not recorded: loose::mul
    `check_overflow = "none"` in `#[flux::opts]` on module `loose` overrides the `check_overflow = "strict"` the proofs file's settings state
  not recorded: scale_down
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_down_later
    it calls `shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: scale_with
    `shift(x, n)` (src/lib.rs:211:5) calls through a function pointer, and Flux does not check that the function it calls can't panic
  not recorded: shift_by
    the shift `x >> n` (src/lib.rs:183:5) panics if its amount is not in 0..=63, which Flux does not check and warrant-lint can't rule out; bound the amount in the shift itself, as `n & 63` does
  not recorded: sum_should_fail
    it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies
  ignored by Flux: triple_ignored
  note: `positive` is proven not to panic only where the `#[flux::no_panic_if]` on the function holds, so its proof holds only under a `requires`
fx (bin): 1 verified (0 under their `requires`), 0 trusted, 2 failed, 2 not recorded; wrote `warrant/fx.bin.proofs`
  verified: square
  failed: main
    call to std[2523]::io::stdio::_print may panic: MightPanic(NoMIRAvailable)
  failed: ratio
    use of function `fx::div_or_zero` that was not included when checking external crate (src/main.rs:18:5)
  not recorded: shifted
    it calls `fx::shift_by`, whose proof is not recorded, and its proof rests on that one's
  not recorded: sum3
    it calls `fx::add_twice`, whose proof is not recorded, and its proof rests on that one's
  note: Flux checked it in a further run, since cargo stops at a unit's errors before the units that depend on it: in that run, the functions of `fx` (lib) that Flux did not verify were left out (`-Finclude`), so a call to one fails here as not included
note: warrant-lint reported 2 errors before these proofs (not shown); `cargo warrant check` reports what remains once they are written
next: `cargo warrant check` checks the workspace with these proofs, writing the `by(flux)` marks they make into the claims snapshots; commit both
prove: not every function is proven (7 failed, 12 not recorded); the proofs files record the rest
```

A function Flux verified at every width gets an entry, `verified, requires` when its Flux signature refines an argument or has a `requires`, or a `#[flux::no_panic_if]` applies, at any width; one the source marks `#[flux::trusted]` (on it, its impl, a module or the crate root) and Flux did not check gets a `trusted` one. Flux's attributes are read from the source, since they are behind `cfg(flux)`. Some get no entry though Flux passed them, and are listed as *not recorded*, with why: one under an `#[flux::opts(...)]` that weakens the header's settings (`check_overflow = "none"` on it or a module around it, a key Warrant does not know), one marked `should_fail` or `proven_externally`, one a macro generated that may carry attributes Warrant can't read, one with something Flux passes without checking (below), and one whose proof rests on a function of the workspace with none (`add_twice` calls `add_unchecked`, and the binary's `sum3` calls `add_twice`). One the source has Flux `ignore` (or the package's `[package.metadata.flux.ignore] default = true`) gets none and is listed as ignored. A function Flux rejected at any width gets none, and its errors are listed (`failed for 32-bit targets` when only some widths fail). An error Flux pins to no item, such as "use of ignored function `triple_ignored`", fails the function whose body holds it (`calls_ignored`, #111). A unit with an error no function's body holds, or that Flux did not finish, is not proven at all: its file is left as it is. A unit with no entries has no file. Functions ignored only by `[package.metadata.flux.ignore] default = true` are counted, not listed.

An entry means the function can't panic, whatever `implicit_panics` selects, so `prove` records none where Flux passes something it does not check (#118, provisional):

- *A shift by an amount that may reach the type's width.* `checked_shr` and `wrapping_shr` don't help here: Flux at the pin reports both as "may panic". Write the bound in the shift, where the lint sees it: a constant, or `n & 63` for a 64-bit type (`& 31` for 32 bits, `& 127` for 128; for `usize`, `& (usize::BITS - 1)`, right at every width; a literal must fit the narrowest of `pointer_widths`), also through a `let` or a cast; `n % 64` does for an unsigned `n`. A guard (`if n < 64`) or a Flux `requires` is not seen.
- *A call through a function pointer.* Take an `impl Fn` or a generic parameter instead, which Flux checks.
- *A destructor from outside the workspace, or behind a `dyn`.* A `Drop` impl of the workspace is a function like any other: dropping a value rests on its proof.

What a function `flux::trusted` does is taken on trust, a shift included. `check` also reports an entry that rests on a function of another crate that has lost its own.

Cargo stops at a unit with errors before the units that depend on it, so a binary whose library has a failed function would go unchecked (#110). `prove` checks it in a further run of Flux, in which the library includes only its functions that Flux verified (Flux's `-Finclude`): a call from the binary to any other fails as not included (`ratio` above), and one to a function whose proof is not recorded is not recorded either (`shifted`), so no proof rests on a function without one. A unit still left unchecked reads ``not checked: `fx` (lib) has Flux errors``.

The exit status is 0 when every function of every unit is proven (Flux's `trusted` and ignored functions aside, which are listed); 1 when every unit was checked and the files written, but some function failed or was not recorded (``prove: not every function is proven (7 failed, 12 not recorded); the proofs files record the rest``), the usual state of a real crate, which a job can accept or gate on; and 2 when a unit was not checked, so its file is left as it is, or `prove` could not run (no pin, another Flux, no member that enables Flux, a `-p`, `--lib` or `--bin` that names nothing), which nothing should pass silently.

`cargo warrant prove --check` runs the same, writes nothing, and exits 1 if a proofs file is not what Flux proves now, listing the entries that differ (`- mul24 = verified, requires  # fp c21c614a9d1d3f2d`, then the `+` line), 0 if every file is up to date. `check` already fails on a stale file without Flux; `prove --check` is for a job that has Flux, to catch a proof Flux no longer makes. It exits 2 as `prove` does.

## Versioned encodings

A hand-written codec usually carries its rule in a comment: any change to the bytes bumps the version constant. `#[warrant(wire(version = PATH))]` (M4a, provisional; [design](docs/DESIGN.md#milestone-4-edges-design)) makes the rule checked. Put it on each function that writes or reads the encoding, naming the constant its bytes are versioned by:

```rust
pub const PROTOCOL_VERSION: u16 = 3;

#[warrant(pure, deterministic, wire(version = PROTOCOL_VERSION))]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) { /* ... */ }

#[warrant(wire(version = PROTOCOL_VERSION))]
pub fn decode_frame(bytes: &[u8]) -> Option<Frame> { /* ... */ }
```

The functions naming one constant are a *wire group*. `cargo warrant wire` runs `cargo dylint` on the whole workspace, as `check` does, and records each group's [fingerprint](docs/DESIGN.md#fingerprints-design) in the snapshot directory, in a wire file of the crate that defines the constant: the digest of the roots' tokens and of everything they reach in the workspace, across crates (the helpers, the types they build or read, the constants), with each dependency counted by its version. `rustc` resolves the path, so a typo is a compile error; a constant that is not of an integer type, or has no one value (a trait's associated constant read through a type), is a `warrant_wire` error. A `#[warrant]` with only a wire claim adds no effects claim. From `fixtures/wire/`:

```text
# warrant wire v1: crate `codec` (lib). Written by cargo-warrant; do not edit.
version codec::PROTOCOL_VERSION = 3, fp d75dece091ba7ee7
  roots: codec::decode_frame, codec::encode_frame
  fn codec::decode_frame fea19c7f284b2841
  fn codec::encode_frame 942cc5cbcd81b409
  fn types::bytes::get_u32 63589b4d4310a39b
  fn types::bytes::put_u32 aeef5fa2b159d616
  type types::Frame abe2cba902b63bf6
  const codec::TAG_FRAME fa25107f14d8dbf7
  end core::<u32>::to_le_bytes
  ...

version codec::SAVE_VERSION = 1, fp 866afc0fa6b52fc9
  roots: codec::encode_save
  ...
  package adler2 2.0.1 registry
  open le: no version identifies its code (a path dependency outside the workspace)
  open types::Sink::write: dynamic dispatch, or a generic parameter whose type is not known, in codec::encode_save
```

Commit the file. From then on `cargo warrant check` fails when a group's fingerprint changed and its constant did not, and says where to look:

```text
error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is still 3
  = note: changed: fn types::bytes::put_u32
  = note: end added: core::<u32>::to_be_bytes
  = note: end removed: core::<u32>::to_le_bytes
  = help: bump `codec::PROTOCOL_VERSION` and run `cargo warrant wire`, or, if the bytes really are the same (a refactor, a rename), run `cargo warrant wire --keep codec::PROTOCOL_VERSION`; then commit `warrant/codec.lib.wire`
  = help: if this branch already raised `codec::PROTOCOL_VERSION` and is not merged yet, run `cargo warrant wire --base <rev>` instead, with the revision it will merge into (such as `origin/main`): it compares with the record committed there
```

A comment or a reformat moves nothing; a field reordered moves its type, a tag changed its constant, a retargeted `use` shows as one function removed and another added. `cargo warrant wire` writes a bumped group and refuses one whose code changed under the same version (exit 1), or whose version went down: a number old peers or old files may hold would be reused. `--keep <const>` writes the new fingerprint under the old version, marked `# kept from fp <hex>`: a person says the bytes did not change, and nothing checked it. `check` also reports a wire file that is stale (a bump not yet recorded, a group with no block, a block no claim names), and with `--since` selects the members that hold one.

A version raised on a branch need not rise again when the code changes once more before merging, since nobody has it yet (#123). `cargo warrant wire --base origin/main` compares each group with the wire files committed at that revision, and says so first, instead of with the ones in the working tree: a version raised since then is written as it is, with no mark, and a group whose code changed under the version `origin/main` has is still refused. Don't use `--keep` for this: it would record that the bytes did not change (`cargo warrant diff` lists such a mark beside the raise). `--base` with `--keep` says the bytes are the same as at that revision; a keep the working tree's file already records stands without it. Name the revision the branch will merge into: with an older one, `wire` and `check` accept a change to a version that is already merged, which `cargo warrant diff` against the merged revision then reports as voided.

A format versioned by more than one constant (a layout version and a rules version, both in the header) names the others with `also`, repeatable (#106):

```rust
#[warrant(wire(version = DOC_FORMAT, also = DOC_RULES), roundtrip(read_doc))]
pub fn encode_doc(doc: &Doc) -> Vec<u8> { /* ... */ }
```

Each `also` constant is an integer constant under the same rules as `version`, left out of the fingerprint as the version is, and recorded in the block's title, ``version codec::DOC_FORMAT = 1 (also codec::DOC_RULES = 7), fp ...`` (a file with one is written as `# warrant wire v2`; v1 files are still read). Raising any of them counts as a bump, so `wire` writes the group with no `--keep`; lowering any is refused. An envelope that embeds another format names that format's version constant with `also` (`relay::encode_bundle` writes documents with `encode_doc`, under `wire(version = BUNDLE_VERSION, also = codec::DOC_FORMAT)`): it then takes the inner group's `also` constants too, and an inner bump counts for it. When everything that changed in a group belongs to another group whose roots it reaches, `check`'s help says so: bump that group's constant, if this one names it with `also`, or add `also = <that constant>` if these bytes embed that format. An `also` added counts as a bump; added with nothing raised it is a keep in all but name, so `wire` keeps the group's `# kept from` mark (or marks it kept from the fingerprint before, if that changed) and `risk` keeps listing it as asserted until a real raise (#115). Removed, the constant usually joins the fingerprint (the code reads it), so the change needs a bump or `--keep`.

`cargo warrant diff` compares the wire files of the two revisions under a `wire <file>` heading: a bump is coverage, a kept fingerprint and a removed group are a weakened warrant (so `--fail-on weakened` catches `--keep`), a fingerprint changed without a bump or a version (or `also` constant) lowered is voided, an open end added is weakened (open ends are compared by name and reason: one whose `, in ...` note alone changed is listed as `open end ..., now in ...`, of no class, #114); an `also` constant raised, added or removed is coverage, unless one is added with nothing raised and the fingerprint changed, which is weakened. `cargo warrant risk` adds a header line, `wire: 2 versions in 1 file: 1 proven, 1 conditional; std is trusted by the pinned toolchain, and each dependency by its version` (`wire: none` without wire files), and lists the kept groups as asserted and those with open ends as conditional.

What the fingerprint can't see is listed, not hidden: std (trusted with the pinned toolchain; an encoding through `format!` relies on output std does not promise to keep), dynamic dispatch, generic parameters and function values (open ends: the workspace's impls are reached and the group is conditional), and a path dependency outside the workspace (open; a registry or git package counts by its version, so `cargo update` of one a group reaches needs a bump or `--keep`). The file reflects the features and `cfg` `cargo dylint` checked, item by item: a function, type or constant that `cfg` compiles out is not there, and a change to it moves nothing. Inside an item the whole text counts, a statement or field that `cfg` leaves out of this build included (#124), since a build with it may write other bytes under the same version; the error says when a changed item holds a `cfg`. If the version promises only the bytes of the build you check, record that with `--keep`, which golden bytes can back.

A generic codec is covered through its generic parameters (#103). In `fixtures/wire/`, `encode_log<E: Into<Entry>, W: std::io::Write>` resolves neither `out.write_all(..)` nor `entry.into()` to one function, so both are open ends, and the workspace's impls they can run are members: `types::Log`'s impl of `Write`, and `types::Entry`'s `From<Frame>`, which std's blanket `Into` calls. Changing `Log::write` fails `check` with ``changed: fn types::<Log as std::io::Write>::write``. For a std trait the lint reaches every impl for a type of your workspace that the codec's crate can see (its own and its workspace dependencies') whose trait arguments can match, and those that any crate of the workspace hands to generic code of the workspace or converts to `dyn`, which covers a crate depending on the codec's. A call into std's generic code that leaves a bound on a generic parameter (`std::io::copy(r, out)`) is an open end at the trait (`open core::io::write::Write`) and reaches them too. An impl none of these finds is not followed, and the open end stays listed. Each open end names the functions it is in, whose generic parameter or `dyn` value left it unresolved (`..., in codec::encode_save`).

Three more things reach code no call names. A function naming a `BTreeMap<K, _>`, `BTreeSet<K>` or `BinaryHeap<K>` in its signature or body reaches `K`'s `Ord`, `PartialOrd`, `PartialEq` and `Eq` impls, and one naming a `HashMap<K, _>` or `HashSet<K>` reaches `K`'s `Hash`, `PartialEq` and `Eq` (#109), as does one naming the collection's iterators, ranges, drains, entries or set operations (`btree_map::Keys<'_, K, V>`, `btree_set::Range<'_, K>`, `hash_set::Iter<'_, K>`): iterating a `BTreeMap` calls no `Ord`, but the order it writes is the key's, so reordering `types::Key`'s `cmp` fails `check` for `fixtures/wire/`'s index (a generic `K` there is an open end at each trait). A function pointer handed to std's generic code (`iter.map(f)` with `f: fn(u8) -> u8`) is an open end, as a call through it is, unless it is a function item or closure converted right there (`LazyLock::new(|| ..)`) (#104). And a private generic helper called only with concrete types (`fn same<T: PartialEq>(a: T, b: T)` called with `u8`) is resolved with those types, as the call monomorphises (#108): it leaves no open end at `PartialEq`, so the group stays closed and an unrelated `PartialEq` impl elsewhere in the workspace is no member. If a caller is generic over it, or it is exported, the end stays open.

### Round trip and canonical form

A codec usually also promises that what it writes reads back (`decode(encode(x)) == x`, the *round trip*) and that each value has one encoding (`encode(decode(b)) == b` for every `b` the decoder accepts, *canonical form*: it matters wherever bytes are hashed or compared, as a determinism check does). Neither can be proven for every value, so both are claims backed by tests (M4b, provisional; [design](docs/DESIGN.md#milestone-4-edges-design)). Name the decoder on the encoder:

```rust
#[warrant(pure, deterministic, wire(version = PROTOCOL_VERSION), roundtrip(decode_frame), canonical(decode_frame))]
pub fn encode_frame(frame: &Frame, out: &mut Vec<u8>) { /* ... */ }
```

and check both in a test with [`warrant-testing`](warrant-testing/) (a dev-dependency, stable, with no dependencies of its own), inside your own generator: `proptest!`, quickcheck, a fuzz target or a hand-written list.

```rust
let encode = |frame: &Frame| {
    let mut out = Vec::new();
    encode_frame(frame, &mut out);
    out
};
warrant_testing::roundtrip(&frame, encode, decode_frame)?;
for bytes in warrant_testing::mutations(&encode(&frame)) {
    warrant_testing::canonical(&bytes, decode_frame, encode)?;
}
```

`roundtrip` encodes, decodes, compares, and re-encodes to compare the bytes (a value holding a NaN is compared by its bytes alone); `canonical` passes when the decoder refuses the bytes or re-encoding gives them back; `mutations` lists, in a fixed order, each bit flipped, each truncation and one byte appended. A failure says what each step gave, bytes in hex, in its `Display` and its `Debug` alike; a byte string over 32 bytes is shortened to its ends and the bytes around where the two strings first differ, `[00 01 .. @92 5c 5d .. @248 f8 .. ff] (256 bytes)`. The decoder may return an `Option` or a `Result`; a decoder that returns the rest of its input states its trailing-bytes policy in the closure.

The lint links a check to a claim when, in a test, the encode argument reaches the encoder and the decode argument reaches the decoder: a closure calling them, the function passed as it is, or a local helper with no claims of its own that does. A closure held in a variable, or a check over only one of the two, is evidence for no claim; `#![warn(warrant_tested)]` in a test target shows what each check counts for, and why not. `rustc` resolves the decoder's path; one that names no function, or a trait method called through `dyn`, is a `warrant_wire` error.

A plain path (`roundtrip(read_doc)`) is named with a `use` item, so a decoder generic through an argument-position `impl Trait` (`fn read_doc(r: &mut impl Read)`) works as it is, and the test adapts it: `roundtrip(&doc, encode_doc, |b| read_doc(&mut &b[..]))` (#107). A `use` is not a use for `dead_code`, so a private decoder named only by the claim is warned unused, and a crate with `#![forbid(unused_imports)]` refuses the `allow` the macro adds (use `deny`). A qualified or method path, or one with generic arguments (`Frame::read`, `<Frame as Decode>::decode`, `decode_log::<Entry>`), names the function as a value, which a method generic through `impl Trait` can't be (E0283, type annotations needed): give it a named type parameter and name the type, `roundtrip(Frame::read::<&[u8]>)`.

When the workspace makes such a claim, `cargo warrant wire` and `check` also run the lint on the test targets (unit tests, integration tests; not doc tests or benches), after a run that passed and checked every target. `wire` records the evidence in the encoder crate's wire file, after the blocks:

```text
roundtrip codec::encode_frame -> codec::decode_frame: tested by `codec::tests::listed`, `frames::roundtrip_frames`
canonical codec::encode_frame -> codec::decode_frame: tested by `frames::canonical_frames`
roundtrip codec::encode_log -> codec::decode_log: not tested
```

Whether the tests pass is `cargo test`'s answer; the line says only that a test runs Warrant's check over both functions. `check` reports the file stale when the tests that do change, and fails when the test targets don't build. `diff` reports a claim withdrawn, or a test no longer covering one, as a weakened warrant, and the reverse as strengthened. `risk` counts the claims on its `wire:` line (`3 codec claims: 2 tested, 1 asserted (not tested)`) and lists them under `codec, asserted` and `tested`. A workspace with no such claim pays nothing: its test targets are not checked.

### Golden bytes for a kept fingerprint

`--keep` says the bytes did not change, and nothing checks it. A test can back it with golden bytes (M4c, provisional; #101): the encodings of values you choose, committed as a hex file and compared on every run.

```rust
#[test]
fn golden_frames() {
    let frames = [(0, 0, 0), (15, u32::MAX, 1), (7, 0x0102_0304, u32::MAX)];
    warrant_testing::golden("golden/frames.hex", frames, |(tag, id, len)| {
        let mut out = Vec::new();
        encode_frame(&Frame { tag, id, len }, &mut out);
        out
    })
    .unwrap();
}
```

The path is relative to the package, and the file is plain text: a header line, then `<index> <hex>` for each value (`0 f00000000000000000`). With no file, the test writes one and fails; when an encoding differs, it fails naming the values that differ, in hex, and rewrites the file. Review the change with `git diff`, and commit it if the bytes were meant to change. The lint links the call to each wire group whose root (a function with a `wire(...)` claim) the encode closure reaches, under the reaching rules above, with the path given as a string literal, and `cargo warrant wire` records a line for each group and file:

```text
golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: 3 values, by `frames::golden_frames`
```

Golden bytes check what the encoder writes, and nothing a decoder does, so under the golden lines the file lists what of the group no root a golden call covers reaches: the decoder, and what only it reaches.

```text
outside golden codec::PROTOCOL_VERSION: fn codec::decode_frame
outside golden codec::PROTOCOL_VERSION: fn codec::same
```

Then, in `cargo warrant diff`, a kept fingerprint whose golden files did not change between the two revisions, and whose changed members are all inside, reads ``kept; golden bytes unchanged: `codec/golden/frames.hex` `` and is coverage, so `--fail-on weakened` lets it through. It stays a weakened warrant when a changed member is outside (``golden bytes do not cover: fn codec::decode_frame``: a refactor of the decoder is not covered), when a golden file of the group changed in the same diff (the bytes moved, and the test was told to accept them), when the golden line or its file is new in that diff (``its golden bytes were first recorded in this change``, checked first, #116), and when the group has none. `cargo warrant risk` can't see which members a keep changed, so it lists a kept group as *tested*, under `tested` with its files and their counts of values, only when its golden bytes reach the whole group (an encoder that is its group's only root); otherwise the group stays asserted, listed with what its golden bytes don't reach. Tested, not proven: the golden bytes cover the values in the file and no others. `check` reports the wire file stale when a golden test is added or removed, and the test targets are checked whenever a wire file has a golden line, or a crate with wire claims depends on `warrant-testing`. Not covered: a `--keep` whose header bytes changed; name the header's constants with `also` instead.

The roots need not encode anything. When a version stands for what a function decides (`#[warrant(wire(version = RULES_VERSION))]` on the rules two builds must agree on), the encode closure calls it and writes its result as bytes:

```rust
#[test]
fn golden_fees() {
    let parcels = [(0, 0), (120, 100), (120, 101), (999, 5000)];
    warrant_testing::golden("golden/fees.hex", parcels, |(weight, distance)| {
        rules::fee(weight, distance).to_le_bytes()
    })
    .unwrap();
}
```

The file then holds the fee of each parcel, and a refactor of `fee` or of a helper it calls, kept with `--keep`, is covered while those fees stay the same. For a method that changes its receiver, make one in the closure, call the method and write out every field that matters: a field left out is not checked.

## Checking in CI

`cargo warrant check` (#50, provisional) runs `cargo dylint` on the whole workspace, the same way as `--consumers`, and fails if anything is wrong. It needs `cargo-dylint` and the `dylint.toml` above, and writes nothing itself (the lint still writes the snapshot, as in every run). The recommended CI recipe:

```sh
cargo install --locked cargo-dylint@6.4.0 dylint-link@6.4.0
cargo install --locked --git https://github.com/johnbros/warrant cargo-warrant
cargo warrant check                     # or: cargo warrant check -- <dylint args>
```

`cargo-warrant` reads the facts the lint writes, so install it from the commit the lint comes from: with the lint pinned in `[workspace.metadata.dylint]` (`{ git = "https://github.com/johnbros/warrant", rev = "<rev>", pattern = "warrant-lint" }`), install with `--rev <rev>` too. `cargo warrant --version` (or `-V`) says which commit the installed binary was built from, and when, so a script can compare it with the pin (#84):

```text
$ cargo warrant --version
cargo-warrant 0.0.0 (db0d429 2026-12-10)
```

`-dirty` follows the commit if the files it was built from had changes; a binary not built from a git checkout of this repository prints `(commit unknown)`. `check`, `facts` and `diff --consumers` print a one-line note on stderr when the workspace's `rev` (in `Cargo.toml` or `dylint.toml`) is not a prefix of the binary's commit; the note changes nothing else, and with a `branch`, `tag` or `path` there is nothing to compare.

On a pull request, also gate on [`cargo warrant diff`](#contract-diff) against the base branch; where agents write the code, with `--fail-on weakened`, so an assertion or a `dylint.toml` entry that makes the check pass is seen before it merges (`check` passes on both). [The diff on a pull request](#the-diff-on-a-pull-request), below, shows the report to the reviewer as well.

It reports an error for each of these, in the lint's style, then `check failed: N errors`:

- an error the lint reported (printed above the report);
- a crate cargo did not get to (because one it depends on failed), since its claims are unchecked;
- a function with claims that relies on an impl with no `#[warrant]` in another crate of the workspace, which the lint takes the trait's table entry's word for, while that crate's own check found the impl does more than the entry: the hole that `cargo dylint` alone can't see, since only markers cross crates (#34);
- a snapshot file that is not what the lint computed (a claim changed and the file was not committed, or the file was edited by hand), a missing one, and one that belongs to no crate (a crate removed or renamed). The files are compared as they were before the run, so a stale committed file fails even where the run rewrote it.
- with a verifier named in `dylint.toml` (`verifier = "flux"`, or the table that pins its commit), a [proofs file](#proofs-from-flux) with an entry whose fingerprint is no longer the function's, or for a function the crate does not have, or one that can't be read or belongs to no crate. Without it, proofs files are not read, and a note says they are there.

On stderr come cargo's progress lines as the build goes (not its progress bar), then the diagnostics, then the report on stdout. When the lint fails a crate, that reads:

```text
    Checking engine v0.1.0 (/work/engine)
error: could not compile `engine` (lib) due to 1 previous error
error: `total` is held to `deterministic` by default but calls `std::collections::HashMap::values`, which is not
   --> engine/src/lib.rs:4:5
...
error: `cargo dylint` reported 1 error, printed above

check failed: 1 error
```

`cargo dylint`'s own `Error: Compilation failed with toolchain ...` block, which would come before the diagnostics and point to a file of the full command in the temporary directory, is left out when the run printed errors that explain the failure, and kept when it did not (a build script that fails, say), there without the file's name (#75). The file, which cargo-dylint leaves behind on every failed build, is removed either way.

For example, with an iterator in `store` that reads the clock without saying so,

```rust
impl Iterator for Ticks {
    type Item = u128;

    fn next(&mut self) -> Option<u128> {
        self.left = self.left.checked_sub(1)?;
        Some(self.start.elapsed().as_nanos())
    }
}
```

`store`'s own build warns (`warrant_impl_exceeds_default`), but `app`, which only sees the table's `pure, deterministic` for `Iterator::next`, passes. `check` joins the two, and points at the call in `app` (#73):

```text
error: `ticking::first_tick` is declared `pure` but calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:13:5
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that
```

and a stale snapshot:

```text
error: `warrant/store.lib.claims` is not what warrant-lint computed for `store (lib)`
  = note: line 24 is `pricing::quote = pure` in the file, and warrant-lint computed `pricing::quote = effects(db_read)`
  = help: warrant-lint writes it when cargo checks `store (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again
```

By default `check` runs on the whole workspace. To check part of it, select packages as cargo does, among `cargo check`'s arguments after a further `--` (#53). In a workspace whose claims live in two small libraries, `a` and `b`, beside a large application crate `client` with none that nothing claimed depends on:

```sh
cargo warrant check -- --all -- -p a -p b           # or: -- --all -- --exclude client
```

This checks `a`, `b` and every workspace member they depend on (the lint runs on each member cargo compiles, so the join above still sees the crates they call), and not `client`. Each target left out is listed, never silently skipped:

```text
note: not checked (not selected): client (bin)

check passed
```

A target left out that has a snapshot file is listed with it (``note: not checked (not selected): tool (lib); its claims snapshot `warrant/tool.lib.claims` is not compared``): the file is neither compared nor taken for an orphan, so a stale one shows up there and not as an error.

The selection is resolved with `cargo tree` before anything is built, so one that matches no package fails at once. A selected target cargo did not get to is still an error. `diff --consumers` and `facts` take the same arguments and list what they leave out the same way; callers in it are not among the consumers.

Exit status: 0 when nothing is found, 1 when something is, 2 when the check could not be made. Not seen: dependencies outside the workspace (their impls stay vouched for by the entry), tests and examples, and what the lint itself does not see (calls inside std through `dyn`, values dropped inside std, `dyn` made in code with no claims); [docs/DESIGN.md](docs/DESIGN.md) (*As built: M2c*) has the list.

### Checking what changed

`--since <base>` (#59, provisional) chooses the packages for you, from a git revision. Run on a pull request against its base, it checks every member with claims, every member with a file changed between `<base>` and the working tree (uncommitted and untracked files count), and the members those depend on; the others are skipped and listed:

```sh
cargo warrant check --since origin/main           # or: --since origin/main -- <dylint args>
```

```text
note: since `origin/main`: checking a (has claims), b (changed) and the members they depend on
note: not checked (not selected): client (bin)

check passed
```

"With claims" is meant widely, because an unclaimed crate is only safe to skip if nothing in it is checked against a claim: a member is checked if it has a snapshot file, a key in `dylint.toml` names it, any of its `.rs` files or manifests mentions `warrant` (other than to `allow` or `expect` a Warrant lint in a `.rs` file, which only hides warnings, so the `#![allow(unknown_lints, warrant_impl_exceeds_default)]` advised above for a crate with no claims does not count; #67), it brings in code from elsewhere (`include!`, `#[path]`, a symbolic link), it depends on a package outside the workspace that uses Warrant, or it may implement a trait with claims from a member it depends on (it names the trait, or uses that member's macros), since such an impl is held to the trait's claims even in a crate with none of its own. A note gives each member's first reason, such as ``client (may implement `sim::Rule`)``. A change to `dylint.toml`, `Cargo.lock`, the root `Cargo.toml`, the toolchain file or `.cargo/` checks the whole workspace, and the note says why. It can't be combined with `-p` or `--exclude`. A skipped crate's warnings are not shown, so if your build denies warnings it may still fail a full check. The argument that skipping is sound, and what it does not cover, is in [docs/DESIGN.md](docs/DESIGN.md) (*Checking part of a workspace since a revision*). In CI the base must be fetched (`actions/checkout` with `fetch-depth: 0`); run the whole check on `main`.

To make the check itself faster, cache what Dylint builds. Under cargo's target directory (`target/`, or wherever `CARGO_TARGET_DIR` points), Dylint checks your workspace in `dylint/target/<toolchain>` (with the lint's pinned nightly, so nothing there is shared with your stable build) and builds the lint in `dylint/libraries/<toolchain>`; its driver is in `~/.dylint_drivers/<toolchain>` (or `DYLINT_DRIVER_PATH`), and a lint named with `--git` is cloned under `$CARGO_HOME/git/checkouts`. Cache `target/dylint` and `~/.dylint_drivers` together, keyed on what decides them:

```yaml
- uses: actions/cache@v4
  with:
    path: |
      ~/.dylint_drivers
      target/dylint
    key: dylint-${{ runner.os }}-${{ hashFiles('Cargo.lock', 'Cargo.toml', 'dylint.toml') }}
    restore-keys: dylint-${{ runner.os }}-
```

A restored cache is safe to use: cargo rechecks a workspace crate whose sources are newer than its output (a fresh checkout's are), and the facts warrant-lint writes beside each crate's output are rewritten with it or rechecked when they come from another version of the lint.

### The diff on a pull request

[`--format markdown`](#as-markdown-for-a-pull-request) (#77) lets a pull request show its claim changes to the reviewer. The simplest way works everywhere, forks included: write the report to the job summary, which GitHub shows on the run's page. The diff builds nothing, so this job needs only stable Rust and runs on a GitHub-hosted runner (never use a self-hosted runner for a public repository's pull requests):

```yaml
name: claims
on: pull_request

jobs:
  diff:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # the base branch, to compare with
      - run: cargo install --locked --git https://github.com/johnbros/warrant cargo-warrant
      - name: cargo warrant diff
        run: |
          status=0
          cargo warrant diff --format markdown --fail-on weakened "origin/$GITHUB_BASE_REF" > diff.md || status=$?
          cat diff.md >> "$GITHUB_STEP_SUMMARY"
          exit "$status"
```

The step fails as the diff does (1 when something is voided or weakened, 2 when the diff could not be made, with the error in the log), so it gates the merge, and the summary is written either way. If the workspace is in a subdirectory, give the step a `working-directory`.

To post the report as a comment on the pull request, and update that one comment on each push, give the job `pull-requests: write` and add a step that finds its earlier comment by a hidden marker:

```yaml
    permissions:
      contents: read
      pull-requests: write   # to post the comment
    steps:
      # ... the steps above, then:
      - name: Post or update the comment
        # A fork's pull request gets a read-only token: its report is in the job summary only.
        if: ${{ !cancelled() && github.event.pull_request.head.repo.full_name == github.repository }}
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
        run: |
          [ -s diff.md ] || exit 0   # the diff could not be made: nothing to post
          marker='<!-- cargo-warrant diff -->'
          { echo "$marker"; cat diff.md; } | jq -Rs '{body: .}' > comment.json
          id=$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$PR/comments" \
            --jq ".[] | select(.body | startswith(\"$marker\")) | .id" | tail -n 1)
          if [ -n "$id" ]; then
            gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" --input comment.json > /dev/null
          else
            gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$PR/comments" --input comment.json > /dev/null
          fi
```

The report stops at 60,000 characters, so it fits a comment (65,536) with the marker. **Forks:** a `pull_request` run from a fork gets a read-only token whatever `permissions` says, so it can't comment; the `if:` skips the step there, and the report is in the job summary. Don't switch to `pull_request_target` for a write token: it runs with the base repository's permissions, and checking out the fork's code under it is unsafe. To comment on forks' pull requests too, upload `diff.md` as an artifact and post it from a second workflow triggered by `workflow_run`, which runs in the base repository with a write token and does not check out the fork's code.

## Layout

| Crate | Purpose | Toolchain |
|---|---|---|
| `warrant-core` | claim vocabulary and grammar, the marker format, claims tables, the snapshot, proofs and wire file formats, the fingerprint, the contract diff, the risk map and `check`'s join | stable |
| `warrant-macros` | the `#[warrant(...)]` attribute | stable |
| `warrant-testing` | round-trip, canonical-form and golden-bytes checks for tests, whose calls back codec claims and kept wire groups | stable |
| `warrant-lint` | the [Dylint](https://github.com/trailofbits/dylint) library that checks claims | pinned nightly |
| `cargo-warrant` | the command line, `cargo warrant diff`, `cargo warrant risk`, `cargo warrant check`, `cargo warrant wire` and `cargo warrant prove` (`check`, `wire`, `prove` and `--consumers` run `cargo dylint`; `prove` runs Flux too) | stable |

## Development

```sh
# stable crates, cargo-warrant included
cargo test

# the lint
cargo install --locked cargo-dylint@6.4.0 dylint-link@6.4.0
cd warrant-lint && cargo test
```

`warrant-lint` picks up its nightly from `warrant-lint/rust-toolchain.toml`. Fixtures are in `warrant-lint/ui/`: the `*_pass.rs` files (and `pass.rs`) must produce no diagnostics, and every other fixture must produce exactly its `.stderr`; `config.rs` and `bad_config.rs` (and the other fixtures with a `*.dylint.toml`) run with the `*.dylint.toml` next to them; `capped_fail.rs` runs under `--cap-lints=warn` and must write no snapshot; `proofs_pass.rs`, `proofs_fail.rs` and `proofs_header_fail.rs` read hand-written proofs files in `warrant-lint/ui/proofs/`, and their snapshots there must stay as committed. `warrant-lint/tests/shop.rs` runs `cargo dylint` on `fixtures/shop/` twice and checks that both runs report exactly the expected diagnostics and write exactly the committed snapshot in `fixtures/shop/warrant/`. `cargo-warrant/tests/diff.rs` commits snapshot files to a temporary git repository and checks `cargo warrant diff`'s output and exit status, and `cargo-warrant/tests/risk.rs` does the same for `cargo warrant risk` and checks the risk map of `fixtures/shop/` against `cargo-warrant/tests/shop_risk.txt` (on a difference it writes the new one in place, to review with `git diff`); they need `git`. `cargo-warrant/tests/version.rs` checks the line `cargo warrant --version` prints. `warrant-lint/tests/fingerprint.rs` runs `cargo warrant facts` on the edits of a small codec the fingerprint's design lists and checks which move a function's fingerprint. `warrant-lint/tests/consumers.rs` builds `cargo-warrant` and runs it with the lint: it checks `cargo warrant facts` on `fixtures/shop/` against `warrant-lint/tests/shop_facts.txt` (on a difference it writes the new one in place, to review with `git diff`), `cargo warrant diff --consumers` on a voiding change to a temporary copy of the shop, `cargo warrant check` on the shop and on a copy with impls in `store` that do more than their entries, used from `app`, with stale snapshot files, and with a type error and then a failing build script in `app` (where `cargo dylint`'s error block is dropped, then kept, and its command file removed), `cargo warrant check --since` on a copy in a git repository with a crate that has no claims, and `cargo warrant check` on a copy with a proofs file, fresh, then with a header that does not match the pin or `pointer_widths`, then stale. `warrant-lint/tests/wire.rs` runs `cargo warrant wire` on `fixtures/wire/`, which must write exactly the committed `fixtures/wire/warrant/codec.lib.wire` (on a difference the new one is left in place, to review with `git diff`), then `check`, `wire`, `wire --keep`, `diff` and `risk` on a copy in a git repository whose shared helper, version constants, field order, tag and imports change, on a copy whose tests stop covering a claim, whose test target breaks and whose codec claims are removed, and on a copy whose kept fingerprints are backed by golden bytes, or not (the fixture's golden tests run with `cargo test`, and must leave `fixtures/wire/codec/golden/` as committed). `warrant-testing/tests/faults.rs` runs the checks on codecs with known faults, and `warrant-testing/tests/golden.rs` the golden-bytes check. The `tested_*` fixtures are built as test harnesses (`--test`). `warrant-lint/tests/prove.rs` runs `cargo warrant prove` on a copy of `fixtures/fx/` with no Flux, reading what Flux wrote when it ran on the fixture at 32 and 64 bits, recorded in `cargo-warrant/tests/flux/` (`WARRANT_PROVE_REPLAY`): `prove` must write the committed `fixtures/fx/warrant/fx.lib.proofs` and `fx.bin.proofs` (the binary checked in a further run, #110) and exit 1, and `check` and `prove --check` must pass, then fail once `mul24` changes; `--lib` and `--bin` prove one target, and with the binary's run left out of the recording, `prove` reports it not checked and exits 2; with Flux installed at the pinned commit, `cargo test --test prove -- --ignored` runs the real one. To record again after a Flux upgrade, run `WARRANT_PROVE_RECORD=<repo>/cargo-warrant/tests/flux cargo warrant prove` in the fixture.

## Roadmap

1. **Effects within one crate** (done)
2. **Contract diff** between two git revisions: which warrants are voided, which consumers are affected (done: [`cargo warrant diff`](#contract-diff), with [`--consumers`](#who-a-voided-claim-affects), and [`cargo warrant check`](#checking-in-ci))
3. **Warrant metadata**: proven / asserted / silenced per claim (tested is used by codec claims since M4b, and kept wire groups with golden bytes since M4c, and monitored stays reserved for a later level, #62), and the risk map of unwarranted claims (done: [`cargo warrant risk`](#risk-map), reading [proofs from Flux](#proofs-from-flux), #47, and writing them, [`cargo warrant prove`](#running-flux-cargo-warrant-prove); [design](docs/DESIGN.md#milestone-3-warrant-metadata-design))
4. **Edges**: claims that survive serialization, for any codec: a change to what a codec writes or reads needs a version bump, proven by a fingerprint of its code (shared with the Flux proofs, [design](docs/DESIGN.md#fingerprints-design)); round trip and canonical form as claims backed by tests; value claims of serde types later (in progress: the version-bump check, M4a, is built, [`cargo warrant wire`](#versioned-encodings), round trip and canonical form, M4b, [tested](#round-trip-and-canonical-form), and golden bytes for kept fingerprints, M4c, [built](#golden-bytes-for-a-kept-fingerprint); [design](docs/DESIGN.md#milestone-4-edges-design))
5. Agents open the follow-up PRs on affected consumers

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
