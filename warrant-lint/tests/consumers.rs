//! Runs `cargo-warrant` on `fixtures/shop` with this lint library: the
//! facts the lint writes for each unit, joined and printed by path
//! (`cargo warrant facts`), and `cargo warrant diff --consumers` on a
//! voiding change made to a temporary copy of the fixture (Milestone 2,
//! M2b, #49); `cargo warrant check` on the fixture, and on a temporary copy
//! with impls in `store` that do more than the table's entries, used from
//! functions with claims in `app`, and with a stale snapshot (M2c, #50),
//! then with a type error and a failing build script in `app`, which
//! decide whether `cargo dylint`'s error block is printed (#75); `check` on
//! part of a temporary copy, selected with `-p` and
//! `--exclude` (#53); and `check --since` on a copy in a repository with a
//! crate that has no claims (#59); and `facts` and `check` on a temporary
//! workspace that decodes through a facade crate's re-exported traits
//! (#87, #88); and `check`'s warnings about keys of `dylint.toml` that name
//! nothing, whatever cargo had cached (#126).
//!
//! These live with the lint rather than with `cargo-warrant` because they
//! need `cargo-dylint` (and `dylint-link`) on `PATH`, as `tests/shop.rs`
//! does. `cargo-warrant` is built from the root workspace, with the
//! toolchain the root directory selects.
//!
//! Hashes in the facts depend on cargo's metadata hash, which differs
//! between machines, so the test compares the dump, which prints paths. When
//! the dump changes on purpose, the test fails and leaves the new one in
//! `tests/shop_facts.txt`; review it with `git diff` and commit it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};

/// The two tests share `fixtures/shop`'s target directory, so they take
/// turns.
static TURN: Mutex<()> = Mutex::new(());

/// The facts of `fixtures/shop`, joined and printed by path.
const DUMP: &str = "tests/shop_facts.txt";

#[test]
fn shop_facts() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let output = warrant(&fixture_dir(), &["facts"], &[]);
    let dump = stdout(&output);
    assert!(
        output.status.success(),
        "`cargo warrant facts` failed\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The fixture's deliberate violations are reported, re-rendered.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error: `receipt::receipt_total` is declared `pure` but calls"),
        "the diagnostics are not printed:\n{stderr}"
    );
    let expected_file = Path::new(env!("CARGO_MANIFEST_DIR")).join(DUMP);
    let expected = std::fs::read_to_string(&expected_file).unwrap_or_default();
    if dump != expected {
        std::fs::write(&expected_file, &dump).expect("writable expected dump");
        panic!(
            "the facts of fixtures/shop differ from {DUMP}; the new dump is in place: review it \
             with `git diff`, and commit it if it is right"
        );
    }
}

/// A change to a copy of the shop that voids `store::pricing::quote`'s
/// claim (it gains `db_write`), widens one caller's claim with it, and
/// removes the claim of `store::pricing::apply_discount`, which still
/// exists: its caller in `app` breaks, since another crate's function with no
/// claims is unknown, while `store::orders::place_order`, in its own crate,
/// followed its body and found nothing beyond its claims (#66). `quote`'s callers in `app` include one of each kind: those
/// already in the fixture, and those `QUOTES` adds before the base commit.
/// It also widens the `dylint.toml` entry that gives `store::legacy::sku`
/// its claims, whose line is marked `table` (#52).
const REPORT: &str = "\
app (bin)
  voided:
    quote_with_tax = effects(db_read) -> effects(db_read, db_write)  # warn(warrant_unknown_callee)
      effect added: db_write
      consumers:
        app (bin)
          unclaimed: main
store (lib)
  voided:
    legacy::sku = effects(db_read) -> effects(db_read, network)  # table
      effect added: network
      consumers:
        app (bin)
          breaks: receipt::receipt_sku = pure
          breaks: sku_for = effects(db_read)
    removed: pricing::apply_discount = pure
      still a function at head: it lost its claims or its coverage
      consumers:
        app (bin)
          breaks: receipt::receipt_line = pure
        store (lib)
          absorbed: orders::place_order = effects(db_read, db_write)
          propagated: pricing::quote = effects(db_read, db_write)
    pricing::quote = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          breaks: first_listed = effects(db_read)
          breaks: publish_price = idempotent, effects(db_read, fs)
          breaks: quote_and_log = effects(db_read, fs)
          propagated: quote_with_tax = effects(db_read, db_write)  # warn(warrant_unknown_callee)
          absorbed: quotes::quote_and_save = effects(db_read, db_write)
          silenced: quotes::quote_quietly = effects(db_read)  # allow(warrant_effects)
          unclaimed: quotes::quote_twice
          asserted: quotes::requote = assert(idempotent), effects(db_read, db_write)
          breaks: reprice = idempotent, effects(db_read, db_write)
          absorbed: quotes::twice_and_save = effects(db_read, db_write)  (through quotes::quote_twice)
";

/// Callers of `quote` the fixture lacks, added to `app` in the copy.
const QUOTES: &str = r#"//! Callers of `store::pricing::quote`.

use store::{db, pricing};
use warrant_macros::warrant;

#[warrant(effects(db_read, db_write))]
pub fn quote_and_save(item: u32) {
    let price = pricing::quote(item);
    db::save_order(item, price);
}

#[warrant(assert(idempotent), effects(db_read, db_write))]
pub fn requote(item: u32) {
    let price = pricing::quote(item);
    db::set_price(item, price);
}

#[warrant(effects(db_read))]
#[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
pub fn quote_quietly(item: u32) {
    let price = pricing::quote(item);
    db::save_order(item, price);
}

pub fn quote_twice(item: u32) -> u32 {
    pricing::quote(item) + pricing::quote(item)
}

#[warrant(effects(db_read, db_write))]
pub fn twice_and_save(item: u32) {
    db::save_order(item, quote_twice(item));
}
"#;

#[test]
fn consumers_of_a_voiding_change() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let repo = Path::new(env!("CARGO_TARGET_TMPDIR")).join("consumers");
    if repo.exists() {
        std::fs::remove_dir_all(&repo).unwrap();
    }
    let shop = repo.join("shop");
    copy_shop(&shop);
    std::fs::write(shop.join("app/src/quotes.rs"), QUOTES).unwrap();
    edit(&shop.join("app/src/main.rs"), |text| {
        text.replace("mod receipt;\n", "mod quotes;\nmod receipt;\n")
            .replace(
                "    game::position_hash(sim::Pos(1), &mut Default::default());\n",
                "    game::position_hash(sim::Pos(1), &mut Default::default());\n    \
                 quotes::quote_and_save(1);\n    quotes::requote(1);\n    \
                 quotes::quote_quietly(1);\n    quotes::twice_and_save(1);\n",
            )
    });
    // The snapshot with the new callers' lines is the base.
    let output = warrant(&shop, &["facts"], &[]);
    assert!(
        output.status.success(),
        "`cargo warrant facts` failed\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["init", "--quiet"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "base"]);

    edit(&shop.join("store/src/pricing.rs"), |text| {
        text.replace(
            "/// Takes `percent` off `price`.\n#[warrant(pure)]\n",
            "/// Takes `percent` off `price`.\n",
        )
        .replace(
            "#[warrant(effects(db_read))]\npub fn quote(item: u32) -> u32 {\n    \
             apply_discount(db::load_price(item), 10)\n}",
            "#[warrant(effects(db_read, db_write))]\npub fn quote(item: u32) -> u32 {\n    \
             let price = apply_discount(db::load_price(item), 10);\n    \
             db::save_order(item, price);\n    price\n}",
        )
    });
    edit(&shop.join("app/src/main.rs"), |text| {
        text.replace(
            "#[warrant(effects(db_read))]\nfn quote_with_tax",
            "#[warrant(effects(db_read, db_write))]\nfn quote_with_tax",
        )
    });
    edit(&shop.join("dylint.toml"), |text| {
        text.replace(
            "\"store::legacy::*\" = \"effects(db_read)\"",
            "\"store::legacy::*\" = \"effects(db_read, network)\"",
        )
    });

    let output = warrant(&shop, &["diff", "--consumers", "HEAD"], &[]);
    assert_eq!(
        stdout(&output),
        REPORT,
        "\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "something is voided");
    // The lint's findings agree: the callers classified `breaks` are
    // reported, the others are not.
    let stderr = String::from_utf8_lossy(&output.stderr);
    for reported in [
        "error: `quote_and_log` calls `store::pricing::quote`, which has effect `db_write`",
        "error: `reprice` is declared `idempotent` but calls `store::pricing::quote`",
        "error: `receipt::receipt_line` is declared `pure` but calls \
         `store::pricing::apply_discount`",
        "error: `sku_for` calls `store::legacy::sku`, which has effect `network`",
        // Through a lazy static's initialiser (#85).
        "error: `first_listed` implicitly forces `PRICE_LIST`, whose initialiser calls \
         `store::pricing::quote`, which has effect `db_write`",
    ] {
        assert!(
            stderr.contains(reported),
            "not reported: {reported}\n{stderr}"
        );
    }
    for name in [
        "`quotes::quote_and_save`",
        "`quotes::requote`",
        "`quotes::quote_quietly`",
        "`orders::place_order`",
    ] {
        assert!(!stderr.contains(name), "{name} is reported\n{stderr}");
    }

    // Without the diff's head being the working tree, there are no facts.
    let output = warrant(&shop, &["diff", "--consumers", "HEAD", "HEAD"], &[]);
    assert_eq!(output.status.code(), Some(2));

    // A unit whose facts are missing (last checked by a lint that wrote
    // none) is checked again, and the report is the same.
    let dylint = shop.join("target/dylint/target");
    let mut removed = 0;
    for file in files_under(&dylint) {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("store-") && name.ends_with(".warrant-facts") {
            std::fs::remove_file(&file).unwrap();
            removed += 1;
        }
    }
    assert!(removed > 0, "no facts file of `store` in {dylint:?}");
    let output = warrant(&shop, &["diff", "--consumers", "HEAD"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warrant: rechecking store: "),
        "no recheck:\n{stderr}"
    );
    assert_eq!(stdout(&output), REPORT, "\n{stderr}");
}

/// `cargo warrant check` on the fixture itself: its snapshot is fresh and
/// nothing is vouched for beyond what it does, but `app`'s deliberate
/// violations fail the lint, so `check` fails too.
#[test]
fn check_the_shop() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (output, left) = warrant_in_temp(&fixture_dir(), &["check"], "check_the_shop");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stdout(&output),
        "error: `cargo dylint` reported 14 errors, printed above\n\ncheck failed: 1 error\n",
        "\n{stderr}"
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("error: `receipt::receipt_total` is declared `pure` but calls"),
        "the diagnostics are not printed:\n{stderr}"
    );
    // The build failed, as cargo says, but `cargo dylint`'s error block for
    // it, which would come before the diagnostics, is left out (#75), and
    // so is the backtrace `RUST_BACKTRACE` would add to it.
    assert!(
        stderr.contains("error: could not compile `app` (bin \"app\")"),
        "\n{stderr}"
    );
    assert_no_error_block(&stderr);
    // The command file the block named is removed.
    assert_eq!(left, Vec::<PathBuf>::new(), "\n{stderr}");
}

/// Asserts that `stderr` has none of `cargo dylint`'s error block (#75).
fn assert_no_error_block(stderr: &str) {
    for part in [
        "Compilation failed",
        "Caused by:",
        "`cargo` command failed",
        "the full command",
        "Stack backtrace",
    ] {
        assert!(
            !stderr.contains(part),
            "`cargo dylint`'s error block is there: {part}\n{stderr}"
        );
    }
}

/// Added to a copy of the shop's `store`: impls with no `#[warrant]` that do
/// more than the table's entries for their trait methods.
const TICKS: &str = r#"//! A clock read one tick per step, a bell that rings when dropped, a chime
//! that rings through a helper, a weight cloned with `f64::max`, and a hook
//! run when dropped, by impls with no `#[warrant]` of their own: each does
//! more than the built-in table's claims for its trait method, or, for the
//! hook, may.

use std::time::Instant;
use warrant_macros::warrant;

/// Ticks of the monotonic clock since `start`.
pub struct Ticks {
    start: Instant,
    left: u32,
}

impl Ticks {
    /// `left` ticks counted from `start`.
    #[warrant(pure, deterministic)]
    pub fn from(start: Instant, left: u32) -> Ticks {
        Ticks { start, left }
    }
}

impl Iterator for Ticks {
    type Item = u128;

    /// Reads the clock: more than the table's `pure, deterministic` for
    /// `Iterator::next`.
    fn next(&mut self) -> Option<u128> {
        self.left = self.left.checked_sub(1)?;
        Some(self.start.elapsed().as_nanos())
    }
}

/// Rings when dropped.
pub struct Bell;

impl Drop for Bell {
    /// Prints: more than the table's `pure, deterministic` for `Drop::drop`.
    fn drop(&mut self) {
        println!("ding");
    }
}

/// Chimes when dropped, through a helper with no claims, which the quiet
/// check of `drop` follows (#54).
pub struct Chime;

fn chime() {
    println!("chime");
}

impl Drop for Chime {
    fn drop(&mut self) {
        chime();
    }
}

/// A weight whose `clone` is `pure` but not `deterministic`: `f64::max`
/// may return either zero. All it misses is a property, so `store`'s build
/// does not warn about it.
pub struct Weight(pub f64);

impl Clone for Weight {
    fn clone(&self) -> Weight {
        Weight(self.0.max(0.0))
    }
}

/// Runs a function when dropped, through a helper. What the function does
/// is unknown, so `drop` may do more than the table's claims (#54, #56).
pub struct Hook(pub fn());

fn fire(hook: &Hook) {
    (hook.0)();
}

impl Drop for Hook {
    fn drop(&mut self) {
        fire(self);
    }
}
"#;

/// Added to a copy of the shop's `app`: functions with claims that use
/// `TICKS`'s types, each accepted by the lint alone (#34).
const TICKING: &str = r#"//! Functions with claims that use `store::ticks`, whose impls have no
//! `#[warrant]` and do more than the table's entries for their trait
//! methods. Only markers cross crates, so the lint takes the entries' word
//! for them here.

#![allow(dead_code)]

use store::ticks::{Bell, Chime, Hook, Ticks, Weight};
use warrant_macros::warrant;

#[warrant(pure)]
pub fn first_tick(ticks: &mut Ticks) -> Option<u128> {
    ticks.next()
}

#[warrant(pure, deterministic)]
pub fn total(ticks: Ticks) -> u128 {
    let mut total = 0;
    for tick in ticks {
        total += tick;
    }
    total
}

#[warrant(pure)]
pub fn tick_count(ticks: Ticks) -> usize {
    ticks.count()
}

#[warrant(pure)]
pub fn boxed(ticks: Ticks) -> Box<dyn Iterator<Item = u128>> {
    Box::new(ticks)
}

#[warrant(pure)]
pub fn ring(bell: Bell) -> u32 {
    let _bell = bell;
    1
}

#[warrant(deterministic)]
pub fn weigh(weight: &Weight) -> Weight {
    weight.clone()
}

/// `pure` without `deterministic`: `Weight`'s `clone` keeps to that.
#[warrant(pure)]
pub fn weigh_roughly(weight: &Weight) -> Weight {
    weight.clone()
}

/// An iterator with no `#[warrant]` over another crate's: its own quiet
/// check takes the table's word for `Ticks`'s `next`, so it keeps to the
/// entry, and calls to it are given the entry's claims.
pub struct Every(pub Ticks);

impl Iterator for Every {
    type Item = u128;

    fn next(&mut self) -> Option<u128> {
        self.0.next()
    }
}

#[warrant(pure, deterministic)]
pub fn any_tick(ticks: Ticks) -> bool {
    Every(ticks).next().is_some()
}

/// The same through a local helper with no claims (#54): the quiet check of
/// `Each`'s `next` follows the call into `advance`, and takes the table's
/// word for `Ticks`'s `next` there.
pub struct Each(pub Ticks);

fn advance(ticks: &mut Ticks) -> Option<u128> {
    ticks.next()
}

impl Iterator for Each {
    type Item = u128;

    fn next(&mut self) -> Option<u128> {
        advance(&mut self.0)
    }
}

#[warrant(pure, deterministic)]
pub fn each_tick(ticks: Ticks) -> bool {
    Each(ticks).next().is_some()
}

#[warrant(pure)]
pub fn chime_once(chime: Chime) -> u32 {
    let _chime = chime;
    1
}

/// `Hook`'s `drop` only may do more, and `check` says so (#56).
#[warrant(pure)]
pub fn hook_once(hook: Hook) -> u32 {
    let _hook = hook;
    1
}
"#;

/// What `cargo warrant check` reports on the copy with `TICKS` and
/// `TICKING`: the lint's errors (the shop's own), then each place in
/// `ticking` that took a table entry's word for an impl in `store` that
/// does more, or may.
const HOLE: &str = r##"error: `cargo dylint` reported 14 errors, printed above

error: `ticking::any_tick` is declared `deterministic` and `pure` but calls `<ticking::Every as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:67:5
  = note: in `app`, `<ticking::Every as std::iter::Iterator>::next` has no `#[warrant]` claim, and was checked against the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`, taking the table's word for what it calls: it calls `<store::ticks::Ticks as std::iter::Iterator>::next`
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::boxed` is declared `pure` but converts `store::ticks::Ticks` to `dyn std::iter::Iterator<Item = u128>`, so calls through it may run `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:32:5
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::chime_once` is declared `pure` but drops a value of type `store::ticks::Chime`, running `<store::ticks::Chime as std::ops::Drop>::drop`, whose claims are unknown
  --> app/src/ticking.rs:94:9
  = note: in `store`, `<ticks::Chime as std::ops::Drop>::drop` has no `#[warrant]` claim, and does more than the claims the table gives `std::ops::Drop::drop`, `deterministic, pure`
  = note: it calls `ticks::chime`, which calls `std::io::_print`, which has effect `console`
  = note: the claims on `std::ops::Drop::drop` come from the built-in table: `"std::ops::Drop::drop" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Chime as std::ops::Drop>::drop` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::each_tick` is declared `deterministic` and `pure` but calls `<ticking::Each as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:89:5
  = note: in `app`, `<ticking::Each as std::iter::Iterator>::next` has no `#[warrant]` claim, and was checked against the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`, taking the table's word for what it calls: it calls `ticking::advance`, which calls `<store::ticks::Ticks as std::iter::Iterator>::next`
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::first_tick` is declared `pure` but calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:13:5
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::hook_once` is declared `pure` but drops a value of type `store::ticks::Hook`, running `<store::ticks::Hook as std::ops::Drop>::drop`, whose claims are unknown
  --> app/src/ticking.rs:101:9
  = note: in `store`, `<ticks::Hook as std::ops::Drop>::drop` has no `#[warrant]` claim, and calls a function value of type `fn()` (through `ticks::fire`), whose claims are unknown, so it may do more than the claims the table gives `std::ops::Drop::drop`, `deterministic, pure`
  = note: it calls `ticks::fire`, which calls a function value of type `fn()`, whose effects are unknown
  = note: the claims on `std::ops::Drop::drop` come from the built-in table: `"std::ops::Drop::drop" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Hook as std::ops::Drop>::drop` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::ring` is declared `pure` but drops a value of type `store::ticks::Bell`, running `<store::ticks::Bell as std::ops::Drop>::drop`, whose claims are unknown
  --> app/src/ticking.rs:37:9
  = note: in `store`, `<ticks::Bell as std::ops::Drop>::drop` has no `#[warrant]` claim, and does more than the claims the table gives `std::ops::Drop::drop`, `deterministic, pure`
  = note: it calls `std::io::_print`, which has effect `console`
  = note: the claims on `std::ops::Drop::drop` come from the built-in table: `"std::ops::Drop::drop" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Bell as std::ops::Drop>::drop` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::tick_count` is declared `pure` but calls `std::iter::Iterator::count`, which may call `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:27:5
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::total` is declared `deterministic` and `pure` but calls `<store::ticks::Ticks as std::iter::Iterator>::next`, whose claims are unknown
  --> app/src/ticking.rs:19:17
  = note: in `store`, `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim, and does more than the claims the table gives `std::iter::Iterator::next`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: the claims on `std::iter::Iterator::next` come from the built-in table: `"std::iter::Iterator::next" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<ticks::Ticks as std::iter::Iterator>::next` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

error: `ticking::weigh` is declared `deterministic` but calls `<store::ticks::Weight as std::clone::Clone>::clone`, which is not
  --> app/src/ticking.rs:43:5
  = note: in `store`, `<ticks::Weight as std::clone::Clone>::clone` has no `#[warrant]` claim, and does more than the claims the table gives `std::clone::Clone::clone`, `deterministic, pure`
  = note: it calls `f64::max`, which is not `deterministic`
  = note: the claims on `std::clone::Clone::clone` come from the built-in table: `"std::clone::Clone::clone" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `app (bin)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are checked as if it claimed `pure`
  = help: declare what `<ticks::Weight as std::clone::Clone>::clone` does with `#[warrant(...)]` in `store`; code that calls it is then checked against that

check failed: 11 errors
"##;

/// What `check` reports on the copy, without `TICKS` and `TICKING`, once
/// its snapshot is stale: files edited by hand (one in a crate cargo checks
/// again, so the lint has written it again, and one not), one deleted, and
/// an orphan.
const STALE: &str = r##"error: `cargo dylint` reported 14 errors, printed above

error: `warrant/app.bin.claims` is not what warrant-lint computed for `app (bin)`
  = note: line 8 is `cart_total = deterministic, pure` in the file, and warrant-lint computed `cart_total = pure`
  = help: warrant-lint wrote it again in this run: review the change, and commit `warrant/app.bin.claims`

error: `warrant/old.lib.claims` belongs to no crate checked in this run
  = note: a crate or binary removed from the workspace, or renamed, leaves its file behind; warrant-lint never removes it
  = help: delete `warrant/old.lib.claims`, and commit that

error: `warrant/sim.lib.claims` is missing: warrant-lint computed a claims snapshot for `sim (lib)`
  = help: warrant-lint writes it when cargo checks `sim (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again

error: `warrant/store.lib.claims` is not what warrant-lint computed for `store (lib)`
  = note: line 25 is `pricing::quote = pure` in the file, and warrant-lint computed `pricing::quote = effects(db_read)`
  = help: warrant-lint writes it when cargo checks `store (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again

check failed: 5 errors
"##;

/// `cargo warrant check` on a copy of the shop with `TICKS` and `TICKING`,
/// which the lint alone accepts, then with a stale snapshot, then with a
/// type error and a failing build script (#75).
#[test]
fn check_a_copy_of_the_shop() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let shop = Path::new(env!("CARGO_TARGET_TMPDIR")).join("check");
    if shop.exists() {
        std::fs::remove_dir_all(&shop).unwrap();
    }
    copy_shop(&shop);
    std::fs::write(shop.join("store/src/ticks.rs"), TICKS).unwrap();
    edit(&shop.join("store/src/lib.rs"), |text| {
        text.replace("pub mod pricing;\n", "pub mod pricing;\npub mod ticks;\n")
    });
    std::fs::write(shop.join("app/src/ticking.rs"), TICKING).unwrap();
    edit(&shop.join("app/src/main.rs"), |text| {
        text.replace("mod receipt;\n", "mod receipt;\nmod ticking;\n")
    });

    // The lint alone: `store` is warned that its impls do more than the
    // table's entries (all but `Weight`'s `clone`, which misses only a
    // property, and `Hook`'s `drop`, which may), and nothing in `ticking`
    // is reported.
    let output = warrant(&shop, &["facts"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "\n{stderr}");
    for warned in [
        "warning: `<ticks::Ticks as std::iter::Iterator>::next` has no `#[warrant]` claim",
        "warning: `<ticks::Bell as std::ops::Drop>::drop` has no `#[warrant]` claim",
        "warning: `<ticks::Chime as std::ops::Drop>::drop` has no `#[warrant]` claim, and does \
         more than",
        "warning: `<ticks::Hook as std::ops::Drop>::drop` has no `#[warrant]` claim, and calls a \
         function value of type `fn()` (through `ticks::fire`), whose claims are unknown, so it may do \
         more than the claims the table gives `std::ops::Drop::drop`",
    ] {
        assert!(stderr.contains(warned), "not warned: {warned}\n{stderr}");
    }
    assert!(!stderr.contains("Weight"), "\n{stderr}");
    assert!(!stderr.contains("ticking::"), "\n{stderr}");

    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), HOLE, "\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
    // Two runs give the same report.
    let again = warrant(&shop, &["check"], &[]);
    assert_eq!(stdout(&again), HOLE);

    // Back to the shop as it is, whose snapshot the lint writes again.
    std::fs::remove_file(shop.join("store/src/ticks.rs")).unwrap();
    std::fs::remove_file(shop.join("app/src/ticking.rs")).unwrap();
    for file in ["store/src/lib.rs", "app/src/main.rs"] {
        std::fs::copy(fixture_dir().join(file), shop.join(file)).unwrap();
    }
    let output = warrant(&shop, &["facts"], &[]);
    assert!(output.status.success());

    // A stale snapshot. Only `app`'s source changes, so cargo checks only
    // `app` again, and the lint writes only its file.
    let dir = shop.join("warrant");
    edit(&dir.join("store.lib.claims"), |text| {
        text.replace(
            "pricing::quote = effects(db_read)\n",
            "pricing::quote = pure\n",
        )
    });
    edit(&dir.join("app.bin.claims"), |text| {
        text.replace("cart_total = pure\n", "cart_total = deterministic, pure\n")
    });
    edit(&shop.join("app/src/audit.rs"), |text| {
        format!("{text}\n// Changed.\n")
    });
    std::fs::remove_file(dir.join("sim.lib.claims")).unwrap();
    std::fs::write(dir.join("old.lib.claims"), "# a crate since removed\n").unwrap();
    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), STALE, "\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
    // `check` itself writes nothing.
    assert!(!dir.join("sim.lib.claims").exists());

    // A type error in `app`: rustc's error explains the failure, and is
    // counted, so `cargo dylint`'s error block is left out (#75).
    let audit = shop.join("app/src/audit.rs");
    edit(&audit, |text| {
        format!("{text}\npub fn broken() -> u32 {{\n    \"no\"\n}}\n")
    });
    let (output, left) = warrant_in_temp(&shop, &["check"], "check_type_error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error[E0308]: mismatched types"),
        "\n{stderr}"
    );
    assert!(
        stdout(&output).starts_with("error: `cargo dylint` reported "),
        "{}\n{stderr}",
        stdout(&output)
    );
    assert_no_error_block(&stderr);
    assert_eq!(left, Vec::<PathBuf>::new(), "\n{stderr}");
    std::fs::copy(fixture_dir().join("app/src/audit.rs"), &audit).unwrap();

    // A build script of `app` that fails: no diagnostic says why the build
    // failed, so the block is kept, but without the command file, which is
    // removed.
    std::fs::write(
        shop.join("app/build.rs"),
        "fn main() {\n    std::process::exit(1);\n}\n",
    )
    .unwrap();
    let (output, left) = warrant_in_temp(&shop, &["check"], "check_build_script");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout(&output).starts_with("error: `cargo dylint` failed, printed above\n"),
        "{}\n{stderr}",
        stdout(&output)
    );
    assert!(
        stderr.contains("error: failed to run custom build command for `app v0.0.0"),
        "\n{stderr}"
    );
    // Where it was, after cargo's lines and before the diagnostics (here
    // only warnings). cargo-dylint prints `Error: \rError: `, to print over
    // `std`'s prefix.
    let block = "error: failed to run custom build command for `app v0.0.0";
    let block = stderr
        .find("Error: \rError: ")
        .filter(|start| stderr[..*start].contains(block))
        .map(|start| &stderr[start..])
        .unwrap_or_else(|| panic!("no error block after cargo's error\n{stderr}"));
    assert!(
        block.starts_with(
            "Error: \rError: Compilation failed with toolchain \
             `nightly-2026-10-01-x86_64-unknown-linux-gnu`\n\
             \n\
             Caused by:\n    \
             `cargo` command failed\n"
        ),
        "\n{stderr}"
    );
    assert!(!stderr.contains("the full command"), "\n{stderr}");
    assert_eq!(left, Vec::<PathBuf>::new(), "\n{stderr}");
    std::fs::remove_file(shop.join("app/build.rs")).unwrap();
}

/// What `check -p store` reports on a copy of the shop: `store` depends
/// on no other member, and passes; the members left out are listed.
const PART: &str = "\
note: not checked (not selected): app (bin); its claims snapshot `warrant/app.bin.claims` is not compared
note: not checked (not selected): labels (lib)
note: not checked (not selected): sim (lib); its claims snapshot `warrant/sim.lib.claims` is not compared

check passed
";

/// What `check --exclude app` reports once `app`'s and `store`'s snapshot
/// files are edited by hand and an orphan added: `app`'s file is listed as
/// not compared, `store`'s is an error, and so is the orphan.
const EXCLUDED: &str = r##"note: not checked (not selected): app (bin); its claims snapshot `warrant/app.bin.claims` is not compared

error: `warrant/old.lib.claims` belongs to no crate checked in this run
  = note: a crate or binary removed from the workspace, or renamed, leaves its file behind; warrant-lint never removes it
  = help: delete `warrant/old.lib.claims`, and commit that

error: `warrant/store.lib.claims` is not what warrant-lint computed for `store (lib)`
  = note: line 25 is `pricing::quote = pure` in the file, and warrant-lint computed `pricing::quote = effects(db_read)`
  = help: warrant-lint writes it when cargo checks `store (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again

check failed: 2 errors
"##;

/// What `check -p app` reports with the same files: `app` and every member
/// it depends on are checked, so all of it is compared, and `app`'s
/// deliberate violations fail the lint.
const WITH_DEPENDENCIES: &str = r##"error: `cargo dylint` reported 14 errors, printed above

error: `warrant/app.bin.claims` is not what warrant-lint computed for `app (bin)`
  = note: line 8 is `cart_total = deterministic, pure` in the file, and warrant-lint computed `cart_total = pure`
  = help: warrant-lint wrote it again in this run: review the change, and commit `warrant/app.bin.claims`

error: `warrant/old.lib.claims` belongs to no crate checked in this run
  = note: a crate or binary removed from the workspace, or renamed, leaves its file behind; warrant-lint never removes it
  = help: delete `warrant/old.lib.claims`, and commit that

error: `warrant/store.lib.claims` is not what warrant-lint computed for `store (lib)`
  = note: line 25 is `pricing::quote = pure` in the file, and warrant-lint computed `pricing::quote = effects(db_read)`
  = help: warrant-lint writes it when cargo checks `store (lib)` again, which it did not in this run; restore the committed file, or change a source file of the crate and run again

check failed: 4 errors
"##;

/// `cargo warrant check` on part of a copy of the shop, selected with
/// cargo's `-p` and `--exclude` (#53).
#[test]
fn check_part_of_the_shop() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let shop = Path::new(env!("CARGO_TARGET_TMPDIR")).join("part");
    if shop.exists() {
        std::fs::remove_dir_all(&shop).unwrap();
    }
    copy_shop(&shop);

    // Only `store` is built.
    let output = warrant(&shop, &["check"], &["-p", "store"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), PART, "\n{stderr}");
    assert_eq!(output.status.code(), Some(0));
    assert!(stderr.contains("Checking store v0.0.0"), "\n{stderr}");
    for other in ["Checking app", "Checking sim", "labels v0.0.0"] {
        assert!(!stderr.contains(other), "{other}\n{stderr}");
    }
    // The dump lists them too.
    let output = warrant(&shop, &["facts"], &["-p", "store"]);
    let dump = stdout(&output);
    assert!(
        dump.starts_with(
            "note: not checked (not selected): app (bin)\nnote: not checked (not selected): \
             labels (lib)\nnote: not checked (not selected): sim (lib)\nstore (lib)\n"
        ),
        "{dump}"
    );

    // `--exclude` alone, as `cargo-warrant` adds `--workspace`.
    let dir = shop.join("warrant");
    edit(&dir.join("store.lib.claims"), |text| {
        text.replace(
            "pricing::quote = effects(db_read)\n",
            "pricing::quote = pure\n",
        )
    });
    edit(&dir.join("app.bin.claims"), |text| {
        text.replace("cart_total = pure\n", "cart_total = deterministic, pure\n")
    });
    std::fs::write(dir.join("old.lib.claims"), "# a crate since removed\n").unwrap();
    let output = warrant(&shop, &["check"], &["--exclude", "app"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), EXCLUDED, "\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr.contains("Checking app"), "\n{stderr}");

    // The members `app` depends on are checked with it.
    let output = warrant(&shop, &["check"], &["-p", "app"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), WITH_DEPENDENCIES, "\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
}

/// Added to a copy of the shop: a crate like a game's client, which uses
/// `sim` and has no claims, so nothing checks it unless it changes. It
/// silences `warrant_impl_exceeds_default` at its root as the README
/// advises such a crate to, which does not select it (#67).
const VIEWER: &str = "\
//! Draws the game: no claims of its own, and nothing with claims uses it.

#![allow(unknown_lints, warrant_impl_exceeds_default)]

/// Where to draw a position, one frame on.
pub fn frame(pos: sim::Pos) -> sim::Pos {
    sim::step(pos, 1)
}
";

/// `VIEWER` once it implements `sim::Rule`, whose default claims (`pure,
/// deterministic`) its unannotated impl is held to, and breaks: a body the
/// lint checks in a crate with no claims of its own.
const VIEWER_RULE: &str = "\
//! Draws the game: no claims of its own, and nothing with claims uses it.

#![allow(unknown_lints, warrant_impl_exceeds_default)]

/// Where to draw a position, one frame on.
pub fn frame(pos: sim::Pos) -> sim::Pos {
    sim::step(pos, 1)
}

/// Shows each move. VIOLATION: `sim::Rule::apply` is `pure, deterministic`.
pub struct Shown;

impl sim::Rule for Shown {
    fn apply(&self, pos: sim::Pos) -> sim::Pos {
        println!(\"{}\", pos.0);
        pos
    }
}
";

/// What `check --since HEAD` says when only `sim` changed: `viewer` has no
/// claims, nothing checked depends on it, and it is left out. `labels` is
/// selected because its docs mention `warrant`.
const SINCE_SIM: &str = "\
note: since `HEAD`: checking app (has claims), labels (mentions `warrant`), sim (changed), store (has claims) and the members they depend on
note: not checked (not selected): viewer (lib)

error: `cargo dylint` reported 14 errors, printed above

check failed: 1 error
";

/// `cargo warrant check --since` on a copy of the shop in a git repository
/// (the workspace in a subdirectory of it), with `viewer` added (#59).
#[test]
fn check_since_a_revision() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let repo = Path::new(env!("CARGO_TARGET_TMPDIR")).join("since");
    if repo.exists() {
        std::fs::remove_dir_all(&repo).unwrap();
    }
    let shop = repo.join("shop");
    copy_shop(&shop);
    edit(&shop.join("Cargo.toml"), |text| {
        text.replace("\"labels\", \"sim\"]", "\"labels\", \"sim\", \"viewer\"]")
    });
    std::fs::create_dir_all(shop.join("viewer/src")).unwrap();
    std::fs::write(
        shop.join("viewer/Cargo.toml"),
        "[package]\nname = \"viewer\"\nversion.workspace = true\nedition.workspace = true\n\
         publish.workspace = true\n\n[dependencies]\nsim.workspace = true\n",
    )
    .unwrap();
    std::fs::write(shop.join("viewer/src/lib.rs"), VIEWER).unwrap();
    // The lockfile gains `viewer`, and nothing else changes in it.
    let mut command = Command::new("cargo");
    command
        .current_dir(&shop)
        .args(["update", "--quiet", "--offline", "--workspace"]);
    scrub_env(&mut command);
    assert!(command.status().unwrap().success());
    std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["init", "--quiet"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "base"]);
    let since = |what: &str| {
        let output = warrant(&shop, &["check", "--since", "HEAD"], &[]);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(1), "{what}\n{stderr}");
        (stdout(&output), stderr)
    };

    // Only `sim` changed (an uncommitted edit counts): `viewer` is skipped
    // and listed, and cargo never checks it, though its `allow` names a
    // Warrant lint (#67).
    let sim = shop.join("sim/src/render.rs");
    edit(&sim, |text| format!("{text}\n// Changed.\n"));
    let (report, stderr) = since("only sim");
    assert_eq!(report, SINCE_SIM, "\n{stderr}");
    assert!(stderr.contains("Checking sim v0.0.0"), "\n{stderr}");
    assert!(!stderr.contains("Checking viewer"), "\n{stderr}");

    // A change to `viewer` itself brings it back.
    let viewer = shop.join("viewer/src/lib.rs");
    edit(&viewer, |text| format!("{text}\n// Changed.\n"));
    let (report, stderr) = since("viewer changed");
    assert!(
        report.starts_with(
            "note: since `HEAD`: checking app (has claims), labels (mentions `warrant`), sim \
             (changed), store (has claims), viewer (changed) and the members they depend \
             on\n\nerror: `cargo dylint` reported 14 errors"
        ),
        "{report}\n{stderr}"
    );
    assert!(stderr.contains("Checking viewer v0.0.0"), "\n{stderr}");

    // So does a change to the lint's configuration, which checks everything.
    std::fs::write(&viewer, VIEWER).unwrap();
    edit(&shop.join("dylint.toml"), |text| {
        format!("{text}\n# Changed.\n")
    });
    let (report, _) = since("dylint.toml changed");
    assert_eq!(
        report,
        "note: since `HEAD`: checking the whole workspace: `dylint.toml` changed\n\nerror: \
         `cargo dylint` reported 14 errors, printed above\n\ncheck failed: 1 error\n"
    );
    std::fs::copy(fixture_dir().join("dylint.toml"), shop.join("dylint.toml")).unwrap();

    // A `viewer` that implements `sim::Rule`, committed: when only `sim`
    // changes, it may be held to the trait's claims, so it is checked, and
    // its impl breaks them. Skipped, that error would be lost.
    std::fs::write(&viewer, VIEWER_RULE).unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "a rule in viewer"]);
    edit(&sim, |text| format!("{text}\n// Changed again.\n"));
    let (report, stderr) = since("viewer implements Rule");
    assert_eq!(
        report,
        "note: since `HEAD`: checking app (has claims), labels (mentions `warrant`), sim \
         (changed), store (has claims), viewer (may implement `sim::Rule`) and the members they \
         depend on\n\nerror: `cargo dylint` reported 15 errors, printed above\n\ncheck failed: \
         1 error\n",
        "\n{stderr}"
    );
    assert!(
        stderr.contains("`<Shown as sim::Rule>::apply`"),
        "the impl's error is not reported:\n{stderr}"
    );

    // `-p` and `--since` do not mix.
    let output = warrant(&shop, &["check", "--since", "HEAD"], &["-p", "sim"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("`--since` selects the packages"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A workspace in the shape of one that decodes with serde (#87, #88),
/// with standalone crates in its place: `wire_core` defines the traits, as
/// `serde_core` does, with a `DecodeOwned` implemented for every `T:
/// for<'de> Decode<'de>`; `wire` re-exports them, as `serde` does; `codec`
/// decodes with `wire_core` alone, as `serde_json` does. Those three are
/// outside the workspace, as dependencies from a registry would be. `types`
/// implements `Decode` through `wire`, with an impl that reads the clock;
/// `server` decodes with `codec`, and depends on neither `wire` nor
/// `wire_core`, so rustc names the trait `wire_core::de::Decode` there.
/// The table's entries are written for `wire` and `codec`, the crates the
/// project names.
const FACADE: &[(&str, &str)] = &[
    (
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"types\", \"server\"]\nexclude = [\"vendor\"]\n",
    ),
    (
        "dylint.toml",
        "[warrant_lint.claims]\n\"wire::*\" = \"pure, deterministic\"\n\
         \"codec::*\" = \"pure, deterministic\"\n",
    ),
    (
        "vendor/wire_core/Cargo.toml",
        "[package]\nname = \"wire_core\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    ),
    (
        "vendor/wire_core/src/lib.rs",
        "pub mod de {
    pub trait Decode<'de>: Sized {
        fn decode(text: &'de str) -> Self;
    }

    pub trait DecodeOwned: for<'de> Decode<'de> {}

    impl<T> DecodeOwned for T where T: for<'de> Decode<'de> {}
}

pub use de::Decode;
",
    ),
    (
        "vendor/wire/Cargo.toml",
        "[package]\nname = \"wire\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nwire_core = { path = \"../wire_core\" }\n",
    ),
    (
        "vendor/wire/src/lib.rs",
        "pub use wire_core::{Decode, de};\n",
    ),
    (
        "vendor/codec/Cargo.toml",
        "[package]\nname = \"codec\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nwire_core = { path = \"../wire_core\" }\n",
    ),
    (
        "vendor/codec/src/lib.rs",
        "pub fn from_text<'a, T: wire_core::Decode<'a>>(text: &'a str) -> T {
    T::decode(text)
}

pub fn from_owned<T: wire_core::de::DecodeOwned>(text: String) -> T {
    T::decode(&text)
}
",
    ),
    (
        "types/Cargo.toml",
        "[package]\nname = \"types\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
         [dependencies]\nwire = { path = \"../vendor/wire\" }\n",
    ),
    (
        "types/src/lib.rs",
        "/// A time stamp, decoded from nothing but the clock.
pub struct Stamp(pub u128);

impl<'de> wire::Decode<'de> for Stamp {
    fn decode(_text: &'de str) -> Stamp {
        Stamp(std::time::Instant::now().elapsed().as_nanos())
    }
}
",
    ),
    (
        "server/src/lib.rs",
        "use types::Stamp;
use warrant_macros::warrant;

/// Through a bound on `Decode`.
#[warrant(pure, deterministic)]
pub fn borrowed(text: &str) -> Stamp {
    codec::from_text(text)
}

/// Through a bound on `DecodeOwned`, a blanket impl over a higher-ranked
/// bound on `Decode` (#88).
#[warrant(pure, deterministic)]
pub fn owned(text: String) -> Stamp {
    codec::from_owned(text)
}
",
    ),
];

/// What `cargo warrant facts` prints for [`FACADE`]: `server` took the
/// entry `"wire::*"`'s word for `Stamp`'s `decode` at both calls. Both
/// functions reach that impl through the bounds of the `codec` function
/// they call: an item of another crate of the workspace, so an end of
/// their fingerprints in the crate scope, listed but not hashed, and a
/// `uses` record by hash, for the workspace scope (M3c).
const FACADE_FACTS: &str = "\
server (lib)
  fn borrowed = deterministic, pure
  fn owned = deterministic, pure
  vouched borrowed (declared: deterministic, pure) -> <Stamp as wire::Decode>::decode in types, taken as deterministic, pure: calls `codec::from_text`, which may call `<types::Stamp as wire_core::de::Decode>::decode`, at server/src/lib.rs:7:5
  vouched owned (declared: deterministic, pure) -> <Stamp as wire::Decode>::decode in types, taken as deterministic, pure: calls `codec::from_owned`, which may call `<types::Stamp as wire_core::de::Decode>::decode`, at server/src/lib.rs:14:5
  item fn borrowed a58af78f2ab6b97e, fp 0feff816be7ce081
  item fn owned c9e03c23f3a08bc7, fp bdb339db3c7e77a8
  uses borrowed -> <Stamp as wire::Decode>::decode in types
  uses borrowed -> Stamp in types
  uses owned -> <Stamp as wire::Decode>::decode in types
  uses owned -> Stamp in types
  end borrowed -> <types::Stamp as wire_core::de::Decode>::decode (types), expanded
  end borrowed -> codec::from_text (codec), written
  end borrowed -> types::Stamp (types), written
  end owned -> <types::Stamp as wire_core::de::Decode>::decode (types), expanded
  end owned -> alloc::string::String (alloc), written
  end owned -> codec::from_owned (codec), written
  end owned -> types::Stamp (types), written
  module server
  snapshot: 3 lines
types (lib)
  fn <Stamp as wire::Decode>::decode
  exceeds <Stamp as wire::Decode>::decode of wire::Decode::decode = deterministic, pure, treated as unknown; it calls `std::time::Instant::elapsed`, which has effect `clock`; it calls `std::time::Instant::now`, which has effect `clock`
  item fn <Stamp as wire::Decode>::decode 64e8902d0df17060, fp 9bee7cbe612af95a
  item type Stamp 9f36ed659b04ba87
  uses <Stamp as wire::Decode>::decode -> Stamp
  end <Stamp as wire::Decode>::decode -> core::time::Duration::as_nanos (core), written
  end <Stamp as wire::Decode>::decode -> std::time::Instant (std), written
  end <Stamp as wire::Decode>::decode -> std::time::Instant::elapsed (std), written
  end <Stamp as wire::Decode>::decode -> std::time::Instant::now (std), written
  module types
  snapshot: none
";

/// What `cargo warrant check` reports on [`FACADE`]: both decode functions
/// rely on an impl that reads the clock.
const FACADE_CHECK: &str = r##"error: `borrowed` is declared `deterministic` and `pure` but calls `codec::from_text`, which may call `<types::Stamp as wire_core::de::Decode>::decode`, whose claims are unknown
  --> server/src/lib.rs:7:5
  = note: in `types`, `<Stamp as wire::Decode>::decode` has no `#[warrant]` claim, and does more than the claims the table gives `wire::Decode::decode`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `wire::Decode::decode` come from `dylint.toml`: `"wire::*" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `server (lib)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<Stamp as wire::Decode>::decode` does with `#[warrant(...)]` in `types`; code that calls it is then checked against that

error: `owned` is declared `deterministic` and `pure` but calls `codec::from_owned`, which may call `<types::Stamp as wire_core::de::Decode>::decode`, whose claims are unknown
  --> server/src/lib.rs:14:5
  = note: in `types`, `<Stamp as wire::Decode>::decode` has no `#[warrant]` claim, and does more than the claims the table gives `wire::Decode::decode`, `deterministic, pure`
  = note: it calls `std::time::Instant::elapsed`, which has effect `clock`
  = note: it calls `std::time::Instant::now`, which has effect `clock`
  = note: the claims on `wire::Decode::decode` come from `dylint.toml`: `"wire::*" = "pure, deterministic"`
  = note: only markers cross crates, so the check of `server (lib)` took the table's claims for it, `deterministic, pure`; joined with what each crate's check found, calls to it are told its claims are unknown
  = help: declare what `<Stamp as wire::Decode>::decode` does with `#[warrant(...)]` in `types`; code that calls it is then checked against that

check failed: 2 errors
"##;

/// `cargo warrant facts` and `check` on [`FACADE`]: entries written for the
/// crate that re-exports a trait apply where rustc names it by the crate
/// that defines it (#87), and a bound on a trait implemented by a blanket
/// impl over a higher-ranked bound reaches the impl it selects (#88).
/// Before either, `server` recorded no `vouched` record, and `check`
/// passed.
#[test]
fn check_through_a_facade() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("facade");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    for (file, text) in FACADE {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let macros = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../warrant-macros")
        .canonicalize()
        .unwrap();
    std::fs::write(
        dir.join("server/Cargo.toml"),
        format!(
            "[package]\nname = \"server\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n\
             [dependencies]\ncodec = {{ path = \"../vendor/codec\" }}\n\
             types = {{ path = \"../types\" }}\nwarrant-macros = {{ path = {:?} }}\n",
            macros.display().to_string()
        ),
    )
    .unwrap();
    let mut command = Command::new("cargo");
    command
        .current_dir(&dir)
        .args(["generate-lockfile", "--quiet", "--offline"]);
    scrub_env(&mut command);
    assert!(command.status().unwrap().success());

    let output = warrant(&dir, &["facts"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "\n{stderr}");
    assert_eq!(stdout(&output), FACADE_FACTS, "\n{stderr}");

    let output = warrant(&dir, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stdout(&output), FACADE_CHECK, "\n{stderr}");
    assert_eq!(output.status.code(), Some(1));
}

/// A function of `store` proven not to panic by flux only under its
/// `requires`, for `check_proofs_on_a_copy_of_the_shop`.
const PROVED: &str = "\
//! A function whose proof by flux holds only under its `requires`.

use warrant_macros::warrant;

/// Halves the value; panics on `None`, which its callers never pass.
#[warrant(pure)]
pub fn halve(x: Option<u32>) -> u32 {
    x.unwrap() / 2
}

/// The square, proven only under its `requires`, where `implicit_panics`
/// selects `overflow`.
#[warrant(pure)]
pub fn squared(x: u32) -> u32 {
    x * x
}

/// A third of the value; panics on `None`, and has no proof.
#[warrant(effects(may_panic))]
pub fn third(x: Option<u32>) -> u32 {
    x.unwrap() / 3
}
";

/// A caller in `app` with no proof of its own, so charged for the call.
const HALVING: &str = "\
//! Calls a function of `store` whose proof holds only under its `requires`.

use warrant_macros::warrant;

/// Half of `x`. Not proven itself, so the call is charged `may_panic`.
#[warrant(pure)]
pub fn half_of(x: u32) -> u32 {
    store::proved::halve(Some(x))
}

/// Not charged for `squared`'s overflow, a kind not selected here (#120).
#[warrant(pure)]
pub fn area(x: u32) -> u32 {
    store::proved::squared(x)
}

/// Where `implicit_panics` selects `overflow`.
pub mod wide {
    use warrant_macros::warrant;

    /// Charged for `squared`'s overflow.
    #[warrant(pure)]
    pub fn area(x: u32) -> u32 {
        store::proved::squared(x)
    }
}

/// A third of `x`, by a function of `store` with no proof.
#[warrant(effects(may_panic))]
pub fn third_of(x: u32) -> u32 {
    store::proved::third(Some(x))
}
";

/// The header of the copy's `warrant/store.lib.proofs`.
const PROOFS_HEADER: &str = "\
# warrant proofs v2: crate `store` (lib). Written by cargo warrant prove; do not edit.
# verifier: flux 0123456789abcdef0123456789abcdef01234567
# settings: allow-raw-deref=none, check-overflow=strict, lean=off, no-panic, rules=2, std-extern-specs
# pointer widths: 64
";

/// A proofs file in a copy of the shop whose `dylint.toml` names the
/// verifier (M3c): a fresh `requires` entry in `store` discharges the
/// function's own panic and charges a caller in `app` that has no proof,
/// across the crates, and `check` passes it; once the function changes,
/// the entry is stale, `check` fails on it, and the lint charges the panic
/// in `store` again, with a note; without the verifier, `check` notes
/// that nothing reads the file. In between, proofs in `app` that rest on
/// functions of `store` with and without one (#118).
#[test]
fn check_proofs_on_a_copy_of_the_shop() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let shop = Path::new(env!("CARGO_TARGET_TMPDIR")).join("proofs");
    if shop.exists() {
        std::fs::remove_dir_all(&shop).unwrap();
    }
    copy_shop(&shop);
    edit(&shop.join("dylint.toml"), |text| {
        text.replace(
            "snapshot = \"warrant\"\n",
            "snapshot = \"warrant\"\nverifier = \"flux\"\n",
        ) + "\n[warrant_lint.implicit_panics]\n\"store::proved\" = [\"overflow\"]\n\
             \"app::halving::wide\" = [\"overflow\"]\n"
    });
    std::fs::write(shop.join("store/src/proved.rs"), PROVED).unwrap();
    edit(&shop.join("store/src/lib.rs"), |text| {
        text.replace("pub mod pricing;\n", "pub mod pricing;\npub mod proved;\n")
    });
    // Flux checks both packages, as the proofs files say (#125).
    for package in ["store", "app"] {
        edit(&shop.join(package).join("Cargo.toml"), |text| {
            format!("{text}\n[package.metadata.flux]\nenabled = true\n")
        });
    }
    std::fs::write(shop.join("app/src/halving.rs"), HALVING).unwrap();
    edit(&shop.join("app/src/main.rs"), |text| {
        text.replace("mod history;\n", "mod halving;\nmod history;\n")
    });

    // No proofs file yet: `halve`'s `unwrap` stops `store`. Its
    // fingerprint is in the dump.
    let output = warrant(&shop, &["facts"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "\n{stderr}");
    assert!(
        stderr.contains(
            "error: `proved::halve` is declared `pure` but calls `std::option::Option::unwrap`"
        ),
        "\n{stderr}"
    );
    let dump = stdout(&output);
    let fp_of = |path: &str| {
        let line = dump
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("item fn {path} ")))
            .unwrap_or_else(|| panic!("no fingerprint for `{path}`\n{dump}"));
        assert!(!line.contains("the lint's"), "{line}");
        let fp = line.rsplit(", fp ").next().unwrap().to_owned();
        assert_eq!(fp.len(), 16, "{line}");
        fp
    };
    let fp = fp_of("proved::halve");

    // A fresh entry with `requires`: `store` passes, with the mark, and
    // `half_of` in `app` is charged for the call. The proofs file is new,
    // so `store`'s source is touched for cargo to check it again.
    let proofs = shop.join("warrant/store.lib.proofs");
    std::fs::write(
        &proofs,
        format!(
            "{PROOFS_HEADER}proved::halve = verified, requires  # fp {}\n\
             proved::squared = verified, requires  # fp {}\n",
            fp,
            fp_of("proved::squared")
        ),
    )
    .unwrap();
    std::fs::write(shop.join("store/src/proved.rs"), PROVED).unwrap();
    let output = warrant(&shop, &["facts"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "\n{stderr}");
    assert!(
        !stderr.contains("`proved::halve` is declared"),
        "\n{stderr}"
    );
    assert!(
        stderr.contains(
            "error: `halving::half_of` is declared `pure` but calls `store::proved::halve`, which \
             has effect `may_panic`"
        ),
        "\n{stderr}"
    );
    assert!(
        stderr.contains(
            "= note: `store::proved::halve` is proven not to panic by flux only for the \
             arguments its `requires` allows (`by(flux[may_panic], requires)`), so a caller without \
             a fresh proof of its own is charged `may_panic` for calling it\n"
        ),
        "\n{stderr}"
    );
    // `squared`'s mark says its proof discharged an overflow, so it charges
    // only the caller whose module selects that kind (#120).
    assert!(
        stderr.contains(
            "error: `halving::wide::area` is declared `pure` but calls `store::proved::squared`, \
             which has effect `may_panic`"
        ) && stderr.contains(
            "(`by(flux[overflow], requires)`), so a caller without a fresh proof of its own is \
             charged `may_panic` for calling it, as `implicit_panics` selects `overflow` in its \
             module\n"
        ),
        "\n{stderr}"
    );
    assert!(!stderr.contains("`halving::area` is"), "\n{stderr}");
    let claims = std::fs::read_to_string(shop.join("warrant/store.lib.claims")).unwrap();
    assert!(
        claims.contains(
            "\nproved::halve = pure  # by(flux[may_panic], requires)\nproved::squared = pure  # \
             by(flux[overflow], requires)\n"
        ),
        "\n{claims}"
    );
    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stdout(&output),
        "error: `cargo dylint` reported 16 errors, printed above\n\ncheck failed: 1 error\n",
        "\n{stderr}"
    );

    // Proofs in `app` that rest on functions of `store`, which Flux checks
    // too: the one whose callee has an entry discharges its charge, and
    // `check` reports the one whose callee has none (#118).
    let dump = dump_of(&shop);
    let entry = |path: &str| {
        let line = dump
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("item fn {path} ")))
            .unwrap_or_else(|| panic!("no fingerprint for `{path}`\n{dump}"));
        let fp = line.rsplit(", fp ").next().unwrap();
        format!("{path} = verified  # fp {fp}\n")
    };
    let app_proofs = shop.join("warrant/app.bin.proofs");
    std::fs::write(
        &app_proofs,
        format!(
            "{}{}{}",
            PROOFS_HEADER.replace("`store` (lib)", "`app` (bin)"),
            entry("halving::half_of"),
            entry("halving::third_of")
        ),
    )
    .unwrap();
    std::fs::write(shop.join("app/src/halving.rs"), HALVING).unwrap();
    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("`halving::half_of` is"), "\n{stderr}");
    let report = stdout(&output);
    assert!(
        report.contains(
            "error: stale proofs: 1 entry in `warrant/app.bin.proofs` rests on a function of \
             another crate that has no proof\n  \
             = note: `halving::third_of`: it calls `store::proved::third`, which has no fresh \
             entry in `warrant/store.lib.proofs`, and its proof rests on that one's\n  \
             = help: rerun `cargo warrant prove` and commit the proofs files; warrant-lint, \
             which checks one crate at a time, still honours these entries\n"
        ),
        "\n{report}\n{stderr}"
    );
    std::fs::remove_file(&app_proofs).unwrap();

    // Pinned at another commit than the file's, and built for 32-bit
    // targets too, which the file does not cover (#102): the file is stale
    // whole, `check` fails on it, and the lint honours none of it, so
    // `halve`'s panic is charged again.
    let verified_toml = std::fs::read_to_string(shop.join("dylint.toml")).unwrap();
    edit(&shop.join("dylint.toml"), |text| {
        text.replace(
            "verifier = \"flux\"\n",
            "verifier = { name = \"flux\", commit = \"94a22733fc198adc88b5f84855c2846dea4874d6\" \
             }\npointer_widths = [32, 64]\n",
        )
    });
    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "\n{report}\n{stderr}");
    let reasons = [
        "the file was proven with flux 0123456789abcdef0123456789abcdef01234567, and \
         `dylint.toml` pins 94a22733fc198adc88b5f84855c2846dea4874d6",
        "the file covers 64-bit targets, not 32-bit ones, which `pointer_widths = [32, 64]` \
         lists",
    ];
    assert!(
        report.contains(&format!(
            "error: stale proofs: `warrant/store.lib.proofs` is not what `cargo warrant prove` \
             writes now, so warrant-lint honours none of its entries\n  \
             = note: {}\n  \
             = note: {}\n  \
             = help: rerun `cargo warrant prove` under the verifier `dylint.toml` pins, and \
             commit `warrant/store.lib.proofs`; until then warrant-lint charges the panics these \
             proofs discharged\n",
            reasons[0], reasons[1]
        )),
        "\n{report}"
    );
    assert!(
        stderr.contains(&format!(
            "warning: warrant_lint: the proofs file `warrant/store.lib.proofs` is stale: {}; {}; \
             no proof in it is honoured",
            reasons[0], reasons[1]
        )),
        "\n{stderr}"
    );
    assert!(
        stderr.contains(
            "error: `proved::halve` is declared `pure` but calls `std::option::Option::unwrap`"
        ),
        "\n{stderr}"
    );
    std::fs::write(shop.join("dylint.toml"), verified_toml).unwrap();

    // `halve` changes, so the entry is stale, and so is one for a function
    // `store` does not have: `check` fails on both, and the lint charges
    // `halve`'s panic again, with a note, which stops `store`.
    edit(&shop.join("store/src/proved.rs"), |text| {
        text.replace("x.unwrap() / 2", "x.unwrap() / 4")
    });
    edit(&proofs, |text| {
        format!("{text}refunds::total = verified  # fp 0123456789abcdef\n")
    });
    let output = warrant(&shop, &["check"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "\n{report}\n{stderr}");
    let now = report
        .split("`proved::halve`'s fingerprint is ")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap_or_else(|| panic!("no new fingerprint\n{report}"));
    assert_ne!(now, fp);
    let stale = format!(
        "error: stale proofs: 2 entries in `warrant/store.lib.proofs` no longer match the code of \
         `store (lib)`\n  \
         = note: `proved::halve`'s fingerprint is {now}, and its proof is of {fp}\n  \
         = note: `refunds::total` is no function of `store (lib)`\n  \
         = help: rerun `cargo warrant prove` and commit `warrant/store.lib.proofs`; until then \
         warrant-lint charges the panics these proofs discharged\n"
    );
    assert!(report.contains(&stale), "\n{report}");
    assert!(
        stderr.contains(&format!(
            "= note: the proof of `proved::halve` by flux in `warrant/store.lib.proofs` is stale: \
             its fingerprint is now {now}, and the proof is of {fp}, so the panics it discharged \
             are charged again; rerun `cargo warrant prove` and commit the file"
        )),
        "\n{stderr}"
    );
    assert!(
        stderr.contains(
            "warning: warrant_lint: the proofs file `warrant/store.lib.proofs` has an entry for \
             `refunds::total`, which is no function of this crate, so it is stale"
        ),
        "\n{stderr}"
    );

    // Without the verifier, nothing reads the proofs file, and `check`
    // says so.
    edit(&shop.join("dylint.toml"), |text| {
        text.replace("verifier = \"flux\"\n", "")
    });
    let output = warrant(&shop, &["check"], &[]);
    let report = stdout(&output);
    assert!(
        report.contains(
            "`warrant` holds proofs files, and `dylint.toml` names no `[warrant_lint] verifier`, \
             so neither warrant-lint nor this check reads them"
        ),
        "\n{report}"
    );
    assert!(!report.contains("stale proofs"), "\n{report}");
}

/// Keys of `dylint.toml`'s two tables that name nothing (#126), in a
/// workspace whose package `demo` has a library `fixed` and a binary `demo`
/// that goes and comes back: `check` says what is true of the workspace now,
/// not what cargo had cached, once, and nothing of a crate it did not
/// check. A plain `cargo dylint` run has the lint's own warnings.
#[test]
fn keys_whatever_is_cached() {
    let demo = Path::new(env!("CARGO_TARGET_TMPDIR")).join("keys");
    if demo.exists() {
        std::fs::remove_dir_all(&demo).unwrap();
    }
    let toml = |keys: [&str; 2]| {
        format!(
            "[warrant_lint.default]\n{:?} = \"pure\"\n\n[warrant_lint.implicit_panics]\n{:?} = \
             [\"overflow\"]\n",
            keys[0], keys[1]
        )
    };
    let main = "fn main() {\n    println!(\"{}\", fixed::kernel::add(1, 2));\n}\n";
    for (file, text) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"other\"]\nresolver = \"3\"\n\n[package]\nname = \"demo\"\n\
             version = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\nname = \"fixed\"\n",
        ),
        (
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.0.0\"\n\n[[package]]\nname \
             = \"other\"\nversion = \"0.0.0\"\n",
        ),
        ("dylint.toml", &toml(["demo::kernel", "demo::kernel"])),
        (
            "src/lib.rs",
            "pub mod kernel {\n    pub fn add(a: u32, b: u32) -> u32 {\n        a + b\n    }\n}\n",
        ),
        ("src/main.rs", main),
        (
            "other/Cargo.toml",
            "[package]\nname = \"other\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        ),
        ("other/src/lib.rs", "pub fn one() -> u32 {\n    1\n}\n"),
    ] {
        let file = demo.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    // The warnings about keys, and `check`'s status.
    let check = |cargo_args: &[&str]| {
        let output = warrant(&demo, &["check"], cargo_args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let found: Vec<String> = stderr
            .split("\n\n")
            .filter_map(|block| {
                let start = ["warning: the ", "error: the "]
                    .iter()
                    .find_map(|level| block.find(level))?;
                block[start..]
                    .contains(" names ")
                    .then(|| block[start..].trim_end().to_owned())
            })
            .collect();
        (found, output.status.code(), stderr)
    };
    let entries = [
        (
            "the default `\"demo::kernel\" = \"pure\"` in `dylint.toml`",
            "covers",
        ),
        (
            "the key `\"demo::kernel\" = [\"overflow\"]` in `[warrant_lint.implicit_panics]` in \
             `dylint.toml`",
            "charges",
        ),
    ];
    let library = "  = help: the library of package `demo` is crate `fixed`, so a key for its code \
                   starts with `fixed`, as in `\"fixed::kernel\"`\n";
    let no_module = entries.map(|(entry, does)| {
        format!(
            "warning: {entry} names no module of crate `demo`, so it {does} nothing\n  \
             = note: a module compiled out by `cfg` in this build is not seen; if that is why, \
             allow `warrant_unmatched_default` in this crate's root\n{library}  \
             = help: `demo` has no modules; a key for it is `\"demo\"`"
        )
    });
    let no_crate = entries.map(|(entry, does)| {
        format!(
            "warning: {entry} names crate `demo`, which is not in the workspace or among its \
             dependencies, so it {does} nothing\n{library}  \
             = help: a key starts with a crate's name as rustc spells it, with `_` for `-`; the \
             workspace's crates are `fixed` and `other`"
        )
    });

    let (found, code, stderr) = check(&[]);
    assert_eq!((found, code), (no_module.to_vec(), Some(0)), "\n{stderr}");
    // The binary goes, and nothing cargo checks again says so.
    std::fs::remove_file(demo.join("src/main.rs")).unwrap();
    let (found, code, stderr) = check(&[]);
    assert_eq!((found, code), (no_crate.to_vec(), Some(0)), "\n{stderr}");
    assert!(!stderr.contains("Checking demo"), "\n{stderr}");
    // It comes back.
    std::fs::write(demo.join("src/main.rs"), main).unwrap();
    let (found, code, stderr) = check(&[]);
    assert_eq!((found, code), (no_module.to_vec(), Some(0)), "\n{stderr}");
    // A run over `other` alone says nothing of `demo`.
    let (found, code, stderr) = check(&["-p", "other"]);
    assert_eq!((found, code), (Vec::new(), Some(0)), "\n{stderr}");

    // The lint's own warnings, in the binary's build.
    let mut command = Command::new("cargo");
    command
        .current_dir(&demo)
        .args(["dylint", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"]);
    scrub_env(&mut command);
    let output = command.output().expect("failed to run `cargo dylint`");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (entry, does) in entries {
        assert!(
            stderr.contains(&format!(
                "warning: {entry} names no module of crate `demo`, so it {does} nothing\n"
            )) && stderr.contains(library),
            "\n{stderr}"
        );
    }

    // The library's own name is right, a misspelt module of it is not, and
    // where the library denies the lint that is one error, the lint's.
    std::fs::write(
        demo.join("dylint.toml"),
        toml(["fixed::kernel", "fixed::kernal"]),
    )
    .unwrap();
    let typo = "the key `\"fixed::kernal\" = [\"overflow\"]` in `[warrant_lint.implicit_panics]` \
                in `dylint.toml` names no module of crate `fixed`, so it charges nothing\n";
    let (found, code, stderr) = check(&[]);
    assert_eq!((found.len(), code), (1, Some(0)), "\n{stderr}");
    assert!(
        found[0].starts_with(&format!("warning: {typo}"))
            && found[0].ends_with("  = help: the modules in `fixed` are `fixed::kernel`"),
        "\n{stderr}"
    );
    edit(&demo.join("src/lib.rs"), |text| {
        format!("#![deny(warrant_unmatched_default)]\n{text}")
    });
    let (found, code, stderr) = check(&[]);
    assert_eq!((found.len(), code), (1, Some(1)), "\n{stderr}");
    assert!(
        found[0].starts_with(&format!("error: {typo}")),
        "\n{stderr}"
    );
    edit(&demo.join("src/lib.rs"), |text| {
        text.replace("#![deny(", "#![allow(")
    });
    let (found, code, stderr) = check(&[]);
    assert_eq!((found, code), (Vec::new(), Some(0)), "\n{stderr}");
}

/// What `cargo warrant facts` prints in `dir`.
fn dump_of(dir: &Path) -> String {
    let output = warrant(dir, &["facts"], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "\n{stderr}");
    stdout(&output)
}

/// Copies the shop to `to`, with `warrant-macros` found from there.
fn copy_shop(to: &Path) {
    copy_dir(&fixture_dir(), to);
    let macros = Path::new(env!("CARGO_MANIFEST_DIR")).join("../warrant-macros");
    let macros = macros.canonicalize().unwrap();
    edit(&to.join("Cargo.toml"), |text| {
        text.replace(
            "path = \"../../warrant-macros\"",
            &format!("path = {:?}", macros.display().to_string()),
        )
    });
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/shop")
        .canonicalize()
        .unwrap()
}

/// Runs `cargo-warrant` in `dir` with `args`, checking with this lint
/// library (and `cargo_args` for `cargo check`, after `--locked`).
fn warrant(dir: &Path, args: &[&str], cargo_args: &[&str]) -> Output {
    warrant_command(dir, args, cargo_args)
        .output()
        .expect("failed to run cargo-warrant")
}

/// Runs `cargo-warrant` as [`warrant`] does, with a temporary directory of
/// its own (`TMPDIR`) named `name`, and returns what it printed and the
/// files left in that directory.
fn warrant_in_temp(dir: &Path, args: &[&str], name: &str) -> (Output, Vec<PathBuf>) {
    let temp = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("temp")
        .join(name);
    if temp.exists() {
        std::fs::remove_dir_all(&temp).unwrap();
    }
    std::fs::create_dir_all(&temp).unwrap();
    let output = warrant_command(dir, args, &[])
        .env("TMPDIR", &temp)
        .output()
        .expect("failed to run cargo-warrant");
    (output, files_under(&temp))
}

fn warrant_command(dir: &Path, args: &[&str], cargo_args: &[&str]) -> Command {
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(args)
        .args(["--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"])
        .args(cargo_args);
    scrub_env(&mut command);
    // As in a shell with backtraces on: `cargo dylint`'s failure must
    // still come without one (`check_the_shop`).
    command
        .env("RUST_BACKTRACE", "1")
        .env_remove("RUST_LIB_BACKTRACE");
    // In CI, cargo-dylint prints the failed command instead of writing it to
    // a file; the tests check that the file is removed (#75).
    command.env_remove("CI");
    command
}

/// `cargo-warrant`, built once from the root workspace.
fn cargo_warrant() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .canonicalize()
            .unwrap();
        let mut command = Command::new("cargo");
        command
            .current_dir(&root)
            .args(["build", "--quiet", "--locked", "-p", "cargo-warrant"]);
        scrub_env(&mut command);
        let status = command.status().expect("failed to run cargo");
        assert!(status.success(), "could not build cargo-warrant");
        root.join("target/debug/cargo-warrant")
    })
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn edit(file: &Path, change: impl FnOnce(&str) -> String) {
    let text = std::fs::read_to_string(file).unwrap();
    let changed = change(&text);
    assert_ne!(changed, text, "{file:?} did not change");
    std::fs::write(file, changed).unwrap();
}

/// Copies `from` to `to`, leaving out `target/`.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_name() == "target" {
            continue;
        }
        if path.is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return files;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=warrant",
            "-c",
            "user.email=warrant@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .expect("failed to run git");
    assert!(status.success(), "git {args:?} failed");
}

/// As in `tests/shop.rs`: clear what `cargo test` set for building
/// `warrant-lint` (its pinned toolchain, its manifest, its flags).
fn scrub_env(command: &mut Command) {
    for (key, _) in std::env::vars_os() {
        let Some(key) = key.to_str() else { continue };
        let leaks = key == "RUSTUP_TOOLCHAIN"
            || key.starts_with("RUSTC")
            || key.starts_with("RUSTDOC")
            || key == "RUSTFLAGS"
            || (key.starts_with("CARGO") && key != "CARGO_HOME");
        if leaks {
            command.env_remove(key);
        }
    }
    command.env("CARGO_TERM_COLOR", "never");
}
