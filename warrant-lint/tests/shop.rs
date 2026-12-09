//! Runs `cargo dylint` on `fixtures/shop`, a real two-crate workspace, the way
//! a user would run it on their own project.
//!
//! The UI tests in `ui/` compile single files. This test covers what they
//! can't: claims read across modules and across crates (through crate
//! metadata, including `deterministic`, and a trait impl's own claim beyond
//! the built-in table's entry for its trait method, used both where a call
//! resolves to the impl and where std's generic code is given the type),
//! claims from the workspace's own `dylint.toml`, `#[allow]` at one call
//! site, an unknown callee from another crate (an error under `pure`, a
//! warning under `effects(...)`), a function passed to another crate's
//! higher-order function (charged to the caller), default claims for a whole
//! crate (`sim`, #23) seen from another crate, default keys that name no
//! module or crate (which need cargo's view of the workspace), and whether
//! two runs print exactly the same diagnostics.
//!
//! It also checks the claims snapshot (#13): the fixture's `dylint.toml`
//! turns it on, and the files the lint writes must equal the ones committed
//! in `fixtures/shop/warrant/`, byte for byte, on both runs. When the lint's
//! output changes on purpose, the test fails and leaves the new files in
//! place; review them with `git diff` and commit them. Findings silenced
//! with `allow` or `expect` print nothing, and are marked on their
//! function's line in the snapshot instead (#41): at one call site in an
//! annotated function (`app`'s `replay`), on an annotated function
//! (`taxed_note`), on a trait impl method that claims more than its trait
//! method (`mailer::Pager`'s `notify`), on a function a default covers
//! (`sim::tick`), and on one statement in a closure in one
//! (`sim::sway_all`). An impl method held to its trait method's declared
//! contract has no line unless such a finding in it was silenced; then it
//! gets one with the claims it is held to (#45): `mailer::Beeper`'s
//! `notify` (a `#[warrant]` in `store`) and `game::Wind`'s `apply` (a
//! default in `sim`). Findings left at warn level pass the build too, and
//! are marked `warn(...)` (#61): the unknown callee in `quote_with_tax`
//! (`warrant_unknown_callee` is warn by default), and `mailer::Buzzer`'s
//! `notify`, an impl held to its trait method with `warrant_effects`
//! lowered to warn, which therefore gets a line too. A function that calls through a stream or a callback
//! it is handed names it on its line (#36): `sim::read_byte` and its
//! callers, `sim::apply_with`, `store::pricing::each_line_price`; a
//! `Formatter` or `Hasher` is not named (`sim::Score`'s impls).
//!
//! Needs `cargo-dylint` and `dylint-link` on `PATH`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::SystemTime;

use serde_json::Value;

/// Every diagnostic `cargo dylint` should report on the fixture, as
/// `level [code] file:line:column: message`, in the order rustc emits them.
/// Anything missing or extra fails the test.
const EXPECTED: &[&str] = &[
    // A default key naming no module of its crate, reported in that crate's
    // build, which comes first (`warrant_unmatched_default`).
    "warning [warrant_unmatched_default] <no span>: \
     the default `\"sim::rendr\" = \"pure\"` in `dylint.toml` names no module of crate \
     `sim`, so it covers nothing",
    // Default claims (#23): `sim` has almost no `#[warrant]`; `dylint.toml`
    // makes its functions `pure, deterministic` (`sim::render` only `pure`),
    // and `sim` builds clean against that. (`game::replay_run`, declared
    // `pure, deterministic`, passes: it calls `sim::advance` and `sim::step`,
    // which have no `#[warrant]`, and sees the default from `app`. Without
    // the `"sim"` entry both calls are `warrant_unverified` errors.) An
    // exception in `sim` is seen by its own claim:
    "error [warrant_effects] app/src/game.rs:23:5: \
     `game::narrate` is declared `pure` but calls `sim::trace`, which has effect `console`",
    // A more specific, weaker default, named in a note:
    "error [warrant_deterministic] app/src/game.rs:30:5: \
     `game::camera` is declared `deterministic` but calls `sim::render::sway`, which is not",
    // A trait in `sim` with no `#[warrant]`: the default is its contract,
    // and an unannotated impl in `app` inherits it.
    "error [warrant_effects] app/src/game.rs:41:9: \
     `<game::Gravity as sim::Rule>::apply` implements `sim::Rule::apply`, which is `pure`, \
     but calls `std::io::_print`, which has effect `console`",
    "error [warrant_deterministic] app/src/game.rs:41:9: \
     `<game::Gravity as sim::Rule>::apply` implements `sim::Rule::apply`, which is \
     `deterministic`, but calls `core::fmt::rt::Argument::new_pointer`, which is not",
    // Derived impls are never covered, in `sim`'s build or `app`'s: the
    // derived `Hash` on `sim::Pos` keeps to `Hash::hash`'s table entry. The
    // `DefaultHasher` it is given does not (#22 follow-up).
    "error [warrant_deterministic] app/src/game.rs:54:5: \
     `game::position_hash` is declared `deterministic` but calls \
     `std::hash::Hash::hash`, which may call \
     `<std::hash::DefaultHasher as std::hash::Hasher>::finish`, which is not",
    // Cross-crate impl claim (#16): `store::log::LogLines`'s `next` declares
    // `effects(fs)` in `store`, beyond the built-in table's `pure` for
    // `Iterator::next`. A `for` loop resolves to the impl and uses its
    // claim, read from `store`'s metadata. (`log_size`, which declares `fs`,
    // iterates it through a `for` loop and an adapter, and passes.)
    "error [warrant_effects] app/src/history.rs:26:17: \
     `history::longest_entry` is declared `pure` but calls \
     `<store::log::LogLines as std::iter::Iterator>::next`, which has effect `fs`",
    // The same impl reached through std's generic code: `count` calls
    // `next` on the `LogLines` it is given.
    "error [warrant_effects] app/src/history.rs:38:5: \
     `history::entry_count` is declared `pure` but calls `std::iter::Iterator::count`, \
     which may call `<store::log::LogLines as std::iter::Iterator>::next`, which has \
     effect `fs`",
    // Cross-crate trait: `Mailer::notify` has no claim of its own, so it is
    // held to the one on `store::orders::Notifier::notify`, read from
    // `store`'s metadata.
    "error [warrant_effects] app/src/mailer.rs:14:9: \
     `<mailer::Mailer as store::orders::Notifier>::notify` calls `store::db::save_order`, \
     which has effect `db_write` that `store::orders::Notifier::notify`, the trait method \
     it implements, does not declare",
    // The same, in `Buzzer::notify`, with `warrant_effects` lowered to warn
    // on the method: a warning, and a `warn(warrant_effects)` mark on the
    // impl's own line in the snapshot (#61).
    "warning [warrant_effects] app/src/mailer.rs:59:9: \
     `<mailer::Buzzer as store::orders::Notifier>::notify` calls `std::io::_print`, \
     which has effect `console` that `store::orders::Notifier::notify`, the trait method \
     it implements, does not declare",
    // Cross-crate: the claim on `save_order` is read from `store`'s metadata.
    "error [warrant_effects] app/src/receipt.rs:14:5: \
     `receipt::receipt_total` is declared `pure` but calls `store::db::save_order`, \
     which has effect `db_write`",
    // In-crate, across modules.
    "error [warrant_effects] app/src/receipt.rs:24:5: \
     `receipt::receipt_line` is declared `pure` but calls `audit::append`, \
     which has effect `fs`",
    // The claim on `store::legacy::sku` comes from `fixtures/shop/dylint.toml`.
    // (`sku_for`, which declares `db_read`, passes. Without the entry this
    // would be an unknown-callee warning.)
    "error [warrant_effects] app/src/receipt.rs:50:5: \
     `receipt::receipt_sku` is declared `pure` but calls `store::legacy::sku`, \
     which has effect `db_read`",
    // Cross-crate unknown callee (#12): `store::pricing::sales_tax` has no
    // claim and no table entry. Under `pure` that is an error of its own
    // lint, `warrant_unverified`; under `effects(db_read)` it stays a
    // `warrant_unknown_callee` warning that names the claim left unchecked,
    // and the line in the snapshot is marked `warn(warrant_unknown_callee)`
    // (#61). One diagnostic per call, never both.
    "error [warrant_unverified] app/src/receipt.rs:60:5: \
     `receipt::receipt_tax` is declared `pure` but calls `store::pricing::sales_tax`, \
     which has no `#[warrant]` claim or table entry",
    "warning [warrant_unknown_callee] app/src/main.rs:61:13: \
     `quote_with_tax` calls `store::pricing::sales_tax`, which has no `#[warrant]` claim \
     or table entry, so the claim `effects(db_read)` on `quote_with_tax` is not fully \
     checked",
    // (`lines_total`, declared `deterministic`, passes: the `deterministic`
    // claim on `store::pricing::line_price` is read from `store`'s metadata,
    // and `u32::saturating_add`, passed by name, is `deterministic` in the
    // built-in table.)
    // Cross-crate: `save_order` is not declared `idempotent` in `store`.
    // (`reprice`, which calls the `idempotent` `store::db::set_price`, passes,
    // and so does `publish_price`, which calls `store::db::export_prices`,
    // whose `idempotent` is asserted: the marker's `asserted=` part is read
    // from `store`'s metadata, and `export_prices`'s own call to
    // `std::fs::write` is not reported in `store`.)
    "error [warrant_idempotent] app/src/main.rs:88:5: \
     `retry_checkout` is declared `idempotent` but calls `store::db::save_order`, \
     which is not",
    // (`receipt::heading_text`, declared `pure`, passes: it calls a method
    // that `labels`'s derive generated in `app`, which can't carry a
    // `#[warrant]`, and `dylint.toml`'s entry for it applies because a macro
    // from another crate wrote it, #22.)
    // Cross-crate callback (#22): `store::pricing::each_line_price` calls the
    // function it is given, and its `pure, deterministic` claim covers what
    // it does apart from that (`store` builds clean). The caller answers for
    // what it passes: a closure is checked where it is written
    // (`lines_sum` passes), a named function as if called where it is
    // passed. This does not depend on seeing `each_line_price`'s body.
    "error [warrant_effects] app/src/main.rs:117:37: \
     `audit_lines` is declared `pure` but calls `audit::append`, which has effect `fs`",
    // A default key naming no crate of the workspace or its dependencies,
    // reported once, at the end of the build of `app`, the first crate by
    // name.
    "warning [warrant_unmatched_default] <no span>: \
     the default `\"smi\" = \"pure, deterministic\"` in `dylint.toml` names crate `smi`, \
     which is not in the workspace or among its dependencies, so it covers nothing",
];

/// The snapshot directory set in `fixtures/shop/dylint.toml`, and the files
/// the lint writes there: one per crate. `app` has deliberate violations, so
/// its file also shows the snapshot is written when a crate fails its checks.
const SNAPSHOT_DIR: &str = "warrant";
const SNAPSHOT_FILES: &[&str] = &["app.bin.claims", "sim.lib.claims", "store.lib.claims"];

#[test]
fn shop() {
    // The committed snapshot is what the lint must reproduce. Remove it, so
    // the first run has to write every file rather than leave them be.
    let committed = read_snapshot();
    assert_eq!(
        committed.keys().map(String::as_str).collect::<Vec<_>>(),
        SNAPSHOT_FILES,
        "unexpected files in fixtures/shop/{SNAPSHOT_DIR}"
    );
    for name in committed.keys() {
        std::fs::remove_file(snapshot_dir().join(name)).expect("removable snapshot file");
    }

    let first = run_dylint();
    let written = read_snapshot();
    assert_eq!(
        written, committed,
        "the claims snapshot in fixtures/shop/{SNAPSHOT_DIR} differs from the committed one; \
         the new files are in place: review them with `git diff`, and commit them if they are \
         right (or `git checkout` them if not)"
    );
    assert_eq!(
        summarize(&first),
        EXPECTED,
        "unexpected diagnostics from `cargo dylint` on fixtures/shop"
    );
    assert!(
        notes(&first).iter().any(|note| note
            == "the claims on `store::legacy::sku` come from `dylint.toml`: \
                `\"store::legacy::*\" = \"effects(db_read)\"`"),
        "the `dylint.toml` entry is not cited: {:?}",
        notes(&first)
    );
    // A callee's claims from a default are cited, cross-crate.
    assert!(
        notes(&first).iter().any(|note| note
            == "the claims on `sim::render::sway` come from the default for `sim::render` in \
                `dylint.toml`: `pure`; it has no `#[warrant]` of its own"),
        "the default is not cited: {:?}",
        notes(&first)
    );
    // The cross-crate unknown callee says how to give it a claim, both in
    // the error and in the warning.
    let table_help = "if you can edit `store::pricing::sales_tax`, add a `#[warrant(...)]` \
                      claim to it; otherwise declare its claims in `dylint.toml`, written as \
                      in `#[warrant(...)]`:\n[warrant_lint.claims]\n\
                      \"store::pricing::sales_tax\" = \"...\"";
    assert_eq!(
        children(&first, "help")
            .iter()
            .filter(|help| *help == table_help)
            .count(),
        2,
        "the unknown-callee help is missing: {:?}",
        children(&first, "help")
    );

    // Determinism: the same code must produce byte-for-byte the same
    // diagnostics. `run_dylint` forces a fresh check each time, so this
    // compares two real runs, not a run and a replay from cargo's cache.
    let modified = modified_times();
    let second = run_dylint();
    assert_eq!(
        first, second,
        "two runs of `cargo dylint` on fixtures/shop disagree"
    );
    // The second run writes the same snapshot, so it leaves the files alone.
    assert_eq!(
        read_snapshot(),
        written,
        "two runs of `cargo dylint` on fixtures/shop wrote different snapshots"
    );
    assert_eq!(
        modified_times(),
        modified,
        "the second run rewrote a snapshot file whose text had not changed"
    );
}

fn snapshot_dir() -> PathBuf {
    fixture_dir().join(SNAPSHOT_DIR)
}

/// Every file in the snapshot directory, by name, with its text. Anything
/// else there (a temporary file left behind, say) shows up as a file too.
fn read_snapshot() -> BTreeMap<String, String> {
    let Ok(entries) = std::fs::read_dir(snapshot_dir()) else {
        return BTreeMap::new();
    };
    entries
        .map(|entry| {
            let path = entry.expect("readable snapshot directory").path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).expect("readable snapshot file");
            (name, text)
        })
        .collect()
}

/// When each snapshot file was last written.
fn modified_times() -> BTreeMap<String, SystemTime> {
    SNAPSHOT_FILES
        .iter()
        .map(|name| {
            let metadata = std::fs::metadata(snapshot_dir().join(name)).expect("snapshot file");
            (
                name.to_string(),
                metadata.modified().expect("modification time"),
            )
        })
        .collect()
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/shop")
}

/// Runs `cargo dylint` on the fixture with this lint library and returns
/// every diagnostic it emitted, as the JSON objects cargo printed.
///
/// The fixture's diagnostics are errors, so the command is expected to fail.
fn run_dylint() -> Vec<Value> {
    let fixture = fixture_dir();
    force_recheck(&fixture);

    let mut command = Command::new("cargo");
    command
        .current_dir(&fixture)
        .args(["dylint", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked", "--message-format=json"]);
    scrub_env(&mut command);
    let output = command
        .output()
        .expect("failed to run `cargo dylint`; is cargo-dylint installed?");
    let messages = diagnostics(&output);
    assert!(
        !output.status.success(),
        "`cargo dylint` succeeded, but the fixture has deliberate violations\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !messages.is_empty(),
        "`cargo dylint` reported nothing; did the lint load?\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    messages
}

/// Removes the fixture's own check results, so the next `cargo dylint` really
/// runs the lint instead of replaying cached output. Dependencies stay built.
fn force_recheck(fixture: &Path) {
    // Dylint checks with one target directory per toolchain.
    let Ok(entries) = std::fs::read_dir(fixture.join("target/dylint/target")) else {
        return; // Never checked before: nothing cached.
    };
    for entry in entries {
        let target_dir = entry.expect("readable target directory").path();
        let mut command = Command::new("cargo");
        command
            .current_dir(fixture)
            .args(["clean", "--quiet", "--target-dir"])
            .arg(&target_dir)
            .args(["-p", "store", "-p", "sim", "-p", "app"]);
        scrub_env(&mut command);
        let status = command.status().expect("failed to run `cargo clean`");
        assert!(status.success(), "`cargo clean` failed in {target_dir:?}");
    }
}

/// `cargo test` runs this with variables meant for building `warrant-lint`
/// (its pinned toolchain, its manifest, its flags). Clear them so the fixture
/// is checked the way a user's shell would check it.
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

/// The `compiler-message` objects in cargo's JSON output, in order.
fn diagnostics(output: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value["reason"] == "compiler-message")
        .map(|value| value["message"].clone())
        .collect()
}

/// One line per diagnostic: level, lint, primary span, message.
fn summarize(messages: &[Value]) -> Vec<String> {
    messages
        .iter()
        .map(|message| {
            let span = message["spans"]
                .as_array()
                .and_then(|spans| spans.iter().find(|span| span["is_primary"] == true));
            let location = span.map_or_else(
                || "<no span>".to_owned(),
                |span| {
                    format!(
                        "{}:{}:{}",
                        span["file_name"].as_str().unwrap_or("?"),
                        span["line_start"],
                        span["column_start"]
                    )
                },
            );
            format!(
                "{} [{}] {location}: {}",
                message["level"].as_str().unwrap_or("?"),
                message["code"]["code"].as_str().unwrap_or("-"),
                message["message"].as_str().unwrap_or("?"),
            )
        })
        .collect()
}

/// The text of every note attached to a diagnostic.
fn notes(messages: &[Value]) -> Vec<String> {
    children(messages, "note")
}

/// The text of every sub-diagnostic at `level` (`note`, `help`).
fn children(messages: &[Value], level: &str) -> Vec<String> {
    messages
        .iter()
        .flat_map(|message| message["children"].as_array().cloned().unwrap_or_default())
        .filter(|child| child["level"] == level)
        .filter_map(|child| child["message"].as_str().map(str::to_owned))
        .collect()
}
