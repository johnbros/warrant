//! Runs `cargo-warrant` on `fixtures/shop` with this lint library: the
//! facts the lint writes for each unit, joined and printed by path
//! (`cargo warrant facts`), and `cargo warrant diff --consumers` on a
//! voiding change made to a temporary copy of the fixture (Milestone 2,
//! M2b, #49).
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
/// exists. `quote`'s callers in `app` include one of each kind: those
/// already in the fixture, and those `QUOTES` adds before the base commit.
const REPORT: &str = "\
app (bin)
  voided:
    quote_with_tax = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          unclaimed: main
store (lib)
  voided:
    removed: pricing::apply_discount = pure
      still a function at head: it lost its claims or its coverage
      consumers:
        app (bin)
          breaks: receipt::receipt_line = pure
        store (lib)
          breaks: orders::place_order = effects(db_read, db_write)
          propagated: pricing::quote = effects(db_read, db_write)
    pricing::quote = effects(db_read) -> effects(db_read, db_write)
      effect added: db_write
      consumers:
        app (bin)
          breaks: publish_price = idempotent, effects(db_read, fs)
          breaks: quote_and_log = effects(db_read, fs)
          propagated: quote_with_tax = effects(db_read, db_write)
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
    copy_dir(&fixture_dir(), &shop);
    let macros = Path::new(env!("CARGO_MANIFEST_DIR")).join("../warrant-macros");
    let macros = macros.canonicalize().unwrap();
    edit(&shop.join("Cargo.toml"), |text| {
        text.replace(
            "path = \"../../warrant-macros\"",
            &format!("path = {:?}", macros.display().to_string()),
        )
    });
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
        "warning: `orders::place_order` calls `pricing::apply_discount`, which has no",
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

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/shop")
        .canonicalize()
        .unwrap()
}

/// Runs `cargo-warrant` in `dir` with `args`, checking with this lint
/// library (and `cargo_args` for `cargo check`, after `--locked`).
fn warrant(dir: &Path, args: &[&str], cargo_args: &[&str]) -> Output {
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(args)
        .args(["--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"])
        .args(cargo_args);
    scrub_env(&mut command);
    command.output().expect("failed to run cargo-warrant")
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
