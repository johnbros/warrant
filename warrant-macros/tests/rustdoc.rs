//! Builds rustdoc for a small crate that uses the macro and checks how the
//! marker renders: a readable last paragraph, **Warrant:** and the claim in
//! the attribute's own syntax, with the format's version in an HTML comment
//! the page does not show. rustdoc's lints that could fire on the line are
//! denied.
//!
//! The crate is written to `CARGO_TARGET_TMPDIR` and documented offline with
//! the workspace's lock file, so it needs no network; the first run compiles
//! the macro's dependencies once. Skipped, with a message, if `rustdoc` is
//! not installed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LIB: &str = r#"//! Functions that carry claims.

use warrant_macros::warrant;

/// Writes the snapshot.
///
/// Overwrites the whole file.
#[warrant(assert(idempotent), effects(fs))]
pub fn save(text: &str) -> usize {
    text.len()
}

#[warrant(pure, deterministic)]
pub fn step(x: i64) -> i64 {
    x.wrapping_add(1)
}

/// Before the claim.
#[warrant(idempotent, effects(db_write))]
/// After the claim.
pub fn upsert(id: u64) -> u64 {
    id
}
"#;

const MANIFEST: &str = r#"[package]
name = "rendered"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
warrant-macros = { path = "MACROS" }

[workspace]
"#;

#[test]
fn marker_renders_as_a_readable_line() {
    let rustdoc = std::env::var("RUSTDOC").unwrap_or_else(|_| "rustdoc".to_owned());
    if !Command::new(&rustdoc)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipped: `{rustdoc}` is not available");
        return;
    }

    let macros = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let krate = tmp.join("rustdoc-crate");
    fs::create_dir_all(krate.join("src")).unwrap();
    let manifest = MANIFEST.replace("MACROS", &macros.display().to_string());
    fs::write(krate.join("Cargo.toml"), manifest).unwrap();
    fs::write(krate.join("src/lib.rs"), LIB).unwrap();
    fs::copy(macros.join("../Cargo.lock"), krate.join("Cargo.lock")).unwrap();

    let target = tmp.join("rustdoc-target");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args(["doc", "--offline", "--no-deps", "--quiet"])
        .current_dir(&krate)
        .env("CARGO_TARGET_DIR", &target)
        .env(
            "RUSTDOCFLAGS",
            "-D warnings -D rustdoc::broken_intra_doc_links -D rustdoc::invalid_html_tags \
             -D rustdoc::bare_urls -D rustdoc::unescaped_backticks",
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "cargo doc failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let docs = target.join("doc/rendered");
    let docblock = |file: &str| {
        let html = fs::read_to_string(docs.join(file)).unwrap();
        let start = html
            .find(r#"<div class="docblock">"#)
            .unwrap_or_else(|| panic!("no docblock in {file}"));
        let end = start + html[start..].find("</div>").unwrap();
        let block = html[start..end].to_owned();
        assert!(!html.contains("**Warrant"), "{file}: raw Markdown\n{html}");
        assert!(!html.contains("@warrant"), "{file}: old marker\n{html}");
        assert!(!html.contains("&lt;!--"), "{file}: comment shown\n{html}");
        block
    };

    // Own docs first, the claim last.
    assert_eq!(
        docblock("fn.save.html"),
        "<div class=\"docblock\"><p>Writes the snapshot.</p>\n\
         <p>Overwrites the whole file.</p>\n\
         <p><strong>Warrant:</strong> <code>assert(idempotent), effects(fs)</code> \
         <!-- warrant/2 --></p>\n"
    );
    // No docs of its own: the claim is all there is.
    assert_eq!(
        docblock("fn.step.html"),
        "<div class=\"docblock\"><p><strong>Warrant:</strong> \
         <code>deterministic, pure</code> <!-- warrant/2 --></p>\n"
    );
    // Docs written after the attribute still come before the claim.
    assert_eq!(
        docblock("fn.upsert.html"),
        "<div class=\"docblock\"><p>Before the claim.\nAfter the claim.</p>\n\
         <p><strong>Warrant:</strong> <code>idempotent, effects(db_write)</code> \
         <!-- warrant/2 --></p>\n"
    );

    // The summary in the module's item list is the item's own first line.
    let index = fs::read_to_string(docs.join("index.html")).unwrap();
    assert!(
        index.contains(r#"title="fn rendered::save">save</a></dt><dd>Writes the snapshot.</dd>"#),
        "{index}"
    );
    assert!(
        index.contains(r#"title="fn rendered::upsert">upsert</a></dt><dd>Before the claim."#),
        "{index}"
    );
}
