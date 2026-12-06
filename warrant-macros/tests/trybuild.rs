//! Checks the macro's errors (their text and where they point), plus a few
//! accepted items that `declare.rs` can't hold because the workspace forbids
//! `unsafe_code`.
//!
//! The expected output in `ui/*.stderr` is rustc's rendering, which can shift
//! between compiler releases. If these fail after a Rust upgrade and only the
//! rendering changed, re-bless with
//! `TRYBUILD=overwrite cargo test -p warrant-macros --test trybuild`
//! and review the diff.

#[test]
fn trybuild() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/*.rs");
    cases.pass("tests/pass/*.rs");
}
