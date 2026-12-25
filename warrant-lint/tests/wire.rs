//! Runs `cargo-warrant` on `fixtures/wire`, a two-crate workspace with a
//! hand-written codec, for the version-bump check (Milestone 4, M4a).
//!
//! `wire_files` runs the fixture's tests in a copy of the fixture, so that
//! an interrupted run changes nothing (#105), which must leave its golden
//! files (`codec/golden/`, M4c) as committed; then writes its wire files
//! afresh with `cargo warrant wire`, and requires its snapshot directory to
//! equal the committed one byte for byte, then `check` to pass and a second
//! `wire` to change nothing. When the files change on purpose, the test
//! fails and copies the new ones into `fixtures/wire/warrant/` (or
//! `fixtures/wire/codec/golden/`): review them with `git diff` and commit
//! them.
//!
//! `bumps_on_a_copy` changes a temporary copy of the fixture, in a git
//! repository, and runs `check`, `wire`, `wire --keep`, `diff` and `risk`
//! on each change: the helper two groups share (`check` lists it under
//! each), a bump of one constant and `--keep` for the other, a constant
//! lowered, a field reordered, a tag changed, and a comment, which moves
//! nothing. Before those, the bodies of two impls of `std::io::Write` the
//! action log's generic encoder reaches only through its generic parameter
//! (#103): `types::Log`'s, which `codec` can see, and `relay::Conn`'s, in a
//! crate that depends on `codec` and hands it to the encoder: `check` names
//! each. Then the index's key order, `types::Key`'s `Ord`, which its
//! encoder reaches only through the `BTreeMap` it names (#109); a change to
//! `relay::Mode`, which no group reaches now that the private generic
//! helper `codec::same` is resolved with the one type it is called with
//! (#108), and the open end it leaves once exported, its note naming it;
//! a statement under a feature that is off, whose text counts (#124);
//! and the function pointer the save's encoder hands to std's `map`, an
//! open end as a call through it is (#104).
//!
//! `evidence_on_a_copy` changes the tests of another copy (M4b): the
//! canonical-form test removed leaves its claim not tested and the wire
//! file stale; a unit test whose decode closure reaches another decoder
//! is evidence for no claim. `check`, `wire`, `diff` and `risk` run on each.
//! With the claims removed, the golden lines still have the test targets
//! checked.
//!
//! `golden_on_a_copy` keeps changed fingerprints with golden bytes (M4c):
//! refactors of the protocol's and the index's encoders that keep their
//! bytes, their golden tests passing, then `--keep`: `diff` reads `golden
//! bytes unchanged` and is not weakened, and `risk` lists the index's
//! group as tested and the protocol's, whose decoder golden bytes don't
//! reach, as asserted, saying what they don't reach; a change to the
//! protocol's bytes with the golden file rewritten by its test in the same
//! change, then `--keep`: weakened; a refactor of the protocol's decoder
//! alone, then `--keep`: weakened, ``golden bytes do not cover: fn
//! codec::decode_frame``; a keep of the save's group, which has no golden
//! bytes: weakened, and with a golden test and its file added in the same
//! change, weakened as first recorded there (#116); and the protocol's
//! golden test removed: `check`
//! reports the wire file stale, `wire` removes the line and the group's
//! outside lines, and the kept group is asserted with no golden bytes. The
//! golden tests run with `cargo test`, in `wire_files`'s target.
//!
//! `also_on_a_copy` changes the document format's further version constant
//! (#106): raised, `wire` writes the document's group and the bundle's,
//! which names the document's constant with `also`, with no `--keep`;
//! lowered, both are refused; a change to the document's encoder under a
//! bump of its constant counts for the bundle, and without one the
//! bundle's help names the inner group; with the bundle's `also` removed,
//! the help suggests it. Then further constants named with nothing raised
//! (#115): the bundle's `also` back carries its `kept from` mark, and the
//! protocol's tag named with `also` marks the protocol's group kept from
//! the fingerprint before, so `risk` lists both as asserted (kept); a real
//! raise of each clears the mark.
//!
//! `base_on_a_copy` raises the protocol's version, records it, and changes
//! its encoder again before merging (#123): `wire` refuses, naming
//! `--base`; `wire --base <rev>`, with the revision merged into, writes the
//! group plainly, over a `--keep` made in between too, whose mark `diff`
//! names beside the raise. Then the same with a version already merged and
//! an older `<rev>`: `wire` and `check` pass, and `diff` says voided.
//!
//! Needs `cargo-dylint` and `dylint-link` on `PATH`, as `tests/shop.rs`
//! does. Fingerprints are digests of source tokens and paths, so the
//! expected outputs are the same on every machine with the pinned
//! toolchain.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};

/// The tests run `cargo-warrant`, built once, and each its own workspace;
/// they take turns so that their builds don't compete.
static TURN: Mutex<()> = Mutex::new(());

/// The fixture's wire files, by name.
const WIRE_FILES: &[&str] = &["codec.lib.wire", "relay.lib.wire"];

#[test]
fn wire_files() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    // A copy, so that an interrupted run leaves the fixture as it was
    // (#105); its `target/` is kept from one run to the next.
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join("wire-files");
    if copy.exists() {
        for entry in std::fs::read_dir(&copy).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name() == "target" {
                continue;
            }
            if entry.path().is_dir() {
                std::fs::remove_dir_all(entry.path()).unwrap();
            } else {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
    }
    copy_fixture(&copy);
    // The golden files hold the encoders' bytes: the fixture's tests pass,
    // and leave them as committed (M4c). A test that fails rewrites its
    // file, which is copied into the fixture to review.
    let mut command = Command::new("cargo");
    command
        .current_dir(&copy)
        .args(["test", "--quiet", "--locked"]);
    scrub_env(&mut command);
    let output = command.output().expect("failed to run cargo test");
    let golden = Path::new("codec").join("golden");
    let differ = sync_snapshot(&copy.join(&golden), &fixture_dir().join(&golden));
    assert!(
        differ.is_empty() && output.status.success(),
        "the fixture's tests failed, or rewrote its golden files ({}); the new files are in \
         place: review them with `git diff`, and commit them if they are right\n{}{}",
        differ.join(", "),
        stdout(&output),
        String::from_utf8_lossy(&output.stderr)
    );
    for name in WIRE_FILES {
        let _ = std::fs::remove_file(copy.join("warrant").join(name));
    }
    let output = warrant(&copy, &["wire"]);
    assert_eq!(
        (stdout(&output).as_str(), output.status.code()),
        (WIRE_ADDED, Some(0)),
        "\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The snapshot directory, wire files and claims, as committed.
    let committed = fixture_dir().join("warrant");
    let differ = sync_snapshot(&copy.join("warrant"), &committed);
    if !differ.is_empty() {
        panic!(
            "fixtures/wire/warrant differs from what the lint and `cargo warrant wire` write: \
             {}; the new files are in place: review them with `git diff`, and commit them if \
             they are right",
            differ.join(", ")
        );
    }
    // The claims snapshot is the lint's, and the wire files are fresh.
    let output = warrant(&copy, &["check"]);
    assert_eq!(
        (stdout(&output).as_str(), output.status.code()),
        ("check passed\n", Some(0)),
        "\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The same code writes the same files.
    let output = warrant(&copy, &["wire"]);
    assert_eq!(
        stdout(&output),
        format!("{GROUPS_UNCHANGED}{EVIDENCE_UNCHANGED}")
    );
}

/// What `wire` says when it writes the fixture's wire files afresh.
const WIRE_ADDED: &str = "\
codec.lib.wire: `codec::DOC_FORMAT` = 1 (also codec::DOC_RULES = 7): added
codec.lib.wire: `codec::INDEX_VERSION` = 1: added
codec.lib.wire: `codec::LOG_VERSION` = 1: added
codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: added
codec.lib.wire: `codec::SAVE_VERSION` = 1: added
relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 1, codec::DOC_RULES = 7): added
codec.lib.wire: roundtrip codec::encode_doc -> codec::read_doc: added, tested by `frames::roundtrip_docs`
codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: added, tested by `codec::tests::listed`, `frames::roundtrip_frames`
codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: added, tested by `frames::canonical_frames`
codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: added, not tested
codec.lib.wire: golden codec::INDEX_VERSION `codec/golden/index.hex`: added, 3 values, by `codec::tests::golden_index`
codec.lib.wire: golden codec::LOG_VERSION `codec/golden/log.hex`: added, 3 values, by `codec::tests::golden_log`
codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: added, 3 values, by `frames::golden_frames`
codec.lib.wire: outside golden codec::LOG_VERSION: 12 members, was none
codec.lib.wire: outside golden codec::PROTOCOL_VERSION: 13 members, was none
";

/// Makes the files of `committed` those of `written`, the snapshot
/// directory of a copy of the fixture: the names of those that differed.
fn sync_snapshot(written: &Path, committed: &Path) -> Vec<String> {
    let names = |dir: &Path| -> std::collections::BTreeSet<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    let mut differ = Vec::new();
    for name in names(written).union(&names(committed)) {
        let new = std::fs::read(written.join(name)).ok();
        let old = std::fs::read(committed.join(name)).ok();
        if new == old {
            continue;
        }
        match new {
            Some(bytes) => std::fs::write(committed.join(name), bytes).unwrap(),
            None => std::fs::remove_file(committed.join(name)).unwrap(),
        }
        differ.push(name.clone());
    }
    differ
}

/// What `wire` says of the fixture's groups when they are as committed.
const GROUPS_UNCHANGED: &str = "\
codec.lib.wire: `codec::DOC_FORMAT` = 1 (also codec::DOC_RULES = 7): unchanged
codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged
codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged
codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: unchanged
codec.lib.wire: `codec::SAVE_VERSION` = 1: unchanged
relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 1, codec::DOC_RULES = 7): unchanged
";

/// What `wire` says of the documents' group when it is as committed.
const DOC_UNCHANGED: &str =
    "codec.lib.wire: `codec::DOC_FORMAT` = 1 (also codec::DOC_RULES = 7): unchanged\n";

/// What `wire` says of the bundle's group when it is as committed.
const RELAY_UNCHANGED: &str = "relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also \
                               codec::DOC_FORMAT = 1, codec::DOC_RULES = 7): unchanged\n";

/// What `wire` says of the fixture's evidence lines, for codec claims and
/// golden bytes, when they are as committed.
const EVIDENCE_UNCHANGED: &str = "\
codec.lib.wire: roundtrip codec::encode_doc -> codec::read_doc: unchanged
codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: unchanged
codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: unchanged
codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: unchanged
codec.lib.wire: golden codec::INDEX_VERSION `codec/golden/index.hex`: unchanged
codec.lib.wire: golden codec::LOG_VERSION `codec/golden/log.hex`: unchanged
codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: unchanged
";

/// What `wire` says of the fixture's golden lines when they are as
/// committed (M4c).
const GOLDEN_UNCHANGED: &str = "\
codec.lib.wire: golden codec::INDEX_VERSION `codec/golden/index.hex`: unchanged
codec.lib.wire: golden codec::LOG_VERSION `codec/golden/log.hex`: unchanged
codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: unchanged
";

/// The helps under a fingerprint changed under the same version, for a
/// constant of `codec`.
fn bump_help(constant: &str) -> String {
    bump_help_in(constant, "codec.lib.wire")
}

/// [`bump_help`], for a constant whose group is in `file`.
fn bump_help_in(constant: &str, file: &str) -> String {
    format!(
        "  = help: bump `{constant}` and run `cargo warrant wire`, or, if the bytes really are \
         the same (a refactor, a rename), run `cargo warrant wire --keep {constant}`; then \
         commit `warrant/{file}`\n  \
         = help: if this branch already raised `{constant}` and is not merged yet, run `cargo \
         warrant wire --base <rev>` instead, with the revision it will merge into (such as \
         `origin/main`): it compares with the record committed there\n"
    )
}

#[test]
fn bumps_on_a_copy() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (repo, wire) = repo_copy("wire");
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&wire, args);
        (stdout(&output), output.status.code())
    };
    let types = wire.join("types/src/lib.rs");
    let codec = wire.join("codec/src/lib.rs");

    // A comment in a root moves nothing.
    edit(&codec, |text| {
        text.replace(
            "    put_u32(out, frame.len);\n}",
            "    // The length last.\n    put_u32(out, frame.len);\n}",
        )
    });
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));

    // A std trait's impl in `types`, which `codec::encode_log` reaches only
    // through its generic parameter `W: std::io::Write` (#103): the impl is
    // a member of the action log's group, so a change to its body moves
    // that group, and no other.
    let log_body = (
        "        self.bytes.extend_from_slice(buf);\n        self.written",
        "        self.bytes.extend(buf.iter().rev());\n        self.written",
    );
    edit(&types, |text| text.replace(log_body.0, log_body.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::LOG_VERSION` changed and it is still 1\n  \
                 = note: changed: fn types::<Log as std::io::Write>::write\n  \
                 = note: end added: core::<[_]>::iter\n  \
                 = note: end added: core::iter::traits::collect::Extend::extend\n  \
                 = note: end added: core::iter::traits::iterator::Iterator::rev\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::LOG_VERSION")
            ),
            Some(1)
        )
    );
    // With a stdout nobody reads, the exit status is the same (#121), and
    // with a stderr nobody reads too (#127).
    for (command, status) in [("check", 1), ("wire", 1), ("facts", 0)] {
        for stderr in [false, true] {
            assert_eq!(
                status_with_closed(warrant_command(&wire, &[command]), stderr),
                Some(status),
                "{command}, stderr closed: {stderr}"
            );
        }
    }
    edit(&types, |text| text.replace(log_body.1, log_body.0));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    // `codec` can't see `relay`, which depends on it; `relay` records the
    // impl it hands to `encode_log`, and the group follows that.
    let relay = wire.join("relay/src/lib.rs");
    let conn_body = (
        "        self.sent.extend_from_slice(buf);\n",
        "        self.sent.extend_from_slice(buf);\n        self.sent.push(0);\n",
    );
    edit(&relay, |text| text.replace(conn_body.0, conn_body.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::LOG_VERSION` changed and it is still 1\n  \
                 = note: changed: fn relay::<Conn as std::io::Write>::write\n  \
                 = note: end added: alloc::vec::Vec::push\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::LOG_VERSION")
            ),
            Some(1)
        )
    );
    edit(&relay, |text| text.replace(conn_body.1, conn_body.0));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));

    // The index is written in key order, which `types::Key`'s `Ord`
    // decides, though its encoder calls no `Ord` (#109): the map's type
    // reaches the impls, so reordering the keys moves the index's group.
    // Before #109, `check` passed.
    let key_order = (
        "(self.b, self.a).cmp(&(other.b, other.a))",
        "(self.a, self.b).cmp(&(other.a, other.b))",
    );
    edit(&types, |text| text.replace(key_order.0, key_order.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::INDEX_VERSION` changed and it is still 1\n  \
                 = note: changed: fn types::<Key as std::cmp::Ord>::cmp\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::INDEX_VERSION")
            ),
            Some(1)
        )
    );
    edit(&types, |text| text.replace(key_order.1, key_order.0));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));

    // `codec::same`, a private generic helper `decode_frame` calls with
    // `u8` only, is resolved with `u8` (#108): the protocol's group has no
    // open end at `PartialEq`, so `relay::Mode`, whose `PartialEq` impl
    // `relay` hands to generic code, is no member, and a change to it moves
    // nothing. Before #108 the group reached it and every other `PartialEq`
    // impl `codec` can see, and `check` failed here.
    let mode = ("pub enum Mode {\n", "pub enum Mode {\n    Raw,\n");
    edit(&relay, |text| text.replace(mode.0, mode.1));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    edit(&relay, |text| text.replace(mode.1, mode.0));
    // Exported, its uses are not all known: the end stays open, and its
    // note names the function whose parameter left it so. Only the decoder
    // reaches it, so what it brings in is outside the golden bytes (M4c).
    let exported = (
        "\nfn same<T: PartialEq>(a: T, b: T) -> Option<()>",
        "\npub fn same<T: PartialEq>(a: T, b: T) -> Option<()>",
    );
    edit(&codec, |text| text.replace(exported.0, exported.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is still 3\n  \
                 = note: changed: fn codec::same\n  \
                 = note: added: fn codec::<Doc as std::cmp::PartialEq>::eq\n  \
                 = note: added: fn relay::<Mode as std::cmp::PartialEq>::eq\n  \
                 = note: added: fn types::<Frame as std::cmp::PartialEq>::eq\n  \
                 = note: added: fn types::<Key as std::cmp::PartialEq>::eq\n  \
                 = note: added: type codec::Doc\n  \
                 = note: added: type relay::Mode\n  \
                 = note: added: type types::Key\n  \
                 = note: end added: core::cmp::PartialEq\n  \
                 = note: open end added: core::cmp::PartialEq::eq: dynamic dispatch, or a generic \
                 parameter whose type is not known, in codec::same\n{}\n\
                 error: `warrant/codec.lib.wire` is stale: what the golden bytes of \
                 `codec::PROTOCOL_VERSION` reach changed\n  \
                 = note: now outside them: fn codec::<Doc as std::cmp::PartialEq>::eq, fn \
                 relay::<Mode as std::cmp::PartialEq>::eq, fn types::<Frame as \
                 std::cmp::PartialEq>::eq, fn types::<Key as std::cmp::PartialEq>::eq, type \
                 codec::Doc, type relay::Mode, type types::Key, end core::cmp::PartialEq, open \
                 core::cmp::PartialEq::eq\n  \
                 = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n\n\
                 check failed: 2 errors\n",
                bump_help("codec::PROTOCOL_VERSION")
            ),
            Some(1)
        )
    );
    edit(&codec, |text| text.replace(exported.1, exported.0));

    // A statement in the encoder under a feature that is off (#124): the
    // build leaves it out, and its text counts, which `check` says.
    let extra = (
        "    put_u32(out, frame.len);\n}",
        "    put_u32(out, frame.len);\n    #[cfg(feature = \"extra\")]\n    out.push(0);\n}",
    );
    edit(&codec, |text| text.replace(extra.0, extra.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is still 3\n  \
                 = note: changed: fn codec::encode_frame\n  \
                 = note: `fn codec::encode_frame` holds a `cfg`: the code it leaves out of this \
                 build counts too, since a build with it may write other bytes under the same \
                 version\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::PROTOCOL_VERSION")
            ),
            Some(1)
        )
    );
    edit(&codec, |text| text.replace(extra.1, extra.0));

    // The save's body is passed through `scramble`, a function pointer,
    // handed to std's `map`: an open end, as a call through it is (#104).
    // Calling it in a loop instead changes the encoder and its ends, and
    // no open end. Before #104 the hand-off was no open end, and this
    // change added one.
    let scramble = (
        "    let body: Vec<u8> = body.into_iter().map(scramble).collect();\n",
        "    for byte in body.iter_mut() {\n        *byte = scramble(*byte);\n    }\n",
    );
    edit(&codec, |text| text.replace(scramble.0, scramble.1));
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::SAVE_VERSION` changed and it is still 1\n  \
                 = note: changed: fn codec::encode_save\n  \
                 = note: end added: core::<[_]>::iter_mut\n  \
                 = note: end removed: core::iter::traits::collect::IntoIterator::into_iter\n  \
                 = note: end removed: core::iter::traits::iterator::Iterator::collect\n  \
                 = note: end removed: core::iter::traits::iterator::Iterator::map\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::SAVE_VERSION")
            ),
            Some(1)
        )
    );
    edit(&codec, |text| text.replace(scramble.1, scramble.0));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));

    // The helper both groups share: each is listed, with what moved.
    edit(&types, |text| {
        text.replace("to_le_bytes()", "to_be_bytes()")
    });
    let protocol_moved = format!(
        "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is still 3\n  \
         = note: changed: fn types::bytes::put_u32\n  \
         = note: end added: core::<u32>::to_be_bytes\n  \
         = note: end removed: core::<u32>::to_le_bytes\n{}",
        bump_help("codec::PROTOCOL_VERSION")
    );
    let save_moved = format!(
        "error: the code that encodes under `codec::SAVE_VERSION` changed and it is still 1\n  \
         = note: changed: fn types::bytes::put_u32\n  \
         = note: end added: core::<u32>::to_be_bytes\n{}",
        bump_help("codec::SAVE_VERSION")
    );
    assert_eq!(
        run(&["check"]),
        (
            format!("{protocol_moved}\n{save_moved}\ncheck failed: 2 errors\n"),
            Some(1)
        )
    );
    // `wire` refuses both, and writes nothing.
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{DOC_UNCHANGED}codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: refused\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: refused\n{RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}\n\
                 {protocol_moved}\n{save_moved}"
            ),
            Some(1)
        )
    );
    assert_eq!(
        git_output(&repo, &["status", "--porcelain", "wire/warrant"]),
        ""
    );

    // One bump: that group is written, the other still refused.
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 3", "PROTOCOL_VERSION: u16 = 4")
    });
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{DOC_UNCHANGED}codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: written, version 3 -> 4\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: refused\n{RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}\n\
                 {save_moved}"
            ),
            Some(1)
        )
    );
    // `--keep` for the other: kept, and `check` passes.
    assert_eq!(
        run(&["wire", "--keep", "codec::SAVE_VERSION"]),
        (
            format!(
                "{DOC_UNCHANGED}codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: unchanged\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: kept under 1: a person says the \
                 bytes did not change (first recorded as fp b60c73a6fd6484c7)\n\
                 {RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}"
            ),
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    // `diff`: the bump is coverage, the kept fingerprint a weakened
    // warrant, which `--fail-on weakened` fails on.
    let diff = "\
wire codec.lib.wire
  warrant weakened:
    version codec::SAVE_VERSION = 1, fp b60c73a6fd6484c7 -> 9c96eed7446d89a7
      fingerprint changed under version 1, kept: a person says the bytes did not change
      changed: fn types::bytes::put_u32
      end added: core::<u32>::to_be_bytes
  coverage:
    version codec::PROTOCOL_VERSION = 3 -> 4, fp 464e17c9a92c3291 -> da9cdd22e706fdc0
      version 3 -> 4
      changed: fn types::bytes::put_u32
      end added: core::<u32>::to_be_bytes
      end removed: core::<u32>::to_le_bytes
";
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!((out.as_str(), code), (diff, Some(0)));
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));
    // `risk`: the kept group is asserted; the action log's, with open
    // ends, conditional.
    let (risk, code) = run_plain(&wire, &["risk"]);
    assert_eq!(code, Some(0));
    assert!(
        risk.contains(
            "\nwire: 6 versions in 2 files: 3 proven, 2 conditional, 1 asserted (kept); 4 codec \
             claims: 3 tested, 1 asserted (not tested); std is trusted by the pinned toolchain, \
             and each dependency by its version\n"
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\nwire, asserted: a changed fingerprint was recorded with no version raised (`cargo \
             warrant wire --keep`, or an `also` constant added), and nothing checked that the \
             bytes did not change\n  \
             codec (lib)\n    codec::SAVE_VERSION = 1\n      kept from fp b60c73a6fd6484c7\n\n"
        ),
        "{risk}"
    );
    git(&repo, &["commit", "--quiet", "-am", "bumped and kept"]);

    // A version lowered: an error, and refused.
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 4", "PROTOCOL_VERSION: u16 = 2")
    });
    let lowered = "\
error: `codec::PROTOCOL_VERSION` is 2, lower than the 4 `warrant/codec.lib.wire` records
  = note: a number that old peers or old files may already hold would be reused for another encoding
  = help: raise `codec::PROTOCOL_VERSION` above 4; if a bump was undone, restore `warrant/codec.lib.wire` from git instead
";
    assert_eq!(
        run(&["check"]),
        (format!("{lowered}\ncheck failed: 1 error\n"), Some(1))
    );
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{DOC_UNCHANGED}codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 2: refused\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: unchanged\n{RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}\n\
                 {lowered}"
            ),
            Some(1)
        )
    );
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 2", "PROTOCOL_VERSION: u16 = 4")
    });

    // A field reordered moves the type, in the groups that reach it only
    // (the action log's, through `types::Entry`'s `From<Frame>`); a tag
    // changed moves the constant; a retargeted `use` shows as one function
    // removed and another added, in both groups that call it.
    edit(&types, |text| {
        text.replace(
            "    pub id: u32,\n    pub len: u32,",
            "    pub len: u32,\n    pub id: u32,",
        )
    });
    edit(&codec, |text| {
        text.replace("TAG_FRAME: u8 = 0xF0", "TAG_FRAME: u8 = 0xE0")
            .replace(
                "use types::bytes::{get_u32, put_u32};",
                "use types::be::put_u32;\nuse types::bytes::get_u32;",
            )
    });
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::LOG_VERSION` changed and it is \
                 still 1\n  = note: changed: type types::Frame\n{}\n\
                 error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is \
                 still 4\n  = note: changed: type types::Frame\n  \
                 = note: changed: const codec::TAG_FRAME\n  \
                 = note: added: fn types::be::put_u32\n  \
                 = note: removed: fn types::bytes::put_u32\n{}\n\
                 error: the code that encodes under `codec::SAVE_VERSION` changed and it is \
                 still 1\n  = note: added: fn types::be::put_u32\n  \
                 = note: removed: fn types::bytes::put_u32\n{}\ncheck failed: 3 errors\n",
                bump_help("codec::LOG_VERSION"),
                bump_help("codec::PROTOCOL_VERSION"),
                bump_help("codec::SAVE_VERSION")
            ),
            Some(1)
        )
    );
    // `--keep` naming no group writes nothing.
    let output = warrant(&wire, &["wire", "--keep", "codec::NO_SUCH_VERSION"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(
            "error: `--keep codec::NO_SUCH_VERSION` names no version constant a `wire(...)` \
             claim names; they are: `codec::DOC_FORMAT`, `codec::INDEX_VERSION`, \
             `codec::LOG_VERSION`, `codec::PROTOCOL_VERSION`, `codec::SAVE_VERSION`, \
             `relay::BUNDLE_VERSION`"
        ),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Bumps record them. The kept mark goes with the bump.
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 4", "PROTOCOL_VERSION: u16 = 5")
            .replace("SAVE_VERSION: u32 = 1", "SAVE_VERSION: u32 = 2")
            .replace("LOG_VERSION: u8 = 1", "LOG_VERSION: u8 = 2")
    });
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{DOC_UNCHANGED}codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 2: written, version 1 -> 2\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 5: written, version 4 -> 5\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 2: written, version 1 -> 2\n\
                 {RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}"
            ),
            Some(0)
        )
    );
    assert!(
        !std::fs::read_to_string(wire.join("warrant/codec.lib.wire"))
            .unwrap()
            .contains("# kept")
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains(
            "      version 4 -> 5\n      changed: type types::Frame\n      changed: const \
             codec::TAG_FRAME\n      added: fn types::be::put_u32\n      removed: fn \
             types::bytes::put_u32\n"
        ),
        "{out}"
    );
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains("\nwire: 6 versions in 2 files: 3 proven, 3 conditional; "),
        "{risk}"
    );
    // The save's group is conditional on the function pointer too (#104),
    // and each open end names the function it is in (#108).
    assert!(
        risk.contains(
            "\n    codec::SAVE_VERSION = 2\n      \
             open end fn(u8) -> u8: a call through a function value, in codec::encode_save\n"
        ),
        "{risk}"
    );
    std::fs::remove_dir_all(&repo).unwrap();
}

#[test]
fn evidence_on_a_copy() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (repo, wire) = repo_copy("evidence");
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&wire, args);
        (stdout(&output), output.status.code())
    };
    let codec = wire.join("codec/src/lib.rs");
    let frames = wire.join("codec/tests/frames.rs");
    let help = "  = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n";

    // The canonical-form test removed: its claim is not tested, and the
    // wire file is stale until `wire` writes it so.
    edit(&frames, |text| {
        let start = text.find("\n    #[test]\n    fn canonical_frames").unwrap();
        let end = start + text[start..].find("\n    }\n").unwrap() + "\n    }\n".len();
        format!("{}{}", &text[..start], &text[end..])
    });
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: `warrant/codec.lib.wire` is stale: the evidence for `canonical \
                 codec::encode_frame -> codec::decode_frame` changed\n  \
                 = note: the file records: tested by `frames::canonical_frames`\n  \
                 = note: now: not tested\n{help}\ncheck failed: 1 error\n"
            ),
            Some(1)
        )
    );
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{GROUPS_UNCHANGED}\
                 codec.lib.wire: roundtrip codec::encode_doc -> codec::read_doc: unchanged\n\
                 codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: unchanged\n\
                 codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: not tested \
                 (was tested by `frames::canonical_frames`)\n\
                 codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: unchanged\n\
                 {GOLDEN_UNCHANGED}"
            ),
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    // `diff`: a weakened warrant, which `--fail-on weakened` fails on.
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    canonical codec::encode_frame -> codec::decode_frame: tested by `frames::canonical_frames` -> not tested
      no test runs Warrant's check over both functions any more
",
            Some(0)
        )
    );
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));
    // `risk`: the claim is asserted.
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains("; 4 codec claims: 2 tested, 2 asserted (not tested); "),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\ncodec, asserted: a `roundtrip(...)` or `canonical(...)` claim no test runs \
             Warrant's check over\n  codec (lib)\n    canonical codec::encode_frame -> \
             codec::decode_frame\n    roundtrip codec::encode_log -> codec::decode_log\n"
        ),
        "{risk}"
    );
    assert!(
        risk.ends_with(
            "\ntested: a test runs Warrant's check over both functions of a codec claim, or \
             compares a kept wire group's encodings of chosen values with committed golden \
             bytes\n  codec (lib)\n    \
             roundtrip codec::encode_doc -> codec::read_doc\n      by \
             `frames::roundtrip_docs`\n    roundtrip codec::encode_frame -> codec::decode_frame\n      by \
             `codec::tests::listed`\n      by `frames::roundtrip_frames`\n"
        ),
        "{risk}"
    );
    git(
        &repo,
        &["commit", "--quiet", "-am", "canonical form not tested"],
    );

    // The unit test's decode closure reaches another decoder than the
    // claim's: the test is evidence for no claim, and the round trip is
    // tested by the integration test alone.
    edit(&codec, |text| {
        text.replace(
            "                decode_frame,\n            )",
            "                |bytes| decode_log::<Frame>(bytes),\n            )",
        )
    });
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: `warrant/codec.lib.wire` is stale: the evidence for `roundtrip \
                 codec::encode_frame -> codec::decode_frame` changed\n  \
                 = note: the file records: tested by `codec::tests::listed`, \
                 `frames::roundtrip_frames`\n  \
                 = note: now: tested by `frames::roundtrip_frames`\n{help}\n\
                 check failed: 1 error\n"
            ),
            Some(1)
        )
    );
    assert_eq!(run(&["wire"]).1, Some(0));
    let (out, _) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        out,
        "\
wire codec.lib.wire
  coverage:
    roundtrip codec::encode_frame -> codec::decode_frame: tested by `codec::tests::listed`, `frames::roundtrip_frames` -> tested by `frames::roundtrip_frames`
      other tests run the check
"
    );
    git(
        &repo,
        &[
            "commit",
            "--quiet",
            "-am",
            "the unit test decodes otherwise",
        ],
    );

    // A test target the lint can't check: no evidence, and `check` fails.
    let broken = (
        "fn encode(frame: &Frame)",
        "fn broken() {\n    no_such_function();\n}\n\nfn encode(frame: &Frame)",
    );
    edit(&frames, |text| text.replace(broken.0, broken.1));
    let (out, code) = run(&["check"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "error: `cargo dylint` reported errors in the test targets, printed above\n  \
             = note: the test targets are checked for the evidence of the `roundtrip(...)` and \
             `canonical(...)` claims and for golden bytes, which is not compared until they \
             pass\n\n\
             check failed: 1 error\n",
            Some(1)
        )
    );
    let output = warrant(&wire, &["wire"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot find function `no_such_function`"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    edit(&frames, |text| text.replace(broken.1, broken.0));

    // The claims removed: the lines are stale, and `wire` removes them.
    edit(&codec, |text| {
        text.replace(
            ",\n    roundtrip(decode_frame),\n    canonical(decode_frame)\n",
            "\n",
        )
        .replace(", roundtrip(decode_log::<Entry>))", ")")
        .replace(
            ", also = DOC_RULES), roundtrip(read_doc))",
            ", also = DOC_RULES))",
        )
    });
    let (out, code) = run(&["check"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("error: "))
            .collect::<Vec<_>>(),
        [
            "error: `warrant/codec.lib.wire` is stale: it has an evidence line for `roundtrip \
             codec::encode_doc -> codec::read_doc`, which no claim makes",
            "error: `warrant/codec.lib.wire` is stale: it has an evidence line for `roundtrip \
             codec::encode_frame -> codec::decode_frame`, which no claim makes",
            "error: `warrant/codec.lib.wire` is stale: it has an evidence line for `canonical \
             codec::encode_frame -> codec::decode_frame`, which no claim makes",
            "error: `warrant/codec.lib.wire` is stale: it has an evidence line for `roundtrip \
             codec::encode_log -> codec::decode_log`, which no claim makes",
        ]
    );
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{GROUPS_UNCHANGED}\
                 codec.lib.wire: roundtrip codec::encode_doc -> codec::read_doc: removed: no \
                 claim makes it any more\n\
                 codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: removed: \
                 no claim makes it any more\n\
                 codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: removed: \
                 no claim makes it any more\n\
                 codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: removed: no \
                 claim makes it any more\n\
                 {GOLDEN_UNCHANGED}"
            ),
            Some(0)
        )
    );
    // With no claim, the golden lines still have the test targets
    // checked (M4c): a broken one is reported.
    edit(&frames, |text| text.replace(broken.0, broken.1));
    let (out, code) = run(&["check"]);
    assert_eq!(code, Some(1));
    assert!(
        out.starts_with("error: `cargo dylint` reported errors in the test targets"),
        "{out}"
    );
    std::fs::remove_dir_all(&repo).unwrap();
}

#[test]
fn golden_on_a_copy() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (repo, wire) = repo_copy("golden");
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&wire, args);
        (stdout(&output), output.status.code())
    };
    // The fixture's golden tests, as a person runs them: whether they
    // passed. They build in `wire_files`'s target, whose dependencies are
    // built already.
    let golden_tests = || -> bool {
        let mut command = Command::new("cargo");
        command
            .current_dir(&wire)
            .args(["test", "--quiet", "--locked", "golden"])
            .env(
                "CARGO_TARGET_DIR",
                Path::new(env!("CARGO_TARGET_TMPDIR")).join("wire-files/target"),
            );
        scrub_env(&mut command);
        command
            .output()
            .expect("failed to run cargo test")
            .status
            .success()
    };
    let codec = wire.join("codec/src/lib.rs");
    let frames = wire.join("codec/tests/frames.rs");
    let unchanged = |constant: &str, version: &str| {
        format!("codec.lib.wire: `{constant}` = {version}: unchanged\n")
    };
    let kept = |constant: &str, version: &str, fp: &str| {
        format!(
            "codec.lib.wire: `{constant}` = {version}: kept under {version}: a person says the \
             bytes did not change (first recorded as fp {fp})\n"
        )
    };

    // Refactors that keep the bytes, of the protocol's encoder and of the
    // index's: their golden tests pass, the fingerprints move, and a person
    // keeps both.
    edit(&codec, |text| {
        text.replace(
            "    out.push(TAG_FRAME | frame.tag);\n",
            "    out.extend_from_slice(&[TAG_FRAME | frame.tag]);\n",
        )
        .replace(
            "        out.push(*value);\n",
            "        out.extend_from_slice(&[*value]);\n",
        )
    });
    assert!(golden_tests());
    let (out, code) = run(&["check"]);
    assert_eq!(code, Some(1));
    assert!(out.ends_with("check failed: 2 errors\n"), "{out}");
    let protocol_kept = kept("codec::PROTOCOL_VERSION", "3", "464e17c9a92c3291");
    assert_eq!(
        run(&[
            "wire",
            "--keep",
            "codec::PROTOCOL_VERSION",
            "--keep",
            "codec::INDEX_VERSION",
        ]),
        (
            format!(
                "{DOC_UNCHANGED}{}{}{protocol_kept}{}{RELAY_UNCHANGED}{EVIDENCE_UNCHANGED}",
                kept("codec::INDEX_VERSION", "1", "81e69965b3bcf1fd"),
                unchanged("codec::LOG_VERSION", "1"),
                unchanged("codec::SAVE_VERSION", "1"),
            ),
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    assert_eq!(
        git_output(&repo, &["status", "--porcelain"]),
        " M wire/codec/src/lib.rs\n M wire/warrant/codec.lib.wire\n"
    );
    // `diff`: the golden bytes did not change, and golden bytes reach
    // every member that changed: neither keep is a weakened warrant.
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  coverage:
    version codec::INDEX_VERSION = 1, fp 81e69965b3bcf1fd -> abe1596465fbf646
      fingerprint changed under version 1, kept; golden bytes unchanged: `codec/golden/index.hex`
      changed: fn codec::encode_index
      end removed: alloc::vec::Vec::push
    version codec::PROTOCOL_VERSION = 3, fp 464e17c9a92c3291 -> 88447fd85db5011f
      fingerprint changed under version 3, kept; golden bytes unchanged: `codec/golden/frames.hex`
      changed: fn codec::encode_frame
      end removed: alloc::vec::Vec::push
",
            Some(0)
        )
    );
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(0));
    // `risk`: the index's group, which golden bytes reach whole, is tested,
    // not proven; the protocol's, whose decoder they don't reach, stays
    // asserted, as the map can't tell what the keep changed.
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains(
            "\nwire: 6 versions in 2 files: 1 proven, 3 conditional, 1 tested (kept, golden \
             bytes), 1 asserted (kept); 4 codec claims: 3 tested, 1 asserted (not tested); "
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\nwire, asserted: a changed fingerprint was recorded with no version raised (`cargo \
             warrant wire --keep`, or an `also` constant added), and nothing checked that the \
             bytes did not change\n  \
             codec (lib)\n    codec::PROTOCOL_VERSION = 3\n      kept from fp \
             464e17c9a92c3291\n      golden bytes `codec/golden/frames.hex`: 3 values, by \
             `frames::golden_frames`\n      golden bytes do not reach: fn codec::decode_frame, fn \
             codec::same, fn types::bytes::get_u32, end core::<[_]>::first, end \
             core::<[_]>::get, and 8 more\n\n"
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\ntested: a test runs Warrant's check over both functions of a codec claim, or \
             compares a kept wire group's encodings of chosen values with committed golden \
             bytes\n  codec (lib)\n    codec::INDEX_VERSION = 1\n      kept from fp \
             81e69965b3bcf1fd\n      golden bytes `codec/golden/index.hex`: 3 values, by \
             `codec::tests::golden_index`\n    roundtrip codec::encode_doc -> codec::read_doc\n"
        ),
        "{risk}"
    );
    git(&repo, &["commit", "--quiet", "-am", "refactored, kept"]);

    // A change to the protocol's bytes, the golden file regenerated in the
    // same change, and a keep: a weakened warrant.
    edit(&codec, |text| {
        text.replace("const TAG_FRAME: u8 = 0xF0;", "const TAG_FRAME: u8 = 0xE0;")
    });
    assert!(
        !golden_tests(),
        "the golden test fails, and rewrites its file"
    );
    assert!(golden_tests());
    let index_unchanged = unchanged("codec::INDEX_VERSION", "1");
    let keep_protocol = format!(
        "{DOC_UNCHANGED}{index_unchanged}{}{protocol_kept}{}{RELAY_UNCHANGED}\
         {EVIDENCE_UNCHANGED}",
        unchanged("codec::LOG_VERSION", "1"),
        unchanged("codec::SAVE_VERSION", "1"),
    );
    assert_eq!(
        run(&["wire", "--keep", "codec::PROTOCOL_VERSION"]),
        (keep_protocol.clone(), Some(0))
    );
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    version codec::PROTOCOL_VERSION = 3, fp 88447fd85db5011f -> dd67757e5d4fecca
      fingerprint changed under version 3, kept: a person says the bytes did not change, and golden bytes changed: `codec/golden/frames.hex`
      changed: const codec::TAG_FRAME
",
            Some(0)
        )
    );
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));
    git(&repo, &["checkout", "--quiet", "--", "."]);

    // A refactor of the protocol's decoder alone, and a keep: its golden
    // bytes are unchanged, and say nothing of the decoder: weakened.
    edit(&codec, |text| {
        text.replace(
            "    if bytes.len() != 9 {\n",
            "    if bytes.len() < 9 || bytes.len() > 9 {\n",
        )
    });
    assert_eq!(
        run(&["wire", "--keep", "codec::PROTOCOL_VERSION"]),
        (keep_protocol, Some(0))
    );
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    version codec::PROTOCOL_VERSION = 3, fp 88447fd85db5011f -> fee13eebc5f53e33
      fingerprint changed under version 3, kept: a person says the bytes did not change, and golden bytes do not cover: fn codec::decode_frame
      changed: fn codec::decode_frame
",
            Some(0)
        )
    );
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));
    git(&repo, &["checkout", "--quiet", "--", "."]);

    // A keep with no golden evidence: the save's, a weakened warrant.
    edit(&codec, |text| {
        text.replace(
            "    sink.write(&adler2::adler32_slice(&body).to_le_bytes());\n",
            "    let sum = adler2::adler32_slice(&body);\n    sink.write(&sum.to_le_bytes());\n",
        )
    });
    assert_eq!(run(&["wire", "--keep", "codec::SAVE_VERSION"]).1, Some(0));
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    version codec::SAVE_VERSION = 1, fp b60c73a6fd6484c7 -> d83e06028ca64126
      fingerprint changed under version 1, kept: a person says the bytes did not change
      changed: fn codec::encode_save
",
            Some(0)
        )
    );
    let (_, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));

    // The same keep, kept, with a golden test for the save added in the
    // same change, its file new too: weakened, and the reason is that the
    // bytes were first recorded here (#116), not that golden bytes changed.
    edit(&codec, |text| {
        text.replace(
            "    /// The action log's bytes for chosen entries,",
            "    /// The save's bytes for chosen saves, recorded with the keep.\n    \
             #[test]\n    \
             fn golden_save() {\n        \
             golden(\"golden/save.hex\", [(0, 0), (7, 9)], |(level, score)| {\n            \
             let mut out = Vec::new();\n            \
             encode_save(&Save { level, score }, &mut out, |b| b);\n            \
             out\n        \
             })\n        \
             .unwrap();\n    \
             }\n\n    \
             /// The action log's bytes for chosen entries,",
        )
    });
    assert!(!golden_tests(), "the first run writes the save's file");
    assert!(golden_tests());
    let (out, code) = run(&["wire"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains(
            "codec.lib.wire: golden codec::SAVE_VERSION `codec/golden/save.hex`: added, 2 \
             values, by `codec::tests::golden_save`\n"
        ),
        "{out}"
    );
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    version codec::SAVE_VERSION = 1, fp b60c73a6fd6484c7 -> d83e06028ca64126
      fingerprint changed under version 1, kept: a person says the bytes did not change; its golden bytes were first recorded in this change, so they say nothing of the bytes before it
      changed: fn codec::encode_save
  coverage:
    added: golden codec::SAVE_VERSION `codec/golden/save.hex`: 2 values, by `codec::tests::golden_save`
      golden bytes recorded for the group, 2 values, by `codec::tests::golden_save`
",
            Some(0)
        )
    );
    git(&repo, &["checkout", "--quiet", "--", "."]);
    std::fs::remove_file(wire.join("codec/golden/save.hex")).unwrap();

    // The protocol's golden test removed: its line and its outside lines
    // are stale, and `wire` removes them; the kept group is asserted, with
    // no golden bytes.
    edit(&frames, |text| {
        let start = text
            .find("/// The protocol's bytes for chosen frames")
            .unwrap();
        let end = start + text[start..].find("\n}\n").unwrap() + "\n}\n\n".len();
        format!("{}{}", &text[..start], &text[end..])
    });
    assert_eq!(
        run(&["check"]),
        (
            "error: `warrant/codec.lib.wire` is stale: it has a golden line for \
             `codec/golden/frames.hex` under `codec::PROTOCOL_VERSION`, which no test checks\n  \
             = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n\n\
             check failed: 1 error\n"
                .to_owned(),
            Some(1)
        )
    );
    assert_eq!(
        run(&["wire"]),
        (
            format!(
                "{GROUPS_UNCHANGED}\
                 codec.lib.wire: roundtrip codec::encode_doc -> codec::read_doc: unchanged\n\
                 codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: unchanged\n\
                 codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: unchanged\n\
                 codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: unchanged\n\
                 codec.lib.wire: golden codec::INDEX_VERSION `codec/golden/index.hex`: unchanged\n\
                 codec.lib.wire: golden codec::LOG_VERSION `codec/golden/log.hex`: unchanged\n\
                 codec.lib.wire: golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: \
                 removed: no test checks it against the group any more\n\
                 codec.lib.wire: outside golden codec::PROTOCOL_VERSION: none, was 13 members\n"
            ),
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(
        (out.as_str(), code),
        (
            "\
wire codec.lib.wire
  warrant weakened:
    removed: golden codec::PROTOCOL_VERSION `codec/golden/frames.hex`: 3 values, by `frames::golden_frames`
      no test checks these golden bytes against the group any more
",
            Some(0)
        )
    );
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains(
            "\nwire, asserted: a changed fingerprint was recorded with no version raised (`cargo \
             warrant wire --keep`, or an `also` constant added), and nothing checked that the \
             bytes did not change\n  \
             codec (lib)\n    codec::PROTOCOL_VERSION = 3\n      kept from fp \
             464e17c9a92c3291\n\n"
        ),
        "{risk}"
    );
    std::fs::remove_dir_all(&repo).unwrap();
}

#[test]
fn also_on_a_copy() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (repo, wire) = repo_copy("also");
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&wire, args);
        (stdout(&output), output.status.code())
    };
    // What `wire` said of the two groups the change is about.
    let docs = |out: &str| -> String {
        out.lines()
            .filter(|line| line.contains("_FORMAT` =") || line.starts_with("relay.lib.wire"))
            .map(|line| format!("{line}\n"))
            .collect()
    };
    let codec = wire.join("codec/src/lib.rs");
    let relay = wire.join("relay/src/lib.rs");
    let commit = |message: &str| git(&repo, &["commit", "--quiet", "-am", message]);

    // The rules raised, and nothing else: both groups that name them are
    // stale, the envelope's through the document's constant it names, and
    // `wire` writes them with no `--keep`.
    edit(&codec, |text| {
        text.replace("DOC_RULES: u32 = 7", "DOC_RULES: u32 = 8")
    });
    assert_eq!(
        run(&["check"]),
        (
            "error: `warrant/codec.lib.wire` is stale: the version constants of the group of \
             `codec::DOC_FORMAT` changed\n  \
             = note: also codec::DOC_RULES 7 -> 8\n  \
             = help: run `cargo warrant wire`, and commit `warrant/codec.lib.wire`\n\n\
             error: `warrant/relay.lib.wire` is stale: the version constants of the group of \
             `relay::BUNDLE_VERSION` changed\n  \
             = note: also codec::DOC_RULES 7 -> 8\n  \
             = help: run `cargo warrant wire`, and commit `warrant/relay.lib.wire`\n\n\
             check failed: 2 errors\n"
                .to_owned(),
            Some(1)
        )
    );
    let (out, code) = run(&["wire"]);
    assert_eq!(
        (docs(&out).as_str(), code),
        (
            "codec.lib.wire: `codec::DOC_FORMAT` = 1 (also codec::DOC_RULES = 8): written, also \
             codec::DOC_RULES 7 -> 8\n\
             relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 1, \
             codec::DOC_RULES = 8): written, also codec::DOC_RULES 7 -> 8\n",
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    assert_eq!(
        run_plain(&wire, &["diff", "HEAD"]),
        (
            "\
wire codec.lib.wire
  coverage:
    version codec::DOC_FORMAT = 1 (also codec::DOC_RULES = 7 -> 8), fp 00fe21fbd57cbfa4
      also codec::DOC_RULES 7 -> 8 with no change the fingerprint sees: the change may be in what it can't see (open ends, std), or the bump is not needed
wire relay.lib.wire
  coverage:
    version relay::BUNDLE_VERSION = 1 (also codec::DOC_FORMAT = 1, codec::DOC_RULES = 7 -> 8), fp 414c480cb918aaca
      also codec::DOC_RULES 7 -> 8 with no change the fingerprint sees: the change may be in what it can't see (open ends, std), or the bump is not needed
"
            .to_owned(),
            Some(0)
        )
    );
    commit("rules raised");

    // Lowered: an error for each group, and `wire` writes nothing.
    edit(&codec, |text| {
        text.replace("DOC_RULES: u32 = 8", "DOC_RULES: u32 = 6")
    });
    let lowered = |file: &str, group: &str| {
        format!(
            "error: `codec::DOC_RULES` is 6, lower than the 8 `warrant/{file}` records for the \
             group of `{group}`\n  \
             = note: a number that old peers or old files may already hold would be reused for \
             another encoding\n  \
             = help: raise `codec::DOC_RULES` above 8; if a bump was undone, restore \
             `warrant/{file}` from git instead\n"
        )
    };
    let lowered = format!(
        "{}\n{}",
        lowered("codec.lib.wire", "codec::DOC_FORMAT"),
        lowered("relay.lib.wire", "relay::BUNDLE_VERSION")
    );
    assert_eq!(
        run(&["check"]),
        (format!("{lowered}\ncheck failed: 2 errors\n"), Some(1))
    );
    let (out, code) = run(&["wire"]);
    assert_eq!(
        (docs(&out).as_str(), code),
        (
            "codec.lib.wire: `codec::DOC_FORMAT` = 1 (also codec::DOC_RULES = 6): refused\n\
             relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 1, \
             codec::DOC_RULES = 6): refused\n",
            Some(1)
        )
    );
    assert!(out.ends_with(&format!("\n{lowered}")), "{out}");
    assert_eq!(
        git_output(&repo, &["status", "--porcelain", "wire/warrant"]),
        ""
    );
    edit(&codec, |text| {
        text.replace("DOC_RULES: u32 = 6", "DOC_RULES: u32 = 8")
    });

    // The document's encoder changed: the envelope's help says the change
    // is the inner format's, which it names, and whose bump counts for it.
    let reordered = (
        "    out.extend_from_slice(&doc.turn.to_le_bytes());\n    \
         out.extend_from_slice(&doc.score.to_le_bytes());\n",
        "    out.extend_from_slice(&doc.score.to_le_bytes());\n    \
         out.extend_from_slice(&doc.turn.to_le_bytes());\n",
    );
    edit(&codec, |text| text.replace(reordered.0, reordered.1));
    let relay_help = bump_help_in("relay::BUNDLE_VERSION", "relay.lib.wire");
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `codec::DOC_FORMAT` changed and it is still 1 \
                 (also codec::DOC_RULES = 8)\n  \
                 = note: changed: fn codec::encode_doc\n{}\n\
                 error: the code that encodes under `relay::BUNDLE_VERSION` changed and it is \
                 still 1 (also codec::DOC_FORMAT = 1, codec::DOC_RULES = 8)\n  \
                 = note: changed: fn codec::encode_doc\n{relay_help}  \
                 = help: every member that changed belongs to the group of `codec::DOC_FORMAT` \
                 too, which this group names with `also`: bump `codec::DOC_FORMAT`, and the bump \
                 counts for this group\n\n\
                 check failed: 2 errors\n",
                bump_help("codec::DOC_FORMAT")
            ),
            Some(1)
        )
    );
    // The inner bump counts for the envelope.
    edit(&codec, |text| {
        text.replace("DOC_FORMAT: u16 = 1", "DOC_FORMAT: u16 = 2")
    });
    let (out, code) = run(&["wire"]);
    assert_eq!(
        (docs(&out).as_str(), code),
        (
            "codec.lib.wire: `codec::DOC_FORMAT` = 2 (also codec::DOC_RULES = 8): written, \
             version 1 -> 2\n\
             relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 2, \
             codec::DOC_RULES = 8): written, also codec::DOC_FORMAT 1 -> 2\n",
            Some(0)
        )
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&wire, &["diff", "HEAD"]);
    assert_eq!(code, Some(0));
    assert!(
        out.ends_with(
            "wire relay.lib.wire\n  coverage:\n    version relay::BUNDLE_VERSION = 1 (also \
             codec::DOC_FORMAT = 1 -> 2, codec::DOC_RULES = 8), fp 414c480cb918aaca -> \
             b59cd218839f0086\n      also codec::DOC_FORMAT 1 -> 2\n      changed: fn \
             codec::encode_doc\n"
        ),
        "{out}"
    );
    commit("inner bump");

    // The envelope's `also` removed: the document's constants join its
    // fingerprint, which changes under the same version, and the help
    // suggests the `also` back, since the change is all the inner group's.
    edit(&relay, |text| {
        text.replace(
            "wire(version = BUNDLE_VERSION, also = codec::DOC_FORMAT)",
            "wire(version = BUNDLE_VERSION)",
        )
    });
    assert_eq!(
        run(&["check"]),
        (
            format!(
                "error: the code that encodes under `relay::BUNDLE_VERSION` changed and it is \
                 still 1 (also codec::DOC_FORMAT = 2, codec::DOC_RULES = 8)\n  \
                 = note: added: const codec::DOC_FORMAT\n  \
                 = note: added: const codec::DOC_RULES\n{relay_help}  \
                 = help: every member that changed belongs to the group of `codec::DOC_FORMAT` \
                 too, whose roots this group reaches: if these bytes embed that format, add \
                 `also = codec::DOC_FORMAT` to this group's `wire(...)` claims, so that its bump \
                 counts for this group\n\n\
                 check failed: 1 error\n"
            ),
            Some(1)
        )
    );
    // Kept, the removal is a weakened warrant.
    let (out, code) = run(&["wire", "--keep", "relay::BUNDLE_VERSION"]);
    assert_eq!(
        (docs(&out).as_str(), code),
        (
            "codec.lib.wire: `codec::DOC_FORMAT` = 2 (also codec::DOC_RULES = 8): unchanged\n\
             relay.lib.wire: `relay::BUNDLE_VERSION` = 1: kept under 1: a person says the bytes \
             did not change (first recorded as fp b59cd218839f0086)\n",
            Some(0)
        )
    );
    assert_eq!(
        run_plain(&wire, &["diff", "HEAD"]),
        (
            "\
wire relay.lib.wire
  warrant weakened:
    version relay::BUNDLE_VERSION = 1 (also codec::DOC_FORMAT = 2 (removed), codec::DOC_RULES = 8 (removed)), fp b59cd218839f0086 -> 3ddcc325ddd02b54
      also codec::DOC_FORMAT = 2 removed: it no longer versions the group
      also codec::DOC_RULES = 8 removed: it no longer versions the group
      fingerprint changed under version 1, kept: a person says the bytes did not change
      added: const codec::DOC_FORMAT
      added: const codec::DOC_RULES
"
            .to_owned(),
            Some(0)
        )
    );
    commit("bundle's also removed, kept");

    // A further constant named with nothing raised is a keep in all but
    // name (#115): the bundle's `also` back, in a group a person kept,
    // carries its mark forward; the protocol's tag named with `also`, in
    // a group with no mark, leaves the fingerprint, which changes, and the
    // group is marked kept from the fingerprint before. `risk` lists both
    // as asserted (kept), as it listed the bundle before.
    edit(&relay, |text| {
        text.replace(
            "wire(version = BUNDLE_VERSION)",
            "wire(version = BUNDLE_VERSION, also = codec::DOC_FORMAT)",
        )
    });
    edit(&codec, |text| {
        text.replace(
            "    wire(version = PROTOCOL_VERSION),\n    roundtrip(decode_frame),",
            "    wire(version = PROTOCOL_VERSION, also = TAG_FRAME),\n    roundtrip(decode_frame),",
        )
    });
    let (out, code) = run(&["wire"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains(
            "codec.lib.wire: `codec::PROTOCOL_VERSION` = 3 (also codec::TAG_FRAME = 240): \
             written, also codec::TAG_FRAME = 240 added, kept from fp 464e17c9a92c3291, as \
             nothing was raised\n"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "relay.lib.wire: `relay::BUNDLE_VERSION` = 1 (also codec::DOC_FORMAT = 2, \
             codec::DOC_RULES = 8): written, also codec::DOC_FORMAT = 2 added, also \
             codec::DOC_RULES = 8 added, kept from fp b59cd218839f0086, as nothing was raised\n"
        ),
        "{out}"
    );
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    // `diff` says so as before: weakened.
    let (out, code) = run_plain(&wire, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1));
    assert!(
        out.starts_with(
            "wire codec.lib.wire\n  warrant weakened:\n    version codec::PROTOCOL_VERSION = 3 \
             (also codec::TAG_FRAME = 240 (added)), fp 464e17c9a92c3291 -> c448582d037ac3a3\n      \
             also codec::TAG_FRAME = 240 added, with no version raised: the fingerprint changed, \
             and it passes as a bump only because the group names a further version constant \
             now\n      removed: const codec::TAG_FRAME\n"
        ),
        "{out}"
    );
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains(
            "\nwire: 6 versions in 2 files: 1 proven, 3 conditional, 2 asserted (kept); "
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\n  codec (lib)\n    codec::PROTOCOL_VERSION = 3 (also codec::TAG_FRAME = 240)\n      \
             kept from fp 464e17c9a92c3291\n"
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\n  relay (lib)\n    relay::BUNDLE_VERSION = 1 (also codec::DOC_FORMAT = 2, \
             codec::DOC_RULES = 8)\n      kept from fp b59cd218839f0086\n"
        ),
        "{risk}"
    );
    commit("further constants named, nothing raised");

    // A real raise clears the mark: old bytes are refused from then on.
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 3", "PROTOCOL_VERSION: u16 = 4")
    });
    edit(&relay, |text| {
        text.replace("BUNDLE_VERSION: u8 = 1", "BUNDLE_VERSION: u8 = 2")
    });
    let (out, code) = run(&["wire"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains(
            "codec.lib.wire: `codec::PROTOCOL_VERSION` = 4 (also codec::TAG_FRAME = 240): \
             written, version 3 -> 4\n"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "relay.lib.wire: `relay::BUNDLE_VERSION` = 2 (also codec::DOC_FORMAT = 2, \
             codec::DOC_RULES = 8): written, version 1 -> 2\n"
        ),
        "{out}"
    );
    let (risk, _) = run_plain(&wire, &["risk"]);
    assert!(
        risk.contains("\nwire: 6 versions in 2 files: 3 proven, 3 conditional; "),
        "{risk}"
    );
    assert!(!risk.contains("kept from"), "{risk}");
    std::fs::remove_dir_all(&repo).unwrap();
}

#[test]
fn base_on_a_copy() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (repo, wire) = repo_copy("base");
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&wire, args);
        (stdout(&output), output.status.code())
    };
    // What `wire` said of the protocol's group, and before every group.
    let protocol = |out: &str| -> String {
        out.lines()
            .filter(|line| line.starts_with("compared") || line.contains("PROTOCOL_VERSION` ="))
            .map(|line| format!("{line}\n"))
            .collect()
    };
    let compared = |rev: &str| {
        let commit = git_output(&repo, &["rev-parse", rev]);
        format!(
            "compared with the wire files committed at `{rev}` ({})\n",
            &commit[..12]
        )
    };
    let wire_file = wire.join("warrant/codec.lib.wire");
    let marked = || {
        std::fs::read_to_string(&wire_file)
            .unwrap()
            .contains("# kept from")
    };
    let codec = wire.join("codec/src/lib.rs");
    git(&repo, &["tag", "merged"]);

    // The protocol raised, recorded and committed on a branch.
    edit(&codec, |text| {
        text.replace("PROTOCOL_VERSION: u16 = 3", "PROTOCOL_VERSION: u16 = 4")
            .replace(
                "    out.push(TAG_FRAME | frame.tag);\n",
                "    out.push(TAG_FRAME | frame.tag);\n    out.push(1);\n",
            )
    });
    assert_eq!(run(&["wire"]).1, Some(0));
    git(&repo, &["commit", "--quiet", "-am", "raised"]);

    // Changed again before merging: refused, and the help names `--base`.
    edit(&codec, |text| {
        text.replace("    out.push(1);\n", "    out.push(2);\n")
    });
    let refused = format!(
        "error: the code that encodes under `codec::PROTOCOL_VERSION` changed and it is still \
         4\n  = note: changed: fn codec::encode_frame\n{}",
        bump_help("codec::PROTOCOL_VERSION")
    );
    assert_eq!(
        run(&["check"]),
        (format!("{refused}\ncheck failed: 1 error\n"), Some(1))
    );
    let (out, code) = run(&["wire"]);
    assert_eq!(code, Some(1));
    assert!(out.ends_with(&format!("\n{refused}")), "{out}");

    // The false way out, `--keep`: `diff` names the mark beside the raise,
    // which is coverage all the same.
    assert_eq!(
        run(&["wire", "--keep", "codec::PROTOCOL_VERSION"]).1,
        Some(0)
    );
    assert!(marked());
    let (out, code) = run_plain(&wire, &["diff", "merged"]);
    assert_eq!(code, Some(0));
    assert!(
        out.contains("  coverage:\n    version codec::PROTOCOL_VERSION = 3 -> 4, fp "),
        "{out}"
    );
    assert!(
        out.contains(
            "\n      version 3 -> 4\n      marked kept from fp bb6a5206d00ec43f: the fingerprint \
             changed again after the version was raised, and a person says the bytes did not\n"
        ),
        "{out}"
    );

    // The right one: compared with the revision merged into, the version is
    // raised, and written with no mark.
    let (out, code) = run(&["wire", "--base", "merged"]);
    assert_eq!(
        (protocol(&out), code),
        (
            format!(
                "{}codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: written, version 3 -> 4\n",
                compared("merged")
            ),
            Some(0)
        )
    );
    assert!(!marked());
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&wire, &["diff", "merged"]);
    assert_eq!(code, Some(0));
    assert!(!out.contains("kept from"), "{out}");

    // Version 4 merged, then changed with no bump: an older revision hides
    // it from `wire` and `check`, and `diff` against what is merged shows
    // it as voided.
    git(&repo, &["commit", "--quiet", "-am", "merged"]);
    git(&repo, &["tag", "merged-too"]);
    edit(&codec, |text| {
        text.replace("    out.push(2);\n", "    out.push(3);\n")
    });
    let (out, code) = run(&["wire", "--base", "merged-too"]);
    assert_eq!(code, Some(1));
    assert!(
        out.contains(
            "\nerror: the code that encodes under `codec::PROTOCOL_VERSION` changed since \
             `merged-too` and it is still 4\n"
        ),
        "{out}"
    );
    assert_eq!(run(&["wire", "--base", "merged"]).1, Some(0));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&wire, &["diff", "merged-too"]);
    assert_eq!(code, Some(1));
    assert!(
        out.starts_with(
            "wire codec.lib.wire\n  voided:\n    version codec::PROTOCOL_VERSION = 4, "
        ) && out.contains("\n      fingerprint changed without a version bump (still 4)\n"),
        "{out}"
    );
    std::fs::remove_dir_all(&repo).unwrap();
}

/// A crate of rules, which encode nothing: what they decide is under a
/// version, as the README's example has it.
const RULES: &str = r#"//! Fees by weight and distance.
use warrant_macros::warrant;

/// Raise when any parcel's fee changes.
pub const RULES_VERSION: u32 = 1;

#[derive(Clone, Copy)]
pub struct Account {
    pub owed: u32,
    pub parcels: u16,
}

#[warrant(pure, wire(version = RULES_VERSION))]
pub fn fee(weight: u32, distance: u32) -> u32 {
    let base = rounded(weight / 10);
    if distance > 100 { base * 2 } else { base }
}

fn rounded(x: u32) -> u32 {
    x / 5 * 5
}

impl Account {
    #[warrant(pure, wire(version = RULES_VERSION))]
    pub fn charge(&mut self, weight: u32, distance: u32) {
        self.owed += fee(weight, distance);
        self.parcels += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_fees() {
        let parcels = [(0, 0), (120, 100), (120, 101), (999, 5000)];
        warrant_testing::golden("golden/fees.hex", parcels, |(weight, distance)| {
            fee(weight, distance).to_le_bytes()
        })
        .unwrap();
    }

    #[test]
    fn golden_account() {
        let days = [&[][..], &[(120, 100), (999, 101)]];
        warrant_testing::golden("golden/account.hex", days, |parcels| {
            let mut account = Account { owed: 0, parcels: 0 };
            for &(weight, distance) in parcels {
                account.charge(weight, distance);
            }
            let mut out = account.owed.to_le_bytes().to_vec();
            out.extend(account.parcels.to_le_bytes());
            out
        })
        .unwrap();
    }
}
"#;

/// Golden bytes back a keep of a group whose roots encode nothing: the
/// encode closure calls the root and writes what it decided as bytes.
#[test]
fn golden_on_rules() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let repo = Path::new(env!("CARGO_TARGET_TMPDIR")).join("golden-rules");
    if repo.exists() {
        std::fs::remove_dir_all(&repo).unwrap();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let root = root.canonicalize().unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        format!(
            "[package]\nname = \"rules\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [dependencies]\nwarrant-macros = {{ path = {:?} }}\n\n\
             [dev-dependencies]\nwarrant-testing = {{ path = {:?} }}\n\n\
             [lints.rust]\nunexpected_cfgs = {{ level = \"warn\", check-cfg = \
             ['cfg(dylint_lib, values(any()))'] }}\n",
            root.join("warrant-macros"),
            root.join("warrant-testing"),
        ),
    )
    .unwrap();
    std::fs::write(
        repo.join("dylint.toml"),
        "[warrant_lint]\nsnapshot = \"warrant\"\n",
    )
    .unwrap();
    std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    std::fs::write(repo.join("src/lib.rs"), RULES).unwrap();
    let cargo = |args: &[&str]| -> bool {
        let mut command = Command::new("cargo");
        command.current_dir(&repo).args(args);
        scrub_env(&mut command);
        command
            .output()
            .expect("failed to run cargo")
            .status
            .success()
    };
    let run = |args: &[&str]| -> (String, Option<i32>) {
        let output = warrant(&repo, args);
        (stdout(&output), output.status.code())
    };
    assert!(cargo(&["generate-lockfile", "--offline"]));
    let golden_tests = || cargo(&["test", "--quiet", "--locked", "--lib"]);
    assert!(!golden_tests(), "the first run writes the files");
    assert!(golden_tests());
    let (out, code) = run(&["wire"]);
    assert_eq!(code, Some(0), "{out}");
    git(&repo, &["init", "--quiet"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "base"]);
    let wire = std::fs::read_to_string(repo.join("warrant/rules.lib.wire")).unwrap();
    assert!(
        wire.contains("  roots: rules::Account::charge, rules::fee\n")
            && wire.ends_with(
                "golden rules::RULES_VERSION `golden/account.hex`: 2 values, by \
                 `rules::tests::golden_account`\n\
                 golden rules::RULES_VERSION `golden/fees.hex`: 4 values, by \
                 `rules::tests::golden_fees`\n"
            ),
        "{wire}"
    );

    // A refactor of a helper no test names: the fees are the same, and the
    // keep is covered.
    let lib = repo.join("src/lib.rs");
    edit(&lib, |text| text.replace("x / 5 * 5\n", "x - x % 5\n"));
    assert!(golden_tests());
    let (out, code) = run(&["check"]);
    assert_eq!(code, Some(1), "{out}");
    let (out, code) = run(&["wire", "--keep", "rules::RULES_VERSION"]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    let (out, code) = run_plain(&repo, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("  coverage:\n    version rules::RULES_VERSION = 1, ")
            && out.contains(
                "      fingerprint changed under version 1, kept; golden bytes unchanged: \
             `golden/account.hex`, `golden/fees.hex`\n      changed: fn rules::rounded\n"
            ),
        "{out}"
    );
    let (risk, _) = run_plain(&repo, &["risk"]);
    assert!(risk.contains("1 tested (kept, golden bytes)"), "{risk}");
    git(&repo, &["commit", "--quiet", "-am", "refactored, kept"]);

    // A fee that changes: the test fails, and a keep over the regenerated
    // files is a weakened warrant.
    edit(&lib, |text| {
        text.replace("distance > 100", "distance >= 100")
    });
    assert!(!golden_tests());
    assert!(golden_tests());
    let (out, code) = run(&["wire", "--keep", "rules::RULES_VERSION"]);
    assert_eq!(code, Some(0), "{out}");
    let (out, code) = run_plain(&repo, &["diff", "--fail-on", "weakened", "HEAD"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("golden bytes changed: `golden/account.hex`, `golden/fees.hex`"),
        "{out}"
    );
}

/// Copies the fixture to `to`, leaving out `target/`, with `warrant-macros`
/// and `warrant-testing` found from there.
fn copy_fixture(to: &Path) {
    copy_dir(&fixture_dir(), to);
    let path = |name: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(name)
            .canonicalize()
            .unwrap()
            .display()
            .to_string()
    };
    edit(&to.join("Cargo.toml"), |text| {
        text.replace(
            "path = \"../../warrant-macros\"",
            &format!("path = {:?}", path("warrant-macros")),
        )
        .replace(
            "path = \"../../warrant-testing\"",
            &format!("path = {:?}", path("warrant-testing")),
        )
    });
}

/// A copy of the fixture in a git repository at `repo`, committed: the
/// workspace's directory.
fn repo_copy(name: &str) -> (PathBuf, PathBuf) {
    let repo = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if repo.exists() {
        std::fs::remove_dir_all(&repo).unwrap();
    }
    let wire = repo.join("wire");
    copy_fixture(&wire);
    std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["init", "--quiet"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "--quiet", "-m", "base"]);
    (repo, wire)
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/wire")
        .canonicalize()
        .unwrap()
}

/// Runs `cargo-warrant` in `dir` with `args`, checking with this lint
/// library.
fn warrant(dir: &Path, args: &[&str]) -> Output {
    warrant_command(dir, args)
        .output()
        .expect("failed to run cargo-warrant")
}

fn warrant_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(args)
        .args(["--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"]);
    scrub_env(&mut command);
    command
}

/// Runs `command` with a stdout nobody reads, as after `| head -1` (#121),
/// and with `stderr`, a stderr nobody reads either, as after `2>&1 | head
/// -1` (#127): its exit status, which is 101 if it panicked.
fn status_with_closed(mut command: Command, stderr: bool) -> Option<i32> {
    // The write end of a pipe whose reader has exited.
    let closed_pipe = || {
        let mut reader = Command::new("git")
            .arg("--version")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("failed to run `git`");
        let pipe = reader.stdin.take().expect("stdin is piped");
        reader.wait().unwrap();
        Stdio::from(pipe)
    };
    command.stdout(closed_pipe()).stderr(if stderr {
        closed_pipe()
    } else {
        Stdio::piped()
    });
    let output = command
        .spawn()
        .and_then(|child| child.wait_with_output())
        .expect("failed to run cargo-warrant");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    output.status.code()
}

/// Runs `cargo-warrant` in `dir` with `args` and nothing for `cargo
/// dylint` (`diff`, `risk`): what it printed, and its exit status.
fn run_plain(dir: &Path, args: &[&str]) -> (String, Option<i32>) {
    let mut command = Command::new(cargo_warrant());
    command.current_dir(dir).args(args);
    scrub_env(&mut command);
    let output = command.output().expect("failed to run cargo-warrant");
    (stdout(&output), output.status.code())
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

fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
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
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    command
}

fn git(dir: &Path, args: &[&str]) {
    let status = git_command(dir, args).status().expect("failed to run git");
    assert!(status.success(), "git {args:?} failed");
}

fn git_output(dir: &Path, args: &[&str]) -> String {
    let output = git_command(dir, args).output().expect("failed to run git");
    assert!(output.status.success(), "git {args:?} failed");
    stdout(&output)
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
