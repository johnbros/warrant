//! Runs `cargo-warrant` on `fixtures/wire`, a two-crate workspace with a
//! hand-written codec, for the version-bump check (Milestone 4, M4a).
//!
//! `wire_files` writes the fixture's wire files afresh with `cargo warrant
//! wire` and requires them to equal the committed ones byte for byte, then
//! `check` to pass and a second `wire` to change nothing. When the files
//! change on purpose, the test fails and leaves the new ones in place in
//! `fixtures/wire/warrant/`: review them with `git diff` and commit them.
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
//! and the function pointer the save's encoder hands to std's `map`, an
//! open end as a call through it is (#104).
//!
//! `evidence_on_a_copy` changes the tests of another copy (M4b): the
//! canonical-form test removed leaves its claim not tested and the wire
//! file stale; a unit test whose decode closure reaches another decoder
//! is evidence for no claim. `check`, `wire`, `diff` and `risk` run on each.
//!
//! Needs `cargo-dylint` and `dylint-link` on `PATH`, as `tests/shop.rs`
//! does. Fingerprints are digests of source tokens and paths, so the
//! expected outputs are the same on every machine with the pinned
//! toolchain.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};

/// The tests run `cargo-warrant`, built once, and each its own workspace;
/// they take turns so that their builds don't compete.
static TURN: Mutex<()> = Mutex::new(());

/// The fixture's wire files, by name.
const WIRE_FILES: &[&str] = &["codec.lib.wire"];

#[test]
fn wire_files() {
    let _turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let fixture = fixture_dir();
    let dir = fixture.join("warrant");
    let committed: Vec<String> = WIRE_FILES
        .iter()
        .map(|name| std::fs::read_to_string(dir.join(name)).unwrap_or_default())
        .collect();
    for name in WIRE_FILES {
        let _ = std::fs::remove_file(dir.join(name));
    }
    let output = warrant(&fixture, &["wire"]);
    assert_eq!(
        (stdout(&output).as_str(), output.status.code()),
        (
            "codec.lib.wire: `codec::INDEX_VERSION` = 1: added\n\
             codec.lib.wire: `codec::LOG_VERSION` = 1: added\n\
             codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: added\n\
             codec.lib.wire: `codec::SAVE_VERSION` = 1: added\n\
             codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: added, tested \
             by `codec::tests::listed`, `frames::roundtrip_frames`\n\
             codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: added, tested \
             by `frames::canonical_frames`\n\
             codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: added, not \
             tested\n",
            Some(0)
        ),
        "\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written: Vec<String> = WIRE_FILES
        .iter()
        .map(|name| std::fs::read_to_string(dir.join(name)).unwrap_or_default())
        .collect();
    if written != committed {
        panic!(
            "the wire files of fixtures/wire differ from the committed ones; the new files are \
             in place: review them with `git diff`, and commit them if they are right"
        );
    }
    // The claims snapshot is the lint's, and the wire files are fresh.
    let output = warrant(&fixture, &["check"]);
    assert_eq!(
        (stdout(&output).as_str(), output.status.code()),
        ("check passed\n", Some(0)),
        "\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The same code writes the same files.
    let output = warrant(&fixture, &["wire"]);
    assert_eq!(
        stdout(&output),
        format!(
            "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
         codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
         codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: unchanged\n\
         codec.lib.wire: `codec::SAVE_VERSION` = 1: unchanged\n{EVIDENCE_UNCHANGED}"
        )
    );
}

/// What `wire` says of the fixture's evidence lines when they are as
/// committed.
const EVIDENCE_UNCHANGED: &str = "\
codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: unchanged
codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: unchanged
codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: unchanged
";

/// The help under a fingerprint changed under the same version.
fn bump_help(constant: &str) -> String {
    format!(
        "  = help: bump `{constant}` and run `cargo warrant wire`, or, if the bytes really are \
         the same (a refactor, a rename), run `cargo warrant wire --keep {constant}`; then \
         commit `warrant/codec.lib.wire`\n"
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
    // note names the function whose parameter left it so.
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
                 = note: added: fn relay::<Mode as std::cmp::PartialEq>::eq\n  \
                 = note: added: fn types::<Frame as std::cmp::PartialEq>::eq\n  \
                 = note: added: fn types::<Key as std::cmp::PartialEq>::eq\n  \
                 = note: added: type relay::Mode\n  \
                 = note: added: type types::Key\n  \
                 = note: end added: core::cmp::PartialEq\n  \
                 = note: open end added: core::cmp::PartialEq::eq: dynamic dispatch, or a generic \
                 parameter whose type is not known, in codec::same\n{}\n\
                 check failed: 1 error\n",
                bump_help("codec::PROTOCOL_VERSION")
            ),
            Some(1)
        )
    );
    edit(&codec, |text| text.replace(exported.1, exported.0));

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
                "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: refused\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: refused\n{EVIDENCE_UNCHANGED}\n\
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
                "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: written, version 3 -> 4\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: refused\n{EVIDENCE_UNCHANGED}\n\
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
                "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 4: unchanged\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: kept under 1: a person says the \
                 bytes did not change (first recorded as fp b60c73a6fd6484c7)\n\
                 {EVIDENCE_UNCHANGED}"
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
            "\nwire: 4 versions in 1 file: 2 proven, 1 conditional, 1 asserted (kept); 3 codec \
             claims: 2 tested, 1 asserted (not tested); std is trusted by the pinned toolchain, \
             and each dependency by its version\n"
        ),
        "{risk}"
    );
    assert!(
        risk.contains(
            "\nwire, asserted: a person kept a changed fingerprint under the same version \
             (`cargo warrant wire --keep`), and nothing checked that the bytes did not change\n  \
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
                "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 2: refused\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 1: unchanged\n{EVIDENCE_UNCHANGED}\n\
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
             claim names; they are: `codec::INDEX_VERSION`, `codec::LOG_VERSION`, \
             `codec::PROTOCOL_VERSION`, `codec::SAVE_VERSION`"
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
                "codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged\n\
                 codec.lib.wire: `codec::LOG_VERSION` = 2: written, version 1 -> 2\n\
                 codec.lib.wire: `codec::PROTOCOL_VERSION` = 5: written, version 4 -> 5\n\
                 codec.lib.wire: `codec::SAVE_VERSION` = 2: written, version 1 -> 2\n\
                 {EVIDENCE_UNCHANGED}"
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
        risk.contains("\nwire: 4 versions in 1 file: 2 proven, 2 conditional; "),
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
    let groups_unchanged = "\
codec.lib.wire: `codec::INDEX_VERSION` = 1: unchanged
codec.lib.wire: `codec::LOG_VERSION` = 1: unchanged
codec.lib.wire: `codec::PROTOCOL_VERSION` = 3: unchanged
codec.lib.wire: `codec::SAVE_VERSION` = 1: unchanged
";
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
                "{groups_unchanged}\
                 codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: unchanged\n\
                 codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: not tested \
                 (was tested by `frames::canonical_frames`)\n\
                 codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: unchanged\n"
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
        risk.contains("; 3 codec claims: 1 tested, 2 asserted (not tested); "),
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
            "\ntested: a test runs Warrant's check over both functions\n  codec (lib)\n    \
             roundtrip codec::encode_frame -> codec::decode_frame\n      by \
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
             `canonical(...)` claims, which is not compared until they pass\n\n\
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
    });
    let (out, code) = run(&["check"]);
    assert_eq!(code, Some(1));
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("error: "))
            .collect::<Vec<_>>(),
        [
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
                "{groups_unchanged}\
                 codec.lib.wire: roundtrip codec::encode_frame -> codec::decode_frame: removed: \
                 no claim makes it any more\n\
                 codec.lib.wire: canonical codec::encode_frame -> codec::decode_frame: removed: \
                 no claim makes it any more\n\
                 codec.lib.wire: roundtrip codec::encode_log -> codec::decode_log: removed: no \
                 claim makes it any more\n"
            ),
            Some(0)
        )
    );
    // With no claim and no evidence line, the test targets are not
    // checked: a broken one goes unnoticed.
    edit(&frames, |text| text.replace(broken.0, broken.1));
    assert_eq!(run(&["check"]), ("check passed\n".to_owned(), Some(0)));
    std::fs::remove_dir_all(&repo).unwrap();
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
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(args)
        .args(["--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"]);
    scrub_env(&mut command);
    command.output().expect("failed to run cargo-warrant")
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
