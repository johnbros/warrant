//! Fingerprints in the crate scope (M3c, `docs/DESIGN.md`'s
//! "Fingerprints (design)"): the facts v8 records `item`, `uses` and `end`
//! this lint writes, read back by `cargo warrant facts`, which prints each
//! function's fingerprint.
//!
//! The crate is the design's spike codec: a frame enum, a struct, a
//! `#[repr(u8)]` enum, a type alias, tag consts, a local `macro_rules!`, `le`
//! and `be` helpers picked by a `use`, and a `dyn` sink. Each variant below
//! is one edit of it, and the test asserts that the fingerprints of
//! `encode_frame` and `decode_frame` move, or don't, as F1 says.
//!
//! Like `tests/consumers.rs`, this needs `cargo-dylint` and `dylint-link` on
//! `PATH`, and builds `cargo-warrant` from the root workspace.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// The spike's codec, as `src/lib.rs` of a one-crate workspace.
const BASE: &str = r#"//! A hand-written, little-endian, fixed-width codec.
pub const PROTOCOL_VERSION: u16 = 7;
const TAG_JOIN: u8 = 1;
const TAG_MOVE: u8 = 2;
pub type PlayerId = u32;

/// A player.
#[derive(Debug, Clone, PartialEq)]
pub struct Join {
    pub id: PlayerId,
    pub name_len: u8,
}

#[derive(Debug, Clone, PartialEq)]
#[repr(u8)]
pub enum Dir { North = 0, East, South, West }

#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    Join(Join),
    Move { id: PlayerId, dir: Dir, speed: f32 },
}

macro_rules! put {
    ($buf:expr, $v:expr) => { $buf.extend_from_slice(&$v.to_le_bytes()) };
}

mod le {
    pub fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
}
mod be {
    #[allow(dead_code)]
    pub fn put_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_be_bytes());
    }
}
use le::put_u32;

pub fn encode_frame(frame: &Frame, buf: &mut Vec<u8>) {
    match frame {
        Frame::Join(j) => {
            buf.push(TAG_JOIN);
            put_u32(buf, j.id);
            buf.push(j.name_len);
        }
        Frame::Move { id, dir, speed } => {
            buf.push(TAG_MOVE);
            put_u32(buf, *id);
            buf.push(dir.clone() as u8);
            put!(buf, *speed);
        }
    }
}

fn get_u32(b: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(..4)?.try_into().ok()?))
}

pub fn decode_frame(b: &[u8]) -> Option<Frame> {
    let (&tag, rest) = b.split_first()?;
    match tag {
        TAG_JOIN => Some(Frame::Join(Join { id: get_u32(rest)?, name_len: *rest.get(4)? })),
        TAG_MOVE => {
            let id = get_u32(rest)?;
            let dir = match *rest.get(4)? { 0 => Dir::North, 1 => Dir::East, 2 => Dir::South, 3 => Dir::West, _ => return None };
            let speed = f32::from_le_bytes(rest.get(5..9)?.try_into().ok()?);
            Some(Frame::Move { id, dir, speed })
        }
        _ => None,
    }
}

pub trait Sink { fn write(&mut self, b: &[u8]); }
pub fn encode_dyn(frame: &Frame, sink: &mut dyn Sink) {
    let mut v = Vec::new();
    encode_frame(frame, &mut v);
    sink.write(&v);
}
"#;

/// Whether an edit moves a function's fingerprint.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fp {
    Same,
    Moves,
}
use Fp::{Moves, Same};

/// An edit of [`BASE`]: its name, each `(from, to)` replacement, and what
/// it does to the fingerprints of `encode_frame` and `decode_frame` (F1).
struct Variant {
    name: &'static str,
    edits: &'static [(&'static str, &'static str)],
    encode: Fp,
    decode: Fp,
}

const VARIANTS: &[Variant] = &[
    Variant {
        name: "whitespace, with the trailing comma rustfmt adds",
        edits: &[(
            "pub enum Dir { North = 0, East, South, West }",
            "pub enum Dir {\n    North = 0,\n    East,\n    South,\n\n    West,\n}",
        )],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "comments",
        edits: &[(
            "            buf.push(TAG_JOIN);\n",
            "            // the tag first\n            buf.push(TAG_JOIN); /* then the id */\n",
        )],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "doc comments",
        edits: &[(
            "pub fn encode_frame",
            "/// Encodes a frame.\n///\n/// Little-endian.\npub fn encode_frame",
        )],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "`#[doc]` and `#[allow]`",
        edits: &[(
            "pub fn encode_frame",
            "#[doc = \"Encodes.\"]\n#[allow(clippy::all)]\npub fn encode_frame",
        )],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "an unrelated function changed",
        edits: &[(
            "    sink.write(&v);\n",
            "    sink.write(&v);\n    sink.write(&[]);\n",
        )],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "an unrelated function added",
        edits: &[("pub trait Sink", "fn moved_here() {}\npub trait Sink")],
        encode: Same,
        decode: Same,
    },
    Variant {
        name: "`#[inline]` on a helper",
        edits: &[(
            "mod le {\n    pub fn",
            "mod le {\n    #[inline]\n    pub fn",
        )],
        encode: Moves,
        decode: Same,
    },
    Variant {
        name: "a local renamed",
        edits: &[
            ("let id = get_u32(rest)?;", "let ident = get_u32(rest)?;"),
            (
                "Some(Frame::Move { id, dir, speed })",
                "Some(Frame::Move { id: ident, dir, speed })",
            ),
        ],
        encode: Same,
        decode: Moves,
    },
    Variant {
        name: "field order",
        edits: &[(
            "    pub id: PlayerId,\n    pub name_len: u8,\n",
            "    pub name_len: u8,\n    pub id: PlayerId,\n",
        )],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "a const's value",
        edits: &[("const TAG_MOVE: u8 = 2;", "const TAG_MOVE: u8 = 3;")],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "an alias's type",
        edits: &[
            ("pub type PlayerId = u32;", "pub type PlayerId = u64;"),
            ("put_u32(buf, j.id);", "put_u32(buf, j.id as u32);"),
            ("put_u32(buf, *id);", "put_u32(buf, *id as u32);"),
            (
                "Join { id: get_u32(rest)?,",
                "Join { id: get_u32(rest)? as u64,",
            ),
            (
                "let id = get_u32(rest)?;",
                "let id = get_u32(rest)? as u64;",
            ),
        ],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "an alias made a one-tuple",
        edits: &[
            ("pub type PlayerId = u32;", "pub type PlayerId = (u32,);"),
            ("put_u32(buf, j.id);", "put_u32(buf, j.id.0);"),
            ("put_u32(buf, *id);", "put_u32(buf, id.0);"),
            (
                "Join { id: get_u32(rest)?,",
                "Join { id: (get_u32(rest)?,),",
            ),
            ("let id = get_u32(rest)?;", "let id = (get_u32(rest)?,);"),
        ],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "a `use` retargeted",
        edits: &[("use le::put_u32;", "use be::put_u32;")],
        encode: Moves,
        decode: Same,
    },
    Variant {
        name: "the local macro's body",
        edits: &[(
            "{ $buf.extend_from_slice(&$v.to_le_bytes()) }",
            "{ $buf.extend_from_slice(&$v.to_be_bytes()) }",
        )],
        encode: Moves,
        decode: Same,
    },
    Variant {
        name: "a derive added",
        edits: &[(
            "#[derive(Debug, Clone, PartialEq)]\npub struct Join",
            "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct Join",
        )],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "a discriminant",
        edits: &[("North = 0, East, South", "North = 0, East = 5, South")],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "variant order",
        edits: &[(
            "    Join(Join),\n    Move { id: PlayerId, dir: Dir, speed: f32 },\n",
            "    Move { id: PlayerId, dir: Dir, speed: f32 },\n    Join(Join),\n",
        )],
        encode: Moves,
        decode: Moves,
    },
    // What `cfg` leaves out inside an item counts; an item it leaves out
    // whole is not there (#124).
    Variant {
        name: "a statement a `cfg` leaves out",
        edits: &[(
            "            buf.push(TAG_JOIN);\n",
            "            buf.push(TAG_JOIN);\n            #[cfg(any())]\n            buf.push(0);\n",
        )],
        encode: Moves,
        decode: Same,
    },
    Variant {
        name: "a field a `cfg` leaves out",
        edits: &[(
            "    pub name_len: u8,\n}",
            "    pub name_len: u8,\n    #[cfg(any())]\n    pub team: u8,\n}",
        )],
        encode: Moves,
        decode: Moves,
    },
    Variant {
        name: "an item a `cfg` leaves out",
        edits: &[(
            "pub trait Sink",
            "#[cfg(any())]\npub fn encode_frame() {}\npub trait Sink",
        )],
        encode: Same,
        decode: Same,
    },
];

/// The items of [`VARIANTS`]'s edits whose `item` record says they hold a
/// `cfg` (#124); no other variant has one.
const HOLD_CFG: &[(&str, &str)] = &[
    ("a statement a `cfg` leaves out", "item fn encode_frame "),
    ("a field a `cfg` leaves out", "item type Join "),
];

/// Items of [`BASE`] whose digests the spike computed (F1), which the lint's
/// text for each item, its outer attributes included, must reproduce.
const SPIKE_DIGESTS: &[&str] = &[
    "item fn <Dir as std::clone::Clone>::clone a600f67186b85b41",
    "item fn le::put_u32 0a0eb511b329db7e",
    "item type Frame 0324c2505498e7af",
    "item type Join 863033560c8e606d",
    "item type Dir 7768983dfb55f574",
    "item type PlayerId 864254011a00a606",
    "item const TAG_JOIN 4b7a3d2e29b989f0",
    "item const TAG_MOVE 7b674fa1d223b6db",
];

#[test]
fn fingerprints_follow_f1() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fingerprint");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"codec\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), BASE).unwrap();
    let mut command = Command::new("cargo");
    command
        .current_dir(&dir)
        .args(["generate-lockfile", "--quiet", "--offline"]);
    scrub_env(&mut command);
    assert!(command.status().unwrap().success());

    let base = facts(&dir);
    for line in SPIKE_DIGESTS {
        assert!(
            base.lines()
                .any(|l| l.trim() == *line || l.trim().starts_with(&format!("{line},"))),
            "no `{line}` in the facts:\n{base}"
        );
    }
    // The call through `dyn Sink` is an open end, and the derives' own calls
    // are listed but not hashed.
    assert!(
        base.contains("  end encode_dyn -> Sink::write (codec), open\n"),
        "{base}"
    );
    assert!(base.contains(", expanded\n"), "{base}");
    let (encode, decode) = (fp(&base, "encode_frame"), fp(&base, "decode_frame"));

    // Determinism: the same code, checked again, gives the same facts.
    std::fs::write(dir.join("src/lib.rs"), BASE).unwrap();
    assert_eq!(facts(&dir), base, "a second check gave other facts");

    let mut wrong = Vec::new();
    for variant in VARIANTS {
        let mut text = BASE.to_owned();
        for (from, to) in variant.edits {
            assert!(text.contains(from), "{}: no {from:?}", variant.name);
            text = text.replace(from, to);
        }
        std::fs::write(dir.join("src/lib.rs"), &text).unwrap();
        let dump = facts(&dir);
        let hold: Vec<(&str, &str)> = dump
            .lines()
            .filter(|line| line.ends_with(", holds a cfg"))
            .map(|line| (variant.name, line.trim()))
            .collect();
        let expected: Vec<&str> = HOLD_CFG
            .iter()
            .filter(|(name, _)| *name == variant.name)
            .map(|(_, item)| *item)
            .collect();
        assert!(
            hold.len() == expected.len()
                && hold
                    .iter()
                    .zip(&expected)
                    .all(|((_, line), item)| line.starts_with(item)),
            "{hold:?}, expected {expected:?}"
        );
        for (function, before, expected) in [
            ("encode_frame", &encode, variant.encode),
            ("decode_frame", &decode, variant.decode),
        ] {
            let found = if fp(&dump, function) == *before {
                Same
            } else {
                Moves
            };
            if found != expected {
                wrong.push(format!(
                    "{}: `{function}` {found:?}, expected {expected:?}",
                    variant.name
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A crate for [`helpers_and_collections`]: a private generic helper,
/// called with `u8` only (#108), and functions writing a map in its key
/// order, which a type of the crate's `Ord` decides (#109), handed the map
/// or one of its iterators or ranges, and one handed a hash set's iterator,
/// whose order its element type's `Hash` decides.
const GENERIC: &str = r#"//! Generic helpers and ordered collections in the crate scope.
use std::collections::BTreeMap;

pub struct B(pub u8);

impl PartialEq for B {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

#[derive(PartialEq, Eq)]
pub struct Key(pub u8, pub u8);

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.1, self.0).cmp(&(other.1, other.0))
    }
}

fn same<T: PartialEq>(a: T, b: T) -> bool {
    a == b
}

pub fn check(x: u8) -> bool {
    same(x, 1)
}

pub fn keys(map: &BTreeMap<Key, u8>) -> Vec<u8> {
    map.keys().map(|key| key.0).collect()
}

pub fn borrowed<'a>(map: &BTreeMap<&'a Key, u8>) -> usize {
    map.len()
}

pub fn walk(keys: std::collections::btree_map::Keys<'_, Key, u8>) -> Vec<u8> {
    keys.map(|key| key.0).collect()
}

pub fn ranged(range: std::collections::btree_set::Range<'_, Key>) -> Vec<u8> {
    range.map(|key| key.1).collect()
}

#[derive(PartialEq, Eq)]
pub struct Tag(pub u8);

impl std::hash::Hash for Tag {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state)
    }
}

pub fn hashed(tags: std::collections::hash_set::Iter<'_, Tag>) -> Vec<u8> {
    tags.map(|tag| tag.0).collect()
}
"#;

/// The steps of [`helpers_and_collections`], each an edit of the text the
/// one before left: its name, its `(from, to)` replacements, and what it
/// does to the fingerprints of `same`, `check`, `keys`, `borrowed`, `walk`,
/// `ranged` and `hashed` against the step before.
const STEPS: &[(&str, &[(&str, &str)], [Fp; 7])] = &[
    (
        "an impl of the helper's bound that no use of it runs, changed",
        &[("self.0 == other.0", "other.0 == self.0")],
        [Same, Same, Same, Same, Same, Same, Same],
    ),
    (
        "a use with a type of the crate added",
        &[(
            "pub fn keys",
            "pub fn check_b(x: B) -> bool {\n    same(x, B(1))\n}\n\npub fn keys",
        )],
        [Moves, Moves, Same, Same, Same, Same, Same],
    ),
    (
        "that type's impl changed, which the new use runs",
        &[("other.0 == self.0", "self.0 == other.0")],
        [Moves, Moves, Same, Same, Same, Same, Same],
    ),
    (
        "a generic caller added: the end at the bound is open again",
        &[(
            "pub fn keys",
            "pub fn check_t<T: PartialEq>(a: T, b: T) -> bool {\n    same(a, b)\n}\n\npub fn keys",
        )],
        [Moves, Moves, Same, Same, Same, Same, Same],
    ),
    (
        "the key type's order changed, which no call of `keys` names",
        &[(
            "(self.1, self.0).cmp(&(other.1, other.0))",
            "(self.0, self.1).cmp(&(other.0, other.1))",
        )],
        [Same, Same, Moves, Moves, Moves, Moves, Same],
    ),
    (
        "the hash set's element type's `Hash` changed",
        &[(
            "        self.0.hash(state)",
            "        (self.0, 1u8).hash(state)",
        )],
        [Same, Same, Same, Same, Same, Same, Moves],
    ),
];

/// The crate scope (M3c) resolves a private generic helper's open end at
/// its bound with the types it is called with (#108), so an impl no use
/// runs is no member, and one a use runs is; and a function naming a
/// `BTreeMap` reaches its key type's `Ord` (#109), a reference to it with
/// a lifetime of the signature's included, as one naming its `Keys` or a
/// `BTreeSet`'s `Range` does, and one naming a `HashSet`'s `Iter` its
/// element type's `Hash`.
#[test]
fn helpers_and_collections() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("generic");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"generic\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), GENERIC).unwrap();
    let mut command = Command::new("cargo");
    command
        .current_dir(&dir)
        .args(["generate-lockfile", "--quiet", "--offline"]);
    scrub_env(&mut command);
    assert!(command.status().unwrap().success());

    let open = "  end same -> core::cmp::PartialEq::eq (core), open\n";
    let mut dump = facts(&dir);
    assert!(!dump.contains(open), "{dump}");
    let mut text = GENERIC.to_owned();
    let functions = [
        "same", "check", "keys", "borrowed", "walk", "ranged", "hashed",
    ];
    let mut wrong = Vec::new();
    for (name, edits, expected) in STEPS {
        for (from, to) in *edits {
            assert!(text.contains(from), "{name}: no {from:?}");
            text = text.replacen(from, to, 1);
        }
        std::fs::write(dir.join("src/lib.rs"), &text).unwrap();
        let next = facts(&dir);
        for (function, expected) in functions.iter().zip(expected) {
            let found = if fp(&next, function) == fp(&dump, function) {
                Same
            } else {
                Moves
            };
            if found != *expected {
                wrong.push(format!(
                    "{name}: `{function}` {found:?}, expected {expected:?}"
                ));
            }
        }
        dump = next;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(dump.contains(open), "{dump}");
}

/// `cargo warrant facts` in `dir`, which must succeed.
fn facts(dir: &Path) -> String {
    let mut command = Command::new(cargo_warrant());
    command
        .current_dir(dir)
        .args(["facts", "--", "--path"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--", "--locked"]);
    scrub_env(&mut command);
    command.env_remove("CI");
    let output = command.output().expect("failed to run cargo-warrant");
    assert!(
        output.status.success(),
        "`cargo warrant facts` failed\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// The fingerprint `cargo warrant facts` prints for `function`.
fn fp(dump: &str, function: &str) -> String {
    let prefix = format!("  item fn {function} ");
    let line = dump
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no item line for `{function}`:\n{dump}"));
    let (_, fp) = line
        .split_once(", fp ")
        .unwrap_or_else(|| panic!("no fingerprint in {line:?}"));
    fp.split(", ").next().unwrap_or(fp).to_owned()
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
